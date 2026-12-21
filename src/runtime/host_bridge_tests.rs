//! The session host in the broker, in process: a real `serve` (workers in
//! this process, fake agents) whose App holds a link to a fake Astation
//! WebSocket peer, driven with real session-v1, terminal-v1 and chat-v1
//! messages. The profile (pairing, verification) lives in a temp dir.
use super::Clock;
use crate::app::App;
use crate::runtime::broker::{InProcess, Launcher};
use crate::runtime::client::RuntimeClient;
use crate::runtime::protocol::{ClientMsg, LaunchEnv, RuntimeMsg, SessionSummary};
use crate::runtime::server::{Options, serve};
use crate::runtime::test_r9::{self, ChannelPeer, Link};
use crate::session_protocol::membership::r9log::{self, TestLog};
use crate::websocket_client::AstationClient;
use atem_client::connect::{Attached, Event, Identity};
use atem_client::session::wire::{Envelope, to_value};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message as WsMessage;

const ASTATION: &str = "astation-host-test";
pub(in crate::runtime) const ACCOUNT: &str = "acct-1";
pub(in crate::runtime) const DEVICE: &str = "device-1";
pub(in crate::runtime) const TRUST_GEN: u64 = 3;
/// The longest a "wait until" helper waits. A passing run never gets near it;
/// a slow runner (the Intel macOS CI one takes ~340 s for ~45 s of tests) needs
/// the slack, and a hung test still ends.
const WAIT: Duration = Duration::from_secs(60);

thread_local! {
    /// This thread's sandboxes, removed only once `HookSweep` has swept
    /// them (else when the thread ends): after `local`'s runtime is gone.
    static SANDBOXES: std::cell::RefCell<Vec<Rc<tempfile::TempDir>>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Unix socket paths are limited to ~100 bytes; keep them short. The
/// sandbox outlives the test's body, so its agents are stopped (by the
/// runtime's drop) before their control files go: a fake agent whose
/// `FAKE_DIR` went while it ran failed and exited on its own, which a stop
/// then left alone (`pty_session` kills a process group only when it stops
/// the agent), and a hook it had stopped (`stop-<n>`) stayed behind.
fn short_dir() -> Rc<tempfile::TempDir> {
    let dir = Rc::new(
        tempfile::Builder::new()
            .prefix("atem-hb")
            .tempdir_in("/tmp")
            .unwrap(),
    );
    SANDBOXES.with(|s| s.borrow_mut().push(dir.clone()));
    dir
}

/// The approval hooks (`approval-hook.sh`) running from under `dir`: their
/// pids and command lines. Only ever this test's own sandbox.
fn hooks_under(dir: &Path) -> Vec<(i32, String)> {
    let out = std::process::Command::new("ps")
        .args(["-axo", "pid=,args="])
        .output()
        .unwrap();
    let dir = format!("{}/", dir.display());
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| l.contains(&dir) && l.contains("approval-hook.sh"))
        .filter_map(|l| {
            let l = l.trim_start();
            let (pid, args) = l.split_once(' ')?;
            Some((pid.parse().ok()?, args.to_string()))
        })
        .collect()
}

/// Regression check (dropped last): no approval hook started under this
/// thread's sandboxes outlives its test. A hung-up agent's process group is
/// killed at the PTY's stop grace (`pty_session::STOP_GRACE`), so the sweep
/// waits past it: hooks still there 3 s after it are killed (only those) and
/// the test fails, unless it already failed. A 5 s wait, inside the grace,
/// failed a test on a loaded macOS runner.
struct HookSweep;

impl Drop for HookSweep {
    fn drop(&mut self) {
        // Removed (their last references) once swept.
        let dirs = SANDBOXES.with(|s| std::mem::take(&mut *s.borrow_mut()));
        let deadline = Instant::now() + crate::pty_session::STOP_GRACE + Duration::from_secs(3);
        let mut left = Vec::new();
        for dir in &dirs {
            let mut hooks = hooks_under(dir.path());
            while !hooks.is_empty() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
                hooks = hooks_under(dir.path());
            }
            for (pid, _) in &hooks {
                unsafe {
                    libc::kill(*pid, libc::SIGKILL);
                }
            }
            left.extend(hooks.into_iter().map(|(_, args)| args));
        }
        if !left.is_empty() && !std::thread::panicking() {
            panic!("approval hooks outlived the test: {left:?}");
        }
    }
}

/// `body` on a current-thread runtime with a `LocalSet` (the App stays on one task).
pub(in crate::runtime) fn local<F: std::future::Future>(body: F) -> F::Output {
    // Dropped after the runtime (and its workers): sweeps, then removes the
    // sandboxes.
    let _sweep = HookSweep;
    // Never the user's profile (src/test_profile.rs).
    let profile = tempfile::tempdir().unwrap();
    let _profile = crate::test_profile::use_dir(profile.path());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    tokio::task::LocalSet::new().block_on(&runtime, body)
}

/// An executable script `dir/name`. A test may call this again for a
/// script an earlier session's agent is still exec'ing: writing that file
/// in place fails with "Text file busy" (or truncates it under the exec).
/// So an unchanged script is left alone, and a new one is written to a
/// temp file in the same directory and renamed over the name: a new inode,
/// while a running exec keeps the old one.
fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let path = dir.join(name);
    let text = format!("#!/bin/sh\n{body}\n");
    let unchanged = std::fs::metadata(&path).is_ok_and(|m| m.permissions().mode() & 0o777 == 0o755)
        && std::fs::read(&path).is_ok_and(|b| b == text.as_bytes());
    if !unchanged {
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = dir.join(format!(".{name}.tmp-{}-{n}", std::process::id()));
        std::fs::write(&tmp, &text).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&tmp, &path).unwrap();
    }
    path
}

/// Echoes its input (the PTY echo is off; `cat` writes it back).
fn echo_agent(dir: &Path) -> PathBuf {
    script(
        dir,
        "echo-agent",
        "stty -echo\nprintf 'READY\\r\\n'\nexec cat",
    )
}

use crate::test_profile::python_ready;

fn fake_claude() -> PathBuf {
    python_ready();
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/chat/fake-claude.sh");
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    if perms.mode() & 0o111 != 0o111 {
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
    }
    path
}

/// A profile paired with `ASTATION` in trust generation 3, verified as
/// `ACCOUNT`/`DEVICE` unless `verified` is false.
fn profile(dir: &Path, verified: bool) {
    std::fs::create_dir_all(dir).unwrap();
    crate::pairing::tests::write_bound(
        dir,
        ASTATION,
        TRUST_GEN,
        "binding-1",
        ("session-1", "token-1"),
    );
    if verified {
        let entry = json!({
            "device_id": DEVICE, "data_account": ACCOUNT, "sign_gen": 1,
            "astation_sign_pub": "", "astation_enc_pub": "", "recovery_sign_pub": "",
            "device_pub": "", "device_sign_pub": "", "unlock_auth_pub": "",
            "safety_code": "", "epoch_floor": 0, "account_state": null, "account_epoch": 0,
        });
        crate::paths::write_test_file(
            &crate::paths::CredPaths::in_dir(dir).trust,
            json!({"version":1,"astations":{ASTATION: entry}}).to_string(),
        );
    }
}

/// The Astation end of the link.
pub(in crate::runtime) struct Peer {
    pub(in crate::runtime) to_atem: mpsc::UnboundedSender<String>,
    pub(in crate::runtime) from_atem: mpsc::UnboundedReceiver<Value>,
    pub(in crate::runtime) seen: Vec<Value>,
    attachment: String,
    /// The viewer: frames applied up to `view_at`.
    view: vt100::Parser,
    view_at: usize,
    /// A pinned runtime's device list: `hello` then opens an r9 `atem-ch1`
    /// channel for `who` on it, and everything after goes through that
    /// channel (see `normalize`).
    pinned: Option<TestLog>,
    /// The device `hello` opens the channel for (the Mac unless a test
    /// says otherwise).
    who: &'static str,
    /// The host's device id on that list.
    host: &'static str,
    channels: ChannelPeer,
    chan: Option<Chan>,
}

/// The channel a pinned `Peer` speaks through.
struct Chan {
    handle: String,
    attached: std::cell::RefCell<Attached>,
}

impl Peer {
    fn send(&self, message: Value) {
        match &self.chan {
            Some(chan) => {
                let frame = chan
                    .attached
                    .borrow_mut()
                    .send(&message, test_r9::client_ms())
                    .unwrap_or_else(|e| panic!("not sendable: {e:?}"));
                self.to_atem
                    .send(crate::session_protocol::r9::envelope::frame(
                        &chan.handle,
                        &frame,
                    ))
                    .unwrap();
            }
            None => self.to_atem.send(message.to_string()).unwrap(),
        }
    }

    /// Records a message from the link. Over a channel, the router's
    /// envelope is replaced in `seen` by the session-family messages inside
    /// it, as the r8 link carried them (a `close` by `{"type":"channel_closed"}`),
    /// so a test reads the same values either way; everything else stays.
    /// `seen` is only ever appended to: `ChannelPeer`'s read positions are
    /// used for the handshake alone.
    fn receive(&mut self, message: Value) {
        self.seen.push(message);
        let at = self.seen.len() - 1;
        self.normalize(at, 0);
    }

    /// The channel messages in `seen[from..]`, the first `skip` of which
    /// the handshake already read, replaced by what they carry.
    fn normalize(&mut self, from: usize, mut skip: usize) {
        let Some(chan) = &self.chan else { return };
        let mut at = from;
        while at < self.seen.len() {
            let v = &self.seen[at];
            if v["type"] != "channel" || v["channel"] != chan.handle.as_str() {
                at += 1;
                continue;
            }
            if skip > 0 {
                skip -= 1;
                at += 1;
                continue;
            }
            let replacement: Vec<Value> = match v["event"].as_str() {
                Some("frame") => {
                    let frame = serde_json::to_vec(&v["frame"]).unwrap();
                    let events = chan
                        .attached
                        .borrow_mut()
                        .on_frame(&frame, test_r9::client_ms())
                        .unwrap_or_else(|e| panic!("a bad record on the channel: {e:?}"));
                    events.into_iter().filter_map(inner).collect()
                }
                _ => vec![json!({"type": "channel_closed", "reason": v["reason"]})],
            };
            let n = replacement.len();
            self.seen.splice(at..=at, replacement);
            at += n;
        }
    }

    /// A session-v1 request; its id.
    fn request(&self, op: &str, fields: Value) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let mut data = json!({"v": 1, "op": op, "id": id});
        for (k, v) in fields.as_object().unwrap() {
            data[k] = v.clone();
        }
        self.send(json!({"type": "session", "data": data}));
        id
    }

    /// The first message from `from` on that `pick` accepts; its index.
    async fn wait_from(&mut self, from: usize, pick: impl Fn(&Value) -> bool) -> usize {
        tokio::time::timeout(WAIT, async {
            let mut at = from;
            loop {
                while at < self.seen.len() {
                    if pick(&self.seen[at]) {
                        return at;
                    }
                    at += 1;
                }
                let message = self.from_atem.recv().await.expect("the link closed");
                self.receive(message);
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out; Atem sent: {:#?}", self.seen))
    }

    /// The next message (from now) `pick` accepts.
    async fn wait(&mut self, pick: impl Fn(&Value) -> bool) -> Value {
        let from = self.seen.len();
        let at = self.wait_from(from, pick).await;
        self.seen[at].clone()
    }

    /// The session-v1 reply to request `id`.
    async fn reply(&mut self, id: &str) -> Value {
        let at = self
            .wait_from(0, |v| v["type"] == "session" && v["data"]["re"] == id)
            .await;
        self.seen[at]["data"].clone()
    }

    /// Everything received within `time`.
    async fn drain(&mut self, time: Duration) {
        let deadline = tokio::time::Instant::now() + time;
        while let Ok(Some(message)) = tokio::time::timeout_at(deadline, self.from_atem.recv()).await
        {
            self.receive(message);
        }
    }

    /// The session: an r9 channel opened for `who` on a pinned runtime, its
    /// `welcome` as the r8 link's JSON was. The link itself carries none
    /// (every host refuses an r8 `hello`).
    async fn hello(&mut self) -> Value {
        let log = self
            .pinned
            .take()
            .expect("no device list pinned: the link carries no session");
        let welcome = self.open_channel(&log).await;
        self.pinned = Some(log);
        welcome
    }

    async fn open_channel(&mut self, log: &TestLog) -> Value {
        let handle = "mac-1".to_string();
        let start = self.seen.len();
        let identity = Identity::native(self.who, r9log::auth(self.who));
        let mut link = Link::new(&self.to_atem, &mut self.from_atem, &mut self.seen);
        let attached = self
            .channels
            .open(&mut link, &handle, log, self.host, identity)
            .await
            .unwrap_or_else(|e| panic!("the channel was refused: {e:?}"));
        let w = attached.welcome();
        let welcome = json!({
            "op": "welcome", "account_id": w.account_id, "atem_device_id": w.atem_device_id,
            "host_trust_gen": w.host_trust_gen, "client_kind": w.client_kind.as_str(),
            "permissions": w.permissions.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
            "attachment_gen": w.attachment_gen, "principal": w.principal,
        });
        self.attachment = w.attachment_gen.clone();
        self.chan = Some(Chan {
            handle,
            attached: std::cell::RefCell::new(attached),
        });
        // What followed the welcome while the handshake read.
        self.normalize(start, 2);
        welcome
    }

    fn binding(&self, sid: &str, process_gen: &str, lease: Option<u64>) -> Value {
        let mut binding = json!({
            "target": {"account_id": ACCOUNT, "atem_device_id": DEVICE,
                       "host_trust_gen": TRUST_GEN, "session_id": sid, "process_gen": process_gen},
            "attachment_gen": self.attachment,
        });
        if let Some(epoch) = lease {
            binding["lease_epoch"] = epoch.into();
        }
        binding
    }

    async fn acquire(&mut self, sid: &str, process_gen: &str) -> u64 {
        let id = self.request(
            "acquire",
            json!({"binding": self.binding(sid, process_gen, None), "takeover": false}),
        );
        let lease = self.reply(&id).await;
        assert_eq!(lease["op"], "lease", "{lease}");
        lease["binding"]["lease_epoch"].as_u64().unwrap()
    }

    /// The lease with its whole 15 s ahead, for a step that needs it now: a
    /// repeat `acquire` returns the current lease unchanged, deadline
    /// included, so it is renewed; one that ended meanwhile is acquired
    /// again. (Held across several turns, a lease ran out on a slow runner.)
    async fn fresh_lease(&mut self, sid: &str, process_gen: &str) -> u64 {
        loop {
            let epoch = self.acquire(sid, process_gen).await;
            let id = self.request(
                "renew",
                json!({"binding": self.binding(sid, process_gen, Some(epoch))}),
            );
            let renewed = self.reply(&id).await;
            if renewed["op"] == "lease" {
                return epoch;
            }
            assert_eq!(renewed["code"], "stale_lease", "{renewed}");
        }
    }

    fn terminal(&self, op: &str, sid: &str, process_gen: &str, fields: Value, lease: Option<u64>) {
        let mut data = json!({"v": 1, "op": op, "terminal_id": sid, "generation": process_gen,
                              "binding": self.binding(sid, process_gen, lease)});
        for (k, v) in fields.as_object().unwrap() {
            data[k] = v.clone();
        }
        self.send(json!({"type": "terminal", "data": data}));
    }

    fn chat(&self, op: &str, conversation: &str, sid: &str, process_gen: &str, fields: Value) {
        let lease = fields.get("lease_epoch").and_then(Value::as_u64);
        let mut data = json!({"v": 1, "op": op, "conversationId": conversation, "agentId": sid,
                              "binding": self.binding(sid, process_gen, lease)});
        for (k, v) in fields.as_object().unwrap() {
            if k != "lease_epoch" {
                data[k] = v.clone();
            }
        }
        self.send(json!({"type": "agentChat", "data": data}));
    }
}

/// What an event carries, as the link's JSON; the machines' own bookkeeping
/// (registry, lease outcomes) is not a message.
fn inner(event: Event) -> Option<Value> {
    match event {
        Event::Session(msg) => Some(to_value(&Envelope::Session(msg))),
        Event::Family(f) => Some(to_value(&Envelope::Family(f))),
        Event::Error(e) | Event::Fenced(e) => Some(e.to_json()),
        _ => None,
    }
}

fn is_session(v: &Value, op: &str) -> bool {
    v["type"] == "session" && v["data"]["op"] == op
}

fn is_chat(v: &Value, op: &str) -> bool {
    v["type"] == "agentChat" && v["data"]["op"] == op
}

fn is_terminal(v: &Value, op: &str) -> bool {
    v["type"] == "terminal" && v["data"]["op"] == op
}

pub(in crate::runtime) struct Runtime {
    pub(in crate::runtime) dir: Rc<tempfile::TempDir>,
    socket: PathBuf,
    clock: Clock,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    server: tokio::task::JoinHandle<anyhow::Result<()>>,
    pub(in crate::runtime) peer: Peer,
}

impl Runtime {
    /// A broker in a fresh dir, linked to a fake Astation; `verified`: the
    /// profile is verified with it.
    pub(in crate::runtime) async fn start(verified: bool) -> Self {
        Self::start_prepared(verified, |_| {}).await
    }

    /// `start`, with `prepare` run on the profile dir before the broker
    /// starts (e.g. to pin a device list).
    pub(in crate::runtime) async fn start_prepared(
        verified: bool,
        prepare: impl FnOnce(&Path),
    ) -> Self {
        let dir = short_dir();
        profile(&dir.path().join("profile"), verified);
        prepare(&dir.path().join("profile"));
        Self::start_in(dir, "rt.sock").await
    }

    /// `start(true)` on a profile with a pinned device list (the Mac with
    /// `control, manage, view`, plus this host): `Peer::hello` opens an r9
    /// channel on it, so a test reaches the session host as a native
    /// member does, and the runtime refuses r8 as every pinned host does.
    pub(in crate::runtime) async fn start_pinned() -> Self {
        Self::start_pinned_with(|_| {}).await
    }

    /// `start_pinned`, with `extend` adding members to the list first.
    pub(in crate::runtime) async fn start_pinned_with(extend: impl FnOnce(&mut TestLog)) -> Self {
        let mut pinned = None;
        let mut rt = Self::start_prepared(true, |profile| {
            let paths = crate::paths::ProfilePaths::in_dir(profile);
            pinned = Some(test_r9::pin_list_with(
                &paths, ACCOUNT, DEVICE, TRUST_GEN, extend,
            ));
        })
        .await;
        rt.peer.pinned = pinned;
        rt
    }

    /// Another broker of the same state dir (a restart).
    async fn start_in(dir: Rc<tempfile::TempDir>, socket: &str) -> Self {
        Self::start_with(dir, socket, true).await
    }

    /// `profile_at_start`: the broker reads the profile's identity at start
    /// (else it starts unpaired and takes it from the first verified link).
    async fn start_with(dir: Rc<tempfile::TempDir>, socket: &str, profile_at_start: bool) -> Self {
        Self::start_tweaked(dir, socket, profile_at_start, |_| {}).await
    }

    /// `start_pinned`, the App's link set up by `tweak` before the broker
    /// takes it (`set_via_for_test`, say).
    async fn start_pinned_tweaked(tweak: impl FnOnce(&mut App)) -> Self {
        let dir = short_dir();
        profile(&dir.path().join("profile"), true);
        let paths = crate::paths::ProfilePaths::in_dir(&dir.path().join("profile"));
        let pinned = test_r9::pin_list(&paths, ACCOUNT, DEVICE, TRUST_GEN);
        let mut rt = Self::start_tweaked(dir, "rt.sock", true, tweak).await;
        rt.peer.pinned = Some(pinned);
        rt
    }

    /// `start_with`, then `tweak` on the App before the broker takes it.
    async fn start_tweaked(
        dir: Rc<tempfile::TempDir>,
        socket: &str,
        profile_at_start: bool,
        tweak: impl FnOnce(&mut App),
    ) -> Self {
        let root = dir.path();
        let profile_dir = root.join("profile");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (to_atem, mut outgoing) = mpsc::unbounded_channel::<String>();
        let (incoming, from_atem) = mpsc::unbounded_channel::<Value>();
        tokio::task::spawn_local(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            loop {
                tokio::select! {
                    message = outgoing.recv() => {
                        let Some(text) = message else { break };
                        if socket.send(WsMessage::Text(text)).await.is_err() { break; }
                    }
                    received = socket.next() => {
                        let Some(Ok(received)) = received else { break };
                        if let WsMessage::Text(text) = received
                            && let Ok(value) = serde_json::from_str::<Value>(&text)
                        {
                            let _ = incoming.send(value);
                        }
                    }
                }
            }
        });
        let mut app = App::new();
        // Never the user's profile.
        app.last_session_refresh = Some(Instant::now());
        app.astation_client = AstationClient::new_with_test_state("atem-host-test", &profile_dir);
        app.astation_client
            .connect_raw(&format!("ws://{address}"))
            .await
            .unwrap();
        // The connect-time authentication is covered by websocket_client tests.
        app.astation_client.pin_astation_for_test(ASTATION);
        app.astation_connected = true;
        app.astation_link_gen = 1;
        // Never reconnect to a real Astation from a test.
        app.astation_reconnect = false;
        tweak(&mut app);
        let socket = root.join(socket);
        let _ = std::fs::remove_file(&socket);
        let unix = tokio::net::UnixListener::bind(&socket).unwrap();
        let clock = Clock::default();
        let options = Options {
            idle: Duration::from_secs(600),
            uid: unsafe { libc::getuid() },
            launcher: Launcher::InProcess(InProcess {
                state: root.join("state"),
                socket_dir: root.join("ws"),
                chat_root: root.join("run"),
            }),
            profile: profile_at_start.then(|| crate::profile::Sources::in_dir(&profile_dir)),
            clock: clock.clone(),
            ops: crate::runtime::ops::OpEnv::unavailable(),
        };
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::task::spawn_local(serve(app, unix, options, async {
            let _ = stopped.await;
        }));
        Self {
            dir,
            socket,
            clock,
            stop: Some(stop),
            server,
            peer: Peer {
                to_atem,
                from_atem,
                seen: Vec::new(),
                attachment: String::new(),
                view: vt100::Parser::new(24, 80, 0),
                view_at: 0,
                pinned: None,
                who: r9log::MAC,
                host: DEVICE,
                channels: ChannelPeer::default(),
                chan: None,
            },
        }
    }

    async fn client(&self) -> RuntimeClient {
        RuntimeClient::connect_at(&self.socket).await.unwrap()
    }

    pub(in crate::runtime) async fn shutdown(mut self) -> Rc<tempfile::TempDir> {
        let _ = self.stop.take().unwrap().send(());
        tokio::time::timeout(WAIT, &mut self.server)
            .await
            .expect("the server stops")
            .unwrap()
            .unwrap();
        self.dir
    }

    /// Launches `provider` running `binary` in `cwd` (default: the dir).
    async fn launch(
        &self,
        client: &mut RuntimeClient,
        provider: &str,
        binary: &Path,
        cwd: Option<&Path>,
    ) -> SessionSummary {
        let var = if provider == "claude" {
            "CLAUDE_CLI_BIN"
        } else {
            "CODEX_CLI_BIN"
        };
        client
            .send(&ClientMsg::Launch {
                provider: provider.into(),
                args: vec![],
                cwd: cwd.unwrap_or(self.dir.path()).to_path_buf(),
                env: LaunchEnv(vec![
                    ("PATH".into(), "/usr/bin:/bin".into()),
                    (var.into(), binary.display().to_string()),
                ]),
                rows: 24,
                cols: 80,
            })
            .await
            .unwrap();
        expect(client, |m| match m {
            RuntimeMsg::Launched { session } => Some(session),
            RuntimeMsg::Error { text, .. } => panic!("launch failed: {text}"),
            _ => None,
        })
        .await
    }
}

async fn expect<T>(client: &mut RuntimeClient, mut pick: impl FnMut(RuntimeMsg) -> Option<T>) -> T {
    tokio::time::timeout(WAIT, async {
        loop {
            let message = client.recv().await.unwrap().expect("the runtime closed");
            if let Some(value) = pick(message) {
                return value;
            }
        }
    })
    .await
    .expect("timed out waiting for a runtime message")
}

/// The session's descriptor from a fresh `list`.
async fn listed(peer: &mut Peer, sid: &str) -> Value {
    let id = peer.request("list", json!({}));
    let sessions = peer.reply(&id).await;
    assert_eq!(sessions["op"], "sessions", "{sessions}");
    sessions["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["session_id"] == sid)
        .cloned()
        .unwrap_or_else(|| panic!("{sid} not listed: {sessions}"))
}

/// Applies frames (acknowledging each) until the viewer's screen shows `text`.
async fn screen_until(peer: &mut Peer, sid: &str, process_gen: &str, text: &str) {
    tokio::time::timeout(WAIT, async {
        loop {
            if peer.view.screen().contents().contains(text) {
                return;
            }
            let at = peer
                .wait_from(peer.view_at, |v| {
                    is_terminal(v, "frame") && v["data"]["terminal_id"] == sid
                })
                .await;
            let frame = peer.seen[at]["data"].clone();
            peer.view_at = at + 1;
            if frame["reset"] == true {
                peer.view = vt100::Parser::new(
                    frame["rows"].as_u64().unwrap() as u16,
                    frame["cols"].as_u64().unwrap() as u16,
                    0,
                );
            }
            let bytes = STANDARD.decode(frame["bytes"].as_str().unwrap()).unwrap();
            peer.view.process(&bytes);
            let offset = frame["offset"].as_u64().unwrap() + bytes.len() as u64;
            peer.terminal(
                "ack",
                sid,
                process_gen,
                json!({"stream_id": frame["stream_id"], "offset": offset}),
                None,
            );
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{text:?} never appeared"));
}

#[test]
fn welcome_list_leases_terminal_input_and_local_input() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let agent = echo_agent(rt.dir.path());
        let session = rt.launch(&mut client, "codex", &agent, None).await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        let peer = &mut rt.peer;

        let welcome = peer.hello().await;
        assert_eq!(welcome["account_id"], ACCOUNT);
        assert_eq!(welcome["atem_device_id"], DEVICE);
        assert_eq!(welcome["host_trust_gen"], TRUST_GEN);
        assert_eq!(welcome["client_kind"], "native");
        assert_eq!(welcome["permissions"], json!(["control", "view"]));

        let descriptor = listed(peer, &sid).await;
        assert_eq!(descriptor["process_gen"], pg.as_str());
        assert_eq!(descriptor["provider"], "codex");
        assert_eq!(descriptor["state"], "running");
        assert_eq!(descriptor["controller"], Value::Null);
        assert_eq!(
            descriptor["cwd_label"],
            rt.dir.path().file_name().unwrap().to_str().unwrap()
        );

        // View, then control: input goes through the worker.
        peer.terminal("subscribe", &sid, &pg, json!({}), None);
        let attached = peer.wait(|v| is_terminal(v, "attached")).await;
        let stream = attached["data"]["stream_id"].as_str().unwrap().to_string();
        screen_until(peer, &sid, &pg, "READY").await;
        // Without a lease input is refused.
        peer.terminal(
            "input",
            &sid,
            &pg,
            json!({"stream_id": stream, "sequence": 0, "bytes": STANDARD.encode("NOLEASE\r")}),
            Some(1),
        );
        let refused = peer.wait(|v| is_terminal(v, "error")).await;
        assert_eq!(refused["data"]["code"], "stale_lease");
        let epoch = peer.acquire(&sid, &pg).await;
        peer.terminal(
            "input",
            &sid,
            &pg,
            json!({"stream_id": stream, "sequence": 1, "bytes": STANDARD.encode("REMOTE-1\r")}),
            Some(epoch),
        );
        let written = peer.wait(|v| is_terminal(v, "written")).await;
        assert_eq!(written["data"]["sequence"], 1);
        assert_eq!(written["data"]["error"], Value::Null);
        screen_until(peer, &sid, &pg, "REMOTE-1").await;
        assert_eq!(listed(peer, &sid).await["controller"]["lease_epoch"], epoch);

        // Renewal, then expiry at 15 s without one.
        let id = peer.request(
            "renew",
            json!({"binding": peer.binding(&sid, &pg, Some(epoch))}),
        );
        assert_eq!(peer.reply(&id).await["op"], "lease");
        rt.clock.skip(15_001);
        let peer = &mut rt.peer;
        let changed = peer.wait(|v| is_session(v, "lease_changed")).await;
        assert_eq!(changed["data"]["reason"], "expired");
        let id = peer.request(
            "renew",
            json!({"binding": peer.binding(&sid, &pg, Some(epoch))}),
        );
        let error = peer.reply(&id).await;
        assert_eq!(error["code"], "stale_lease");
        peer.terminal(
            "input",
            &sid,
            &pg,
            json!({"stream_id": stream, "sequence": 2, "bytes": STANDARD.encode("EXPIRED\r")}),
            Some(epoch),
        );
        let refused = peer.wait(|v| is_terminal(v, "error")).await;
        assert_eq!(refused["data"]["code"], "stale_lease");

        // Local input wins: it revokes the lease before it is written.
        let epoch = peer.acquire(&sid, &pg).await;
        client
            .send(&ClientMsg::Attach {
                session_id: sid.clone(),
                rows: 24,
                cols: 80,
            })
            .await
            .unwrap();
        expect(&mut client, |m| {
            matches!(m, RuntimeMsg::Attached { .. }).then_some(())
        })
        .await;
        client
            .send(&ClientMsg::input(&sid, b"LOCAL-1\r"))
            .await
            .unwrap();
        let peer = &mut rt.peer;
        let changed = peer.wait(|v| is_session(v, "lease_changed")).await;
        assert_eq!(changed["data"]["reason"], "local_input");
        assert_eq!(changed["data"]["controller"], Value::Null);
        screen_until(peer, &sid, &pg, "LOCAL-1").await;
        peer.terminal(
            "input",
            &sid,
            &pg,
            json!({"stream_id": stream, "sequence": 3, "bytes": STANDARD.encode("STALE\r")}),
            Some(epoch),
        );
        let refused = peer.wait(|v| is_terminal(v, "error")).await;
        assert_eq!(refused["data"]["code"], "stale_lease");
        assert!(
            !peer
                .seen
                .iter()
                .any(|v| v.to_string().contains(&STANDARD.encode("EXPIRED"))),
        );
        rt.shutdown().await;
    });
}

/// Remote input still queued at the worker when local input takes over is
/// dropped there, never written. No timing decides it: the agent reads
/// nothing until its terminal is resized to 30x100, which only the local
/// frontend does, after its input. The broker sends the worker the raised
/// input epoch before that input and the resize after it, on the one
/// connection the worker reads in order, so the epoch is raised at the
/// write boundary before the agent reads a byte, while the remote chunks
/// the terminal couldn't take (a Linux PTY takes about 20 KiB of their
/// 192) are still queued.
#[test]
fn queued_remote_bytes_are_dropped_at_the_worker_when_local_input_takes_over() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        // Raw, no echo: reads nothing until the resize, so writes queue.
        let agent = script(
            rt.dir.path(),
            "sleepy",
            "stty raw -echo\nprintf 'SLEEPING\\r\\n'\n\
             while [ \"$(stty size)\" != '30 100' ]; do sleep 0.02; done\nexec cat",
        );
        let session = rt.launch(&mut client, "codex", &agent, None).await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        let peer = &mut rt.peer;
        peer.hello().await;
        peer.terminal("subscribe", &sid, &pg, json!({}), None);
        let attached = peer.wait(|v| is_terminal(v, "attached")).await;
        let stream = attached["data"]["stream_id"].as_str().unwrap().to_string();
        screen_until(peer, &sid, &pg, "SLEEPING").await;
        let epoch = peer.acquire(&sid, &pg).await;
        let chunk = STANDARD.encode([b'r'; 8 * 1024]);
        for sequence in 0..24 {
            peer.terminal(
                "input",
                &sid,
                &pg,
                json!({"stream_id": stream, "sequence": sequence, "bytes": chunk}),
                Some(epoch),
            );
        }
        // The channel's requests are handled in order, and a pass hands its
        // remote writes to the worker before it sends its replies: with this
        // reply back every chunk was admitted under the lease and handed to
        // the worker (24, within the 32 writes a session has in flight),
        // none left waiting in the bridge.
        listed(peer, &sid).await;
        client
            .send(&ClientMsg::Attach {
                session_id: sid.clone(),
                rows: 24,
                cols: 80,
            })
            .await
            .unwrap();
        client.send(&ClientMsg::input(&sid, b"L")).await.unwrap();
        // The lease is gone by now, so the runtime applies the local size.
        client
            .send(&ClientMsg::Resize {
                session_id: sid.clone(),
                rows: 30,
                cols: 100,
            })
            .await
            .unwrap();
        let peer = &mut rt.peer;
        let changed = peer.wait(|v| is_session(v, "lease_changed")).await;
        assert_eq!(changed["data"]["reason"], "local_input");
        // Every remote chunk is answered; those still queued were dropped.
        let mut answered = 0;
        let mut dropped = 0;
        let mut at = 0;
        while answered < 24 {
            at = peer.wait_from(at, |v| is_terminal(v, "written")).await;
            let error = peer.seen[at]["data"]["error"].clone();
            if error
                .as_str()
                .is_some_and(|e| e.contains("control changed"))
            {
                dropped += 1;
            }
            answered += 1;
            at += 1;
        }
        assert!(dropped > 0, "nothing queued was dropped: {:#?}", peer.seen);
        rt.shutdown().await;
    });
}

/// The person at the local frontend answered in the agent's own dialog and
/// says so (the prefix `a`): attached first, as a frontend is.
async fn answered_here(client: &mut RuntimeClient, sid: &str) {
    attach(client, sid).await;
    client
        .send(&ClientMsg::ApprovalsAnswered {
            session_id: sid.to_string(),
        })
        .await
        .unwrap();
}

/// A local frontend attaches to `sid`.
async fn attach(client: &mut RuntimeClient, sid: &str) {
    client
        .send(&ClientMsg::Attach {
            session_id: sid.to_string(),
            rows: 24,
            cols: 80,
        })
        .await
        .unwrap();
    expect(client, |m| {
        matches!(m, RuntimeMsg::Attached { .. }).then_some(())
    })
    .await;
}

/// Opens `conversation` once chat is available; returns `opened`.
async fn open_chat(peer: &mut Peer, conversation: &str, sid: &str, pg: &str) -> Value {
    tokio::time::timeout(WAIT, async {
        loop {
            let from = peer.seen.len();
            peer.chat("open", conversation, sid, pg, json!({}));
            let at = peer
                .wait_from(from, |v| {
                    v["type"] == "agentChat"
                        && v["data"]["conversationId"] == conversation
                        && (v["data"]["op"] == "opened" || v["data"]["op"] == "error")
                })
                .await;
            if peer.seen[at]["data"]["op"] == "opened"
                && peer.seen[at]["data"]["status"]["state"] == "ready"
            {
                return peer.seen[at].clone();
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("chat never became available")
}

/// Submits `text` as `request_id` and waits for its `complete`.
async fn submit_until_complete(
    peer: &mut Peer,
    conversation: &str,
    sid: &str,
    pg: &str,
    lease: u64,
    request_id: &str,
    text: &str,
) -> Vec<Value> {
    let from = peer.seen.len();
    peer.chat(
        "submit",
        conversation,
        sid,
        pg,
        json!({"generation": pg, "requestId": request_id, "text": text, "lease_epoch": lease}),
    );
    let done = peer
        .wait_from(from, |v| {
            (is_chat(v, "complete") || is_chat(v, "error")) && v["data"]["requestId"] == request_id
        })
        .await;
    peer.seen[from..=done].to_vec()
}

#[test]
fn chat_submit_completes_through_its_receipt_and_survives_a_broker_restart() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let session = rt.launch(&mut client, "claude", &fake_claude(), None).await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        let peer = &mut rt.peer;
        peer.hello().await;
        let descriptor = listed(peer, &sid).await;
        assert_eq!(
            descriptor["capabilities"],
            json!(["terminal-v1", "chat-v1"])
        );
        open_chat(peer, "conv-1", &sid, &pg).await;

        // Without a lease the submit is refused, and nothing is typed.
        let request_id = uuid::Uuid::new_v4().to_string();
        let refused =
            submit_until_complete(peer, "conv-1", &sid, &pg, 1, &request_id, "no lease").await;
        let refused = refused.last().unwrap();
        assert_eq!(refused["data"]["code"], "stale_lease", "{refused}");

        let lease = peer.acquire(&sid, &pg).await;
        let request_id = uuid::Uuid::new_v4().to_string();
        let events = submit_until_complete(
            peer,
            "conv-1",
            &sid,
            &pg,
            lease,
            &request_id,
            "run the tests",
        )
        .await;
        let accepted = events
            .iter()
            .position(|v| is_chat(v, "accepted") && v["data"]["requestId"] == request_id.as_str())
            .expect("accepted");
        let reply = events
            .iter()
            .position(|v| v["type"] == "agentChat" && v.to_string().contains("reply 1"))
            .expect("the agent's reply");
        let complete = events.last().unwrap();
        assert!(is_chat(complete, "complete"), "{complete}");
        assert_eq!(complete["data"]["outcome"], "done");
        assert!(accepted < reply);
        // The user's message carries the request id.
        assert!(events.iter().any(|v| is_chat(v, "message")
            && v["data"]["role"] == "user"
            && v["data"]["requestId"] == request_id.as_str()));

        // A duplicate is answered from its receipt, never typed again.
        let again = submit_until_complete(
            peer,
            "conv-1",
            &sid,
            &pg,
            lease,
            &request_id,
            "run the tests",
        )
        .await;
        assert!(is_chat(again.last().unwrap(), "complete"));
        assert!(!again.iter().any(|v| v.to_string().contains("reply 2")));
        // Another text under the same id is a reused id.
        let reused =
            submit_until_complete(peer, "conv-1", &sid, &pg, lease, &request_id, "other").await;
        assert_eq!(reused.last().unwrap()["data"]["code"], "request_id_reused");
        let id = peer.request(
            "receipt_query",
            json!({"binding": peer.binding(&sid, &pg, None), "request_ids": [request_id]}),
        );
        let receipts = peer.reply(&id).await;
        assert_eq!(receipts["receipts"][0]["state"], "completed", "{receipts}");
        assert_eq!(receipts["receipts"][0]["detail"], "done", "{receipts}");
        // r8 §D: its turn, its user message and its replies, from history.
        let user_message = events
            .iter()
            .find(|v| {
                is_chat(v, "message")
                    && v["data"]["role"] == "user"
                    && v["data"]["requestId"] == request_id.as_str()
            })
            .unwrap()["data"]["messageId"]
            .clone();
        let turn = complete["data"]["turnId"].clone();
        let mut replies: Vec<Value> = Vec::new();
        for v in &events {
            if is_chat(v, "message")
                && v["data"]["role"] == "assistant"
                && v["data"]["turnId"] == turn
                && !replies.contains(&v["data"]["messageId"])
            {
                replies.push(v["data"]["messageId"].clone());
            }
        }
        assert!(!replies.is_empty());
        let want = json!({"turn_id": turn, "user_message_id": user_message, "outcome": "done",
                          "reply_message_ids": replies, "more": false, "replies": "complete"});
        assert_eq!(receipts["receipts"][0]["result"], want, "{receipts}");
        // The journal keeps no prompt text once the request left `accepted`.
        let journal = rt.dir.path().join("state").join("journal");
        let mut files = 0;
        let mut stack = vec![journal];
        while let Some(path) = stack.pop() {
            if path.is_dir() {
                stack.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            } else {
                files += 1;
                let bytes = std::fs::read(&path).unwrap();
                let text = String::from_utf8_lossy(&bytes);
                assert!(!text.contains("run the tests"), "{}", path.display());
                assert!(!text.contains("no lease"), "{}", path.display());
            }
        }
        assert!(files > 0, "no journal files");
        let peer = &mut rt.peer;
        let old_attachment = peer.attachment.clone();

        // The broker restarts; its worker survives and is adopted.
        drop(client);
        let pinned = rt.peer.pinned.take();
        let dir = rt.shutdown().await;
        let mut rt = Runtime::start_in(dir, "rt2.sock").await;
        rt.peer.pinned = pinned;
        let peer = &mut rt.peer;
        peer.hello().await;
        assert_ne!(peer.attachment, old_attachment);
        let descriptor = listed(peer, &sid).await;
        assert_eq!(descriptor["process_gen"], pg.as_str());
        assert_eq!(descriptor["state"], "running");
        // The receipt is still there, under the same target.
        let id = peer.request(
            "receipt_query",
            json!({"binding": peer.binding(&sid, &pg, None), "request_ids": [request_id]}),
        );
        let receipts = peer.reply(&id).await;
        assert_eq!(receipts["receipts"][0]["state"], "completed", "{receipts}");
        // The same result: ids from the journal, replies from the adopted
        // worker's history (once its snapshot is in).
        let mut tries = 0;
        let mut receipts = receipts;
        while receipts["receipts"][0]["result"] != want && tries < 50 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let id = peer.request(
                "receipt_query",
                json!({"binding": peer.binding(&sid, &pg, None), "request_ids": [request_id]}),
            );
            receipts = peer.reply(&id).await;
            tries += 1;
        }
        assert_eq!(receipts["receipts"][0]["result"], want, "{receipts}");
        // The old attachment is gone: requests naming it are refused.
        let mut stale = peer.binding(&sid, &pg, None);
        stale["attachment_gen"] = Value::String(old_attachment);
        let id = peer.request("acquire", json!({"binding": stale, "takeover": false}));
        assert_eq!(peer.reply(&id).await["code"], "stale_target");
        // A duplicate session-v1 submit returns it too.
        let lease = peer.acquire(&sid, &pg).await;
        let mut b = peer.binding(&sid, &pg, None);
        b["lease_epoch"] = lease.into();
        let id = peer.request(
            "submit",
            json!({"binding": b, "request_id": request_id, "kind": "prompt",
                   "payload": {"text": "run the tests"}}),
        );
        assert_eq!(peer.reply(&id).await["result"], want);
        // The duplicate submit returns the recorded receipt; nothing is typed.
        let again = submit_until_complete(
            peer,
            "conv-2",
            &sid,
            &pg,
            lease,
            &request_id,
            "run the tests",
        )
        .await;
        assert!(is_chat(again.last().unwrap(), "complete"));
        assert!(!again.iter().any(|v| v.to_string().contains("reply 2")));
        // Chat goes on in the adopted session: its history, and a new prompt.
        let from = peer.seen.len();
        open_chat(peer, "conv-3", &sid, &pg).await;
        peer.drain(Duration::from_millis(300)).await;
        assert!(
            peer.seen[from..].iter().any(|v| is_chat(v, "message")
                && v["data"]["conversationId"] == "conv-3"
                && v["data"]["history"] == true
                && v.to_string().contains("run the tests")),
            "no history after the restart"
        );
        let request_id = uuid::Uuid::new_v4().to_string();
        let events = submit_until_complete(
            peer,
            "conv-3",
            &sid,
            &pg,
            lease,
            &request_id,
            "after restart",
        )
        .await;
        let complete = events.last().unwrap();
        assert!(is_chat(complete, "complete"), "{complete}");
        assert!(events.iter().any(|v| v.to_string().contains("reply 2")));
        rt.shutdown().await;
    });
}

/// The sequences `conversation` got, in arrival order (`opened` is 0).
fn sequences(seen: &[Value], conversation: &str) -> Vec<u64> {
    seen.iter()
        .filter(|v| v["type"] == "agentChat" && v["data"]["conversationId"] == conversation)
        .filter_map(|v| v["data"]["sequence"].as_u64())
        .collect()
}

/// The page `page_id` (`None`: an open's) of `conversation` from `from`:
/// its messages and its `history_end`.
async fn take_page(
    peer: &mut Peer,
    from: usize,
    conversation: &str,
    page_id: Option<&str>,
) -> (Vec<Value>, Value) {
    let (c, p) = (conversation.to_string(), page_id.map(str::to_string));
    let at = peer
        .wait_from(from, move |v| {
            is_chat(v, "history_end")
                && v["data"]["conversationId"] == c.as_str()
                && v["data"].get("page_id").and_then(Value::as_str) == p.as_deref()
        })
        .await;
    let messages = peer.seen[from..at]
        .iter()
        .filter(|v| {
            is_chat(v, "message")
                && v["data"]["conversationId"] == conversation
                && v["data"]["history"] == true
                && v["data"].get("page_id").and_then(Value::as_str) == page_id
        })
        .map(|v| v["data"].clone())
        .collect();
    (messages, peer.seen[at]["data"].clone())
}

/// r8 §B over the runtime: an open ends with `history_end`; a lookup by
/// `request_id` pages that turn from its user message; `before` pages the
/// older history; an invalid selector and a stale `next` are errors in the
/// stream with their `page_id`; nothing resets (sequences consecutive).
#[test]
fn history_pages_and_lookups_come_in_the_conversation_stream() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let session = rt.launch(&mut client, "claude", &fake_claude(), None).await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        let peer = &mut rt.peer;
        peer.hello().await;
        listed(peer, &sid).await;
        open_chat(peer, "conv-1", &sid, &pg).await;
        let lease = peer.acquire(&sid, &pg).await;
        let mut rids = Vec::new();
        for text in ["first", "second"] {
            let rid = uuid::Uuid::new_v4().to_string();
            submit_until_complete(peer, "conv-1", &sid, &pg, lease, &rid, text).await;
            rids.push(rid);
        }
        peer.drain(Duration::from_millis(300)).await;

        let from = peer.seen.len();
        open_chat_any(peer, "conv-2", &sid, &pg).await;
        let (newest, end) = take_page(peer, from, "conv-2", None).await;
        let page = &end["page"];
        assert_eq!(page["selector"], "newest", "{end}");
        assert_eq!(page["end"], true);
        assert_eq!(page["coverage"], "complete");
        assert_eq!(page["truncated"], false);
        assert_eq!(page["count"], newest.len());
        assert!(newest.len() >= 4, "two turns: {newest:#?}");
        let user_of = |rid: &str| {
            newest
                .iter()
                .find(|m| m["role"] == "user" && m["requestId"] == rid)
                .unwrap_or_else(|| panic!("no user message for {rid}: {newest:#?}"))
                .clone()
        };
        let (first, second) = (user_of(&rids[0]), user_of(&rids[1]));

        // The first prompt's turn, from its user message.
        let from = peer.seen.len();
        peer.chat(
            "history",
            "conv-2",
            &sid,
            &pg,
            json!({"generation": pg, "page_id": "p1", "request_id": rids[0]}),
        );
        let (turn, end) = take_page(peer, from, "conv-2", Some("p1")).await;
        assert_eq!(end["page"]["selector"], "request_id");
        assert_eq!(end["page"]["coverage"], "complete");
        assert_eq!(end["page"]["end"], true);
        assert_eq!(turn[0]["messageId"], first["messageId"]);
        assert!(turn.len() >= 2 && turn.iter().all(|m| m["turnId"] == first["turnId"]));

        // Older than the second prompt: the first turn's messages.
        let from = peer.seen.len();
        peer.chat(
            "history",
            "conv-2",
            &sid,
            &pg,
            json!({"generation": pg, "page_id": "p2", "before": second["messageId"]}),
        );
        let (older, end) = take_page(peer, from, "conv-2", Some("p2")).await;
        assert_eq!(end["page"]["selector"], "before");
        assert_eq!(end["page"]["end"], true);
        let position = |id: &Value| newest.iter().position(|m| &m["messageId"] == id).unwrap();
        assert!(!older.is_empty());
        assert!(
            older
                .iter()
                .all(|m| position(&m["messageId"]) < position(&second["messageId"]))
        );

        // Errors in the stream, with their page ids.
        for (page_id, fields, code) in [
            (
                "p3",
                json!({"before": first["messageId"], "turn_id": "t"}),
                "invalid_request",
            ),
            ("p4", json!({"next": "AAAA"}), "stale_target"),
        ] {
            let from = peer.seen.len();
            let mut fields = fields;
            fields["generation"] = json!(pg);
            fields["page_id"] = json!(page_id);
            peer.chat("history", "conv-2", &sid, &pg, fields);
            let at = peer
                .wait_from(from, |v| {
                    is_chat(v, "error") && v["data"]["conversationId"] == "conv-2"
                })
                .await;
            let error = &peer.seen[at]["data"];
            assert_eq!(error["code"], code, "{error}");
            assert_eq!(error["page_id"], page_id);
            assert!(error["sequence"].is_u64());
        }
        peer.drain(Duration::from_millis(300)).await;
        let all = sequences(&peer.seen, "conv-2");
        assert_eq!(all, (0..all.len() as u64).collect::<Vec<_>>(), "one stream");
        rt.shutdown().await;
    });
}

#[test]
fn open_with_before_is_refused_and_the_conversation_goes_on() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let session = rt.launch(&mut client, "claude", &fake_claude(), None).await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        let peer = &mut rt.peer;
        peer.hello().await;
        listed(peer, &sid).await;
        open_chat(peer, "conv-1", &sid, &pg).await;
        let lease = peer.acquire(&sid, &pg).await;
        for text in ["first", "second"] {
            let rid = uuid::Uuid::new_v4().to_string();
            let events = submit_until_complete(peer, "conv-1", &sid, &pg, lease, &rid, text).await;
            assert!(is_chat(events.last().unwrap(), "complete"));
        }
        peer.drain(Duration::from_millis(300)).await;
        let live = sequences(&peer.seen, "conv-1");

        // r8 §A: `open.before`/`open.generation` (the r7.2 paging form) are
        // removed: refused (unsupported, unsequenced), never a page, the
        // open conversation not reset and no new one opened.
        for (conversation, extra) in [
            ("conv-1", json!({"before": "u-2"})),
            ("conv-1", json!({"before": "u-1", "generation": pg})),
            ("conv-2", json!({"before": "u-2"})),
        ] {
            let from = peer.seen.len();
            peer.chat("open", conversation, &sid, &pg, extra.clone());
            let at = peer
                .wait_from(from, |v| {
                    v["type"] == "agentChat" && v["data"]["conversationId"] == conversation
                })
                .await;
            let error = peer.seen[at]["data"].clone();
            assert_eq!(error["op"], "error", "{extra}: {error}");
            assert_eq!(error["code"], "unsupported_version");
            assert!(error.get("sequence").is_none(), "{error}");
        }
        peer.drain(Duration::from_millis(300)).await;
        assert!(
            !peer.seen.iter().any(|v| v["type"] == "agentChat"
                && v["data"]["conversationId"] == "conv-2"
                && v["data"]["op"] != "error"),
            "conv-2 never opened"
        );
        // No page but the first open's.
        let pages = peer
            .seen
            .iter()
            .filter(|v| is_chat(v, "history_end"))
            .count();
        assert_eq!(pages, 1);

        // Live events go on at the next sequences.
        let rid = uuid::Uuid::new_v4().to_string();
        submit_until_complete(peer, "conv-1", &sid, &pg, lease, &rid, "third").await;
        peer.drain(Duration::from_millis(300)).await;
        let all = sequences(&peer.seen, "conv-1");
        assert!(all.len() > live.len());
        assert_eq!(
            all,
            (0..all.len() as u64).collect::<Vec<_>>(),
            "never reset or reused"
        );
        rt.shutdown().await;
    });
}

#[test]
fn legacy_mark_assignment_cannot_inject_local_origin_input() {
    local(async {
        let mut rt = Runtime::start(true).await;
        let mut client = rt.client().await;
        let project = rt.dir.path().join("project");
        std::fs::create_dir_all(project.join(".chisel/tasks")).unwrap();
        std::fs::write(
            project.join(".chisel/tasks/t1.json"),
            json!({"title":"must not execute"}).to_string(),
        )
        .unwrap();
        let agent = script(
            rt.dir.path(),
            "recorder",
            "stty -echo\nprintf 'READY\\r\\n'\nsleep 1\nexec cat >> typed.txt",
        );
        let typed = project.join("typed.txt");
        let session = rt
            .launch(&mut client, "claude", &agent, Some(&project))
            .await;
        // The refusal is the link's own: no attachment is needed.
        rt.peer
            .send(json!({"type":"markTaskAssignment","data":{"taskId":"t1","receivedAtMs":0}}));
        let result = rt.peer.wait(|v| v["type"] == "markTaskResult").await;
        assert_eq!(result["data"]["success"], false);
        assert!(
            result["data"]["message"]
                .as_str()
                .unwrap()
                .contains("message_publish")
        );
        rt.peer.drain(Duration::from_millis(250)).await;
        assert!(
            !std::fs::read_to_string(&typed)
                .unwrap_or_default()
                .contains("must not execute")
        );
        let _ = session;
        rt.shutdown().await;
    });
}

#[test]
fn a_stop_submission_completes_when_the_agent_exits() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let agent = echo_agent(rt.dir.path());
        let session = rt.launch(&mut client, "codex", &agent, None).await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        let peer = &mut rt.peer;
        peer.hello().await;
        listed(peer, &sid).await;
        let epoch = peer.acquire(&sid, &pg).await;
        let request_id = uuid::Uuid::new_v4().to_string();
        let id = peer.request(
            "submit",
            json!({"binding": peer.binding(&sid, &pg, Some(epoch)), "request_id": request_id,
                   "kind": "stop", "payload": {}}),
        );
        let receipt = peer.reply(&id).await;
        assert_eq!(receipt["op"], "receipt", "{receipt}");
        assert_eq!(receipt["state"], "accepted");
        let done = peer
            .wait_from(0, |v| {
                is_session(v, "receipt")
                    && v["data"]["request_id"] == request_id.as_str()
                    && v["data"]["state"] == "completed"
            })
            .await;
        assert!(done > 0);
        let exited = peer
            .wait_from(0, |v| {
                is_session(v, "session_changed")
                    && v["data"]["descriptor"]["session_id"] == sid.as_str()
                    && v["data"]["descriptor"]["state"] == "exited"
            })
            .await;
        assert!(exited > 0);
        rt.shutdown().await;
    });
}

/// A session the broker started, in a worker in this process.
async fn broker_session(dir: &Path) -> crate::runtime::broker::BrokerSession {
    session_running(dir, &echo_agent(dir)).await
}

/// A Codex session the broker started running `agent`, in a worker in
/// this process.
async fn session_running(dir: &Path, agent: &Path) -> crate::runtime::broker::BrokerSession {
    use crate::runtime::adopt::SpawnRequest;
    let launcher = Launcher::InProcess(InProcess {
        state: dir.join("state"),
        socket_dir: dir.join("ws"),
        chat_root: dir.join("chat"),
    });
    let request = SpawnRequest {
        model: None,
        models: Vec::new(),
        session_id: crate::session::SessionId::new(),
        process_gen: uuid::Uuid::new_v4().to_string(),
        provider: crate::session::Provider::Codex,
        args: vec![],
        cwd: dir.to_path_buf(),
        rows: 24,
        cols: 80,
        workspace: None,
        no_repo_config: false,
        cred_rows: Default::default(),
        credentials: false,
        profile_id: None,
    };
    let env = LaunchEnv(vec![
        ("PATH".into(), "/usr/bin:/bin".into()),
        ("CODEX_CLI_BIN".into(), agent.display().to_string()),
    ]);
    let (handle, created_at_ms) = launcher.spawn(request.clone(), env).await.unwrap();
    crate::runtime::broker::BrokerSession::launched(handle, &request, created_at_ms)
}

#[tokio::test]
async fn adoption_refuses_a_worker_epoch_beyond_the_reserved_block() {
    use crate::runtime::broker::SessionState;
    let dir = short_dir();
    let mut bridge =
        super::HostBridge::open(&dir.path().join("journal"), None, Clock::default()).unwrap();
    // Within the block of an empty journal (floor 0): adopted as it is.
    let mut fine = broker_session(dir.path()).await;
    fine.raise_input_epoch_to(super::LEASE_EPOCH_BLOCK).unwrap();
    bridge.check_adoption(&mut fine);
    assert!(fine.is_live());
    assert_eq!(fine.input_epoch(), super::LEASE_EPOCH_BLOCK);
    // Beyond it: an epoch no broker of this journal granted.
    let mut ahead = broker_session(dir.path()).await;
    ahead
        .raise_input_epoch_to(super::LEASE_EPOCH_BLOCK + 1)
        .unwrap();
    bridge.check_adoption(&mut ahead);
    assert!(!ahead.is_live());
    assert_eq!(ahead.state, SessionState::RecoveryRequired);
    // The runtime epoch moves on with every start of the journal's broker.
    let first = bridge.host().context().runtime_epoch;
    drop(bridge);
    let again =
        super::HostBridge::open(&dir.path().join("journal"), None, Clock::default()).unwrap();
    assert_eq!(again.host().context().runtime_epoch, first + 1);
}

/// The welcome never carries an invalid display name
/// (designs/atem-identity.md): a hand-edited `config.toml` value that
/// fails the rule is ignored, logged once per value (not again at a
/// `reload` with the same value), and the host goes by its default; a
/// valid one is used, and a later invalid one is logged again.
#[test]
fn an_invalid_configured_display_name_is_ignored_and_logged_once() {
    use atem_client::identity::DisplayName;
    let dir = short_dir();
    let profile = dir.path().join("profile");
    crate::paths::write_test_file(
        &profile.join("config.toml"),
        "atem_id = \"Genie-dc1649f-956631ec\"\ndisplay_name = \"evil\\u202Egpj\"\n",
    );
    let sources = crate::profile::Sources::in_dir(&profile);
    assert_eq!(
        sources.config.display_name.as_deref(),
        Some("evil\u{202e}gpj")
    );
    let mut bridge = super::HostBridge::open(
        &dir.path().join("journal"),
        Some(&sources),
        Clock::default(),
    )
    .unwrap();
    let expected = crate::identity::display_name(&sources.config);
    assert!(expected.ignored.is_some());
    let name = bridge.r9.display_name().cloned().expect("a display name");
    assert_eq!(name, expected.name);
    assert_eq!(DisplayName::read(name.as_str()), Some(name.clone()));
    assert_ne!(name.as_str(), "evil\u{202e}gpj");
    // Logged at the open: the same value again (a reload) logs nothing.
    assert_eq!(bridge.display_name_line(&expected), None);
    assert_eq!(
        bridge.display_name_ignored.as_deref(),
        Some("evil\u{202e}gpj")
    );
    // A valid one is used, and clears the mark.
    let mut config = sources.config.clone();
    config.display_name = Some("私のパソコン 👨\u{200d}💻".into());
    bridge.set_display_name(&config);
    assert_eq!(
        bridge.r9.display_name().map(DisplayName::as_str),
        Some("私のパソコン 👨\u{200d}💻")
    );
    assert_eq!(bridge.display_name_ignored, None);
    // An invalid one again: one line again.
    config.display_name = Some("evil\u{202e}gpj".into());
    let host = crate::identity::display_name(&config);
    let line = bridge.display_name_line(&host).expect("one line");
    assert!(line.starts_with("atem runtime: display_name in config.toml ignored (\"evil\\u{202e}gpj\": it has an invisible format character (U+202E)"), "{line}");
    assert_eq!(bridge.display_name_line(&host), None);
}

/// The link rules' paired host on the broker's pass (`app::paired_host_for`,
/// the owner's decision of 2026-12-20): a device list that fails to open
/// pairs the host while a pairing record exists (fail closed: no local
/// link), and doesn't without one (the local link is for pairing, whose
/// ceremony replaces the files). With no profile (config.toml doesn't
/// load), the default profile's files decide the same way
/// (`App::link_pairing`).
#[test]
fn a_device_list_that_fails_to_open_pairs_the_host_only_with_a_record() {
    for record in [true, false] {
        let dir = short_dir();
        let profile = dir.path().join("profile");
        let _scope = crate::test_profile::use_dir(&profile);
        let pairing = crate::paths::ProfilePaths::in_dir(&profile).pairing;
        if record {
            crate::pairing::tests::write_bound(
                &profile,
                "astation-1",
                1,
                "binding-1",
                ("session-1", "token-1"),
            );
        } else {
            std::fs::create_dir_all(pairing.dir()).unwrap();
        }
        std::fs::write(&pairing.membership, b"not a device list").unwrap();
        let sources = crate::profile::Sources::in_dir(&profile);
        let mut bridge = super::HostBridge::open(
            &dir.path().join("journal"),
            Some(&sources),
            Clock::default(),
        )
        .unwrap();
        assert!(bridge.membership_error.is_some(), "the list doesn't open");
        let mut app = App::new();
        bridge.tick(&mut app, &mut std::collections::BTreeMap::new(), false);
        assert_eq!(app.paired_host, record, "record {record}");
        // No profile: the default profile's files, read at each pass.
        let mut bridge =
            super::HostBridge::open(&dir.path().join("journal-2"), None, Clock::default()).unwrap();
        let mut app = App::new();
        bridge.tick(&mut app, &mut std::collections::BTreeMap::new(), false);
        assert!(!app.paired_host, "nothing to read: record {record}");
        app.link_pairing = Some(pairing.clone());
        bridge.tick(&mut app, &mut std::collections::BTreeMap::new(), false);
        assert_eq!(app.paired_host, record, "no profile, record {record}");
    }
}

/// r8 §H: an orderly stop writes the journal's clean close for its runtime
/// epoch, and the next start (reading the previous epoch before taking the
/// next) finds it; a run that just ends (a crash) leaves none.
#[test]
fn an_orderly_stop_closes_the_journal_cleanly_for_the_next_start() {
    let dir = short_dir();
    let journal = dir.path().join("journal");
    let mut bridge = super::HostBridge::open(&journal, None, Clock::default()).unwrap();
    assert!(!bridge.host().previous_run_clean());
    let epoch = bridge.host().context().runtime_epoch;
    bridge.close_cleanly();
    drop(bridge);
    let text = std::fs::read_to_string(journal.join("clean_close")).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&text).unwrap(),
        serde_json::json!({ "runtime_epoch": epoch })
    );
    let bridge = super::HostBridge::open(&journal, None, Clock::default()).unwrap();
    assert!(bridge.host().previous_run_clean());
    assert!(!journal.join("clean_close").exists());
    assert!(bridge.host_error().is_none());
    drop(bridge);
    let bridge = super::HostBridge::open(&journal, None, Clock::default()).unwrap();
    assert!(
        !bridge.host().previous_run_clean(),
        "the last run didn't stop in order"
    );
}

#[test]
fn classification_follows_section_6() {
    use super::super::broker::WriteOutcome;
    use crate::session_protocol::host::DispatchReport;
    let outcome = |ok, dropped, no_effect| WriteOutcome {
        seq: 0,
        ok,
        dropped,
        no_effect,
        consumed: false,
        error: None,
    };
    assert_eq!(super::classify(&outcome(true, false, false)), None);
    assert_eq!(
        super::classify(&outcome(false, true, false)),
        Some(DispatchReport::FailedNoEffect)
    );
    assert_eq!(
        super::classify(&outcome(false, false, true)),
        Some(DispatchReport::FailedNoEffect)
    );
    assert_eq!(
        super::classify(&outcome(false, false, false)),
        Some(DispatchReport::FailedAfterPossibleEffect)
    );
}

#[test]
fn the_submitter_hears_the_turns_real_outcome() {
    let env = super::complete_envelope(
        "c1",
        "ses-aaaaaaaaaaaa",
        None,
        "r1".into(),
        Some("t1".into()),
        crate::chat::adapter::Outcome::Interrupted,
    );
    assert_eq!(env.op, "complete");
    assert_eq!(env.body["outcome"], "interrupted");
    assert_eq!(env.body["turnId"], "t1");
}

#[tokio::test]
async fn repeated_reclaims_never_push_the_worker_epoch_past_the_block() {
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let mut bridge =
        super::HostBridge::open(&dir.path().join("journal"), None, Clock::default()).unwrap();
    let session = broker_session(dir.path()).await;
    let sid = session.id.clone();
    let mut sessions = std::collections::BTreeMap::new();
    sessions.insert(sid.clone(), session);
    let mut app = App::new();
    app.hosted = Some(Default::default());
    app.astation_reconnect = false;
    bridge.tick(&mut app, &mut sessions, false);
    // Local writes in flight (a mark task's prompt, typing) are never dropped
    // by a reclaim without a remote lease.
    sessions.get_mut(&sid).unwrap().write(b"keep me\n").unwrap();
    for _ in 0..(2 * super::LEASE_EPOCH_BLOCK) {
        bridge
            .local_input(&sid, Vec::new(), &app.astation_client, &mut sessions)
            .unwrap();
    }
    assert_eq!(sessions[&sid].input_epoch(), 0);
}

#[test]
fn a_new_identity_on_the_link_still_moves_the_host() {
    local(async {
        let dir = short_dir();
        profile(&dir.path().join("profile"), true);
        // Started unpaired; the verified link names the identity, and the
        // session host restarts under it over the same journal with no
        // attachment on the link: epoch 1 at start, 2 for the new identity.
        let mut rt = Runtime::start_with(dir, "rt.sock", false).await;
        let epoch = rt.dir.path().join("state/journal/runtime_epoch");
        let read = || std::fs::read_to_string(&epoch).unwrap_or_default();
        tokio::time::timeout(WAIT, async {
            while read().trim() != "2" {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the link's identity never moved the host: epoch {}", read()));
        // The link itself still gets no session.
        let id = rt.peer.request("hello", json!({"revision": 8}));
        let refused = rt.peer.reply(&id).await;
        assert_eq!(refused["code"], "unsupported_version", "{refused}");
        assert_eq!(refused["revision"], 9, "{refused}");
        // Nothing moves it again while the link stays.
        rt.peer.drain(Duration::from_millis(300)).await;
        assert_eq!(read().trim(), "2");
        rt.shutdown().await;
    });
}

/// The first receipt of `rid` past accepted/executing.
async fn final_receipt(peer: &mut Peer, rid: &str) -> Value {
    let rid = rid.to_string();
    let at = peer
        .wait_from(0, move |v| {
            is_session(v, "receipt")
                && v["data"]["request_id"] == rid.as_str()
                && v["data"]["state"] != "accepted"
                && v["data"]["state"] != "executing"
        })
        .await;
    peer.seen[at]["data"].clone()
}

/// An agent writing every byte its terminal delivers to `input`.
fn recording_agent(dir: &Path, input: &Path) -> PathBuf {
    script(
        dir,
        "recording-agent",
        &format!(
            "stty raw -echo\nprintf 'READY\\r\\n'\nexec cat > '{}'",
            input.display()
        ),
    )
}

/// Esc is written only while a turn is known to run: Claude ready and
/// Codex before its first prompt (status unknown) complete at once with
/// nothing written; Codex without chat (its hooks off) has no turn state:
/// interrupts and prompts are refused with the reason, and its descriptor
/// offers terminal-v1 only.
#[test]
fn interrupts_write_esc_only_while_a_turn_is_known_to_run() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let claude = rt.launch(&mut client, "claude", &fake_claude(), None).await;
        let unknown_input = rt.dir.path().join("codex-unknown.input");
        let agent = recording_agent(rt.dir.path(), &unknown_input);
        let codex = rt.launch(&mut client, "codex", &agent, None).await;
        let off_input = rt.dir.path().join("codex-off.input");
        let off_agent = script(
            rt.dir.path(),
            "recording-agent-off",
            &format!(
                "stty raw -echo\nprintf 'READY\\r\\n'\nexec cat > '{}'",
                off_input.display()
            ),
        );
        client
            .send(&ClientMsg::Launch {
                provider: "codex".into(),
                args: vec![],
                cwd: rt.dir.path().to_path_buf(),
                env: LaunchEnv(vec![
                    ("PATH".into(), "/usr/bin:/bin".into()),
                    ("CODEX_CLI_BIN".into(), off_agent.display().to_string()),
                    (crate::runtime::broker::NO_CODEX_HOOKS.into(), "1".into()),
                ]),
                rows: 24,
                cols: 80,
            })
            .await
            .unwrap();
        let off = expect(&mut client, |m| match m {
            RuntimeMsg::Launched { session } => Some(session),
            RuntimeMsg::Error { text, .. } => panic!("launch failed: {text}"),
            _ => None,
        })
        .await;
        let peer = &mut rt.peer;
        peer.hello().await;
        assert_eq!(
            listed(peer, &codex.id).await["capabilities"],
            json!(["terminal-v1", "chat-v1"])
        );
        assert_eq!(
            listed(peer, &off.id).await["capabilities"],
            json!(["terminal-v1"])
        );
        open_chat(peer, "conv-1", &claude.id, &claude.generation).await;
        let mut ids = Vec::new();
        for session in [&claude, &codex, &off] {
            let epoch = peer.acquire(&session.id, &session.generation).await;
            let request_id = uuid::Uuid::new_v4().to_string();
            let id = peer.request(
                "submit",
                json!({"binding": peer.binding(&session.id, &session.generation, Some(epoch)),
                       "request_id": request_id, "kind": "interrupt", "payload": {}}),
            );
            assert_eq!(peer.reply(&id).await["state"], "accepted");
            ids.push(request_id);
        }
        for rid in &ids[..2] {
            let done = final_receipt(peer, rid).await;
            assert_eq!(done["state"], "completed", "{done}");
            assert_eq!(done["detail"], "no turn was running");
        }
        let refused = final_receipt(peer, &ids[2]).await;
        assert_eq!(refused["state"], "rejected", "{refused}");
        assert_eq!(refused["detail"], "no turn state; use the terminal");
        // A prompt to the session without chat: refused, with the reason.
        let epoch = peer.acquire(&off.id, &off.generation).await;
        let request_id = uuid::Uuid::new_v4().to_string();
        let id = peer.request(
            "submit",
            json!({"binding": peer.binding(&off.id, &off.generation, Some(epoch)),
                   "request_id": request_id, "kind": "prompt", "payload": {"text": "hi"}}),
        );
        peer.reply(&id).await;
        let refused = final_receipt(peer, &request_id).await;
        assert_eq!(refused["state"], "rejected", "{refused}");
        assert_eq!(
            refused["detail"],
            "chat is not available for this agent; use the terminal"
        );
        // Neither Codex got a byte.
        peer.drain(Duration::from_millis(300)).await;
        for input in [&unknown_input, &off_input] {
            assert_eq!(std::fs::read(input).unwrap_or_default(), b"", "{input:?}");
        }
        rt.shutdown().await;
    });
}

/// Every host refuses an r8 `hello` on its link (session-v1 "No r8
/// admission"): one with no device list answers the link as a pinned host
/// does (`a_pinned_hosts_link_answers_without_a_session`), the `hello`'s
/// detail naming the missing pin, and runtime.log said why at the start.
#[test]
fn an_unpinned_host_refuses_r8_and_names_the_missing_pin() {
    use super::R8_REFUSED_NO_PIN;
    local(async {
        super::NO_LIST_SAID.with(|said| said.set(0));
        let mut rt = Runtime::start(true).await;
        let peer = &mut rt.peer;
        let sent = [
            peer.request("hello", json!({"revision": 8})),
            peer.request("hello", json!({"revision": 9})),
            peer.request("hello", json!({})),
            peer.request("list", json!({})),
        ];
        // A hello (any revision, or none): `unsupported_version`, revision 9,
        // and why: no device list.
        for (n, id) in sent[..3].iter().enumerate() {
            let r = peer.reply(id).await;
            assert_eq!(
                (r["op"].as_str(), r["code"].as_str()),
                (Some("error"), Some("unsupported_version")),
                "hello {n}: {r}"
            );
            assert_eq!(r["revision"], 9, "hello {n}: {r}");
            assert_eq!(r["detail"], R8_REFUSED_NO_PIN, "hello {n}: {r}");
            assert_eq!(r["re"], id.as_str());
        }
        // A `list` before any hello: the same code, no revision or detail.
        let r = peer.reply(&sent[3]).await;
        assert_eq!(
            (r["op"].as_str(), r["code"].as_str()),
            (Some("error"), Some("unsupported_version")),
            "list: {r}"
        );
        assert!(
            r.get("revision").is_none() && r.get("detail").is_none(),
            "list: {r}"
        );
        assert_eq!(r["re"], sent[3].as_str());
        // A terminal `subscribe` and a chat `open`: a session `error`
        // `unsupported_version`, nothing more, in the order sent.
        peer.send(json!({"type": "terminal", "data": {
            "v": 1, "op": "subscribe", "terminal_id": "ses-aaaaaaaaaaaa"}}));
        peer.send(json!({"type": "agentChat", "data": {
            "v": 1, "op": "open", "conversationId": "c1", "agentId": "ses-aaaaaaaaaaaa"}}));
        let from = peer.seen.len();
        peer.drain(Duration::from_millis(800)).await;
        let later: Vec<&Value> = peer.seen[from..].iter().collect();
        assert_eq!(later.len(), 2, "{later:#?}");
        for r in later {
            assert_eq!(r["type"], "session", "{r}");
            let d = &r["data"];
            assert_eq!(
                (d["op"].as_str(), d["code"].as_str()),
                (Some("error"), Some("unsupported_version")),
                "{r}"
            );
            for absent in ["re", "revision", "detail"] {
                assert!(d.get(absent).is_none(), "{absent} in {r}");
            }
        }
        // runtime.log: the start line, once.
        assert_eq!(super::NO_LIST_SAID.with(std::cell::Cell::get), 1);
        rt.shutdown().await;
    });
}

/// runtime.log says why a paired host serves no remote session: once when
/// the runtime starts with no device list (not again at every pass or
/// refused `hello`), never on a host with a list, once more when that list
/// goes away while the host is still paired, and never on a host that isn't
/// paired (`atem pair verify` would answer "Not paired").
#[test]
fn the_runtime_says_why_once_at_start() {
    use super::R8_REFUSED;
    let said = || super::NO_LIST_SAID.with(std::cell::Cell::get);
    local(async {
        super::NO_LIST_SAID.with(|n| n.set(0));
        let mut rt = Runtime::start(true).await;
        for _ in 0..3 {
            let id = rt.peer.request("hello", json!({"revision": 8}));
            rt.peer.reply(&id).await;
        }
        rt.peer.drain(Duration::from_millis(500)).await;
        assert_eq!(said(), 1, "once at start");
        rt.shutdown().await;
    });
    local(async {
        super::NO_LIST_SAID.with(|n| n.set(0));
        let mut rt = Runtime::start_pinned().await;
        let id = rt.peer.request("hello", json!({"revision": 8}));
        assert_eq!(rt.peer.reply(&id).await["detail"], R8_REFUSED);
        assert_eq!(said(), 0, "a host with a list");
        // The list goes away, the pairing stays: its files removed as
        // `atem unpair` removes them (the runtime journal's mirror of its
        // applied head, which this sandbox keeps elsewhere, first).
        std::fs::remove_file(rt.dir.path().join("state/journal/membership_applied")).unwrap();
        let profile = crate::paths::ProfilePaths::in_dir(&rt.dir.path().join("profile"));
        crate::session_protocol::membership::forget_on_unpair(&profile.pairing).unwrap();
        tokio::time::timeout(WAIT, async {
            while said() == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the list went away unsaid");
        // Unlock custody's Station link (every build since the cutover)
        // loses its identity with the list: the link reconnects (§11.4 "An
        // identity change"), which this sandbox never does.
        until_link_closed(&mut rt.peer).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(said(), 1, "once when the list went away");
        rt.shutdown().await;
    });
    local(async {
        super::NO_LIST_SAID.with(|n| n.set(0));
        // Not paired: no pairing record (unpaired before the start), no list.
        let rt = Runtime::start_prepared(true, |profile| {
            crate::pairing::unpair(&crate::profile::Sources::in_dir(profile)).unwrap();
        })
        .await;
        // The runtime is up (its welcome), its start long past.
        let _client = rt.client().await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(said(), 0, "an unpaired host");
        rt.shutdown().await;
    });
}

/// The link carries no session authority on any host (session-v1 "No r8
/// admission"): 24 h on the monotonic clock never drops it, a host without a
/// device list included (each r9 channel has its own lifetime, §R9.7a).
#[test]
fn the_link_has_no_authorization_deadline() {
    local(async {
        let mut rt = Runtime::start(true).await;
        let id = rt.peer.request("hello", json!({"revision": 8}));
        let refused = rt.peer.reply(&id).await;
        assert_eq!(refused["code"], "unsupported_version", "{refused}");
        let day = 24 * 60 * 60 * 1000;
        rt.clock.skip(day + 1);
        let closed = tokio::time::timeout(Duration::from_millis(1_500), async {
            while rt.peer.from_atem.recv().await.is_some() {}
        })
        .await;
        assert!(closed.is_err(), "the link was dropped at 24 h");
        rt.shutdown().await;
    });
}

/// Astation's message `status` on the link itself (never in a channel).
fn link_status(status: &str, data: &[(&str, &str)]) -> String {
    serde_json::to_string(&crate::websocket_client::AstationMessage::StatusUpdate {
        status: status.into(),
        data: data
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    })
    .unwrap()
}

/// `astation_id` challenges the open socket again (challenge `c`, 64
/// times), as Astation does when a manager re-checks the host.
fn challenge_again(to_atem: &mpsc::UnboundedSender<String>, astation_id: &str, c: &str) {
    let challenge = c.repeat(64);
    to_atem
        .send(link_status(
            "auth_required",
            &[
                ("astation_id", astation_id),
                ("challenge", &challenge),
                ("transport", "relay"),
                ("protocol", "2"),
            ],
        ))
        .unwrap();
}

/// Atem's answer to a challenge: its `auth` (the saved session's proof).
fn is_auth(v: &Value) -> bool {
    v["type"] == "statusUpdate" && v["data"]["status"] == "auth"
}

/// Any channel close Atem sent in `seen` (normalized: `channel_closed`).
fn channel_closes(peer: &Peer) -> Vec<Value> {
    peer.seen
        .iter()
        .filter(|v| v["type"] == "channel_closed")
        .cloned()
        .collect()
}

/// Everything until Atem closes the link (within [`WAIT`]).
async fn until_link_closed(peer: &mut Peer) {
    tokio::time::timeout(WAIT, async {
        while let Some(message) = peer.from_atem.recv().await {
            peer.receive(message);
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the link stayed open: {:#?}", peer.seen));
}

/// Session-v1 R9.7a item 6 as amended (Atem's amendment at Astation's
/// request, #120 7669966860): Astation re-authenticates the link
/// (`auth_required` on the open socket, as when a manager re-checks the
/// host) for the same pinned Astation, the pairing and the host's identity
/// unchanged. The link's r9 channel is kept: no `close{closed}`, its
/// attachment, lease and terminal stream stay, and it is served while
/// Atem waits for Astation's answer and after it (its input written, its
/// lease renewed, the registry naming it the controller).
#[test]
fn an_unchanged_re_authentication_keeps_the_links_channels() {
    local(async {
        // The relay link (a paired host's only link since the owner's
        // decision of 2026-12-20), as the Mac's re-check comes on.
        let mut rt = Runtime::start_pinned_tweaked(|app| {
            app.astation_client
                .set_via_for_test(crate::websocket_client::LinkVia::Relay {
                    label: "relay".into(),
                })
        })
        .await;
        let mut client = rt.client().await;
        let agent = echo_agent(rt.dir.path());
        let session = rt.launch(&mut client, "codex", &agent, None).await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        let peer = &mut rt.peer;
        peer.hello().await;
        peer.terminal("subscribe", &sid, &pg, json!({}), None);
        let attached = peer.wait(|v| is_terminal(v, "attached")).await;
        let stream = attached["data"]["stream_id"].as_str().unwrap().to_string();
        screen_until(peer, &sid, &pg, "READY").await;
        let epoch = peer.acquire(&sid, &pg).await;
        // Input under the lease, written; then the lease renewed.
        async fn served(peer: &mut Peer, at: (&str, &str, &str), n: u64, text: &str, epoch: u64) {
            let (sid, pg, stream) = at;
            peer.terminal(
                "input",
                sid,
                pg,
                json!({"stream_id": stream, "sequence": n,
                       "bytes": STANDARD.encode(format!("{text}\r"))}),
                Some(epoch),
            );
            let written = peer.wait(|v| is_terminal(v, "written")).await;
            assert_eq!(written["data"]["sequence"], n, "{written}");
            assert_eq!(written["data"]["error"], Value::Null, "{written}");
            screen_until(peer, sid, pg, text).await;
            let id = peer.request(
                "renew",
                json!({"binding": peer.binding(sid, pg, Some(epoch))}),
            );
            let renewed = peer.reply(&id).await;
            assert_eq!(renewed["op"], "lease", "{renewed}");
            assert_eq!(renewed["binding"]["lease_epoch"], epoch, "{renewed}");
        }
        served(peer, (&sid, &pg, &stream), 0, "BEFORE", epoch).await;
        // Astation challenges the open socket again and holds its answer.
        challenge_again(&peer.to_atem, ASTATION, "b");
        let proof = peer.wait(is_auth).await;
        assert_eq!(proof["data"]["data"]["session_id"], "session-1", "{proof}");
        // The window: the channel is served; `status` says Astation is
        // authenticating the link again, the link up.
        served(peer, (&sid, &pg, &stream), 1, "IN-THE-WINDOW", epoch).await;
        assert_eq!(listed(peer, &sid).await["controller"]["lease_epoch"], epoch);
        let status = runtime_status(&mut client).await;
        assert!(status.reauthenticating && !status.astation, "{status:?}");
        assert_eq!(
            status.transport,
            Some(crate::runtime::protocol::Transport::Relay),
            "{status:?}"
        );
        assert!(!status.retrying, "{status:?}");
        // Astation accepts the proof: the same channel goes on.
        let peer = &mut rt.peer;
        peer.to_atem
            .send(link_status("authenticated", &[("method", "session_proof")]))
            .unwrap();
        peer.drain(Duration::from_millis(500)).await;
        served(peer, (&sid, &pg, &stream), 2, "AFTER", epoch).await;
        assert_eq!(listed(peer, &sid).await["controller"]["lease_epoch"], epoch);
        assert!(channel_closes(peer).is_empty(), "{:#?}", peer.seen);
        let status = runtime_status(&mut client).await;
        assert!(status.astation && !status.reauthenticating, "{status:?}");
        rt.shutdown().await;
    });
}

/// A re-authentication whose link names another host identity than the
/// host runs under (here the device verified under another account
/// meanwhile) ends the link's channels once Astation accepts it: each
/// live handle gets `close{closed}` on the same socket, before anything
/// is served under the new identity, then the socket reconnects (unlock
/// custody's Station link). Nothing ends while Astation is still to answer:
/// the identity is read with its answer.
#[test]
fn a_re_authentication_under_another_host_identity_ends_the_links_channels() {
    use crate::runtime::test_r9::Next;
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let profile = rt.dir.path().join("profile");
        let log = rt.peer.pinned.take().unwrap();
        let peer = &mut rt.peer;
        let to_atem = peer.to_atem.clone();
        let mut channels = ChannelPeer::default();
        let mut link = Link::new(&peer.to_atem, &mut peer.from_atem, &mut peer.seen);
        let mut attached = channels
            .open(&mut link, "mac-1", &log, DEVICE, test_r9::mac_identity())
            .await
            .unwrap_or_else(|e| panic!("refused: {e:?}"));
        let list = || {
            json!({"type": "session", "data": {"v": 1, "op": "list",
                "id": uuid::Uuid::new_v4().to_string()}})
        };
        let is_sessions = |next: &Next| {
            matches!(next, Next::Events(events) if events.iter().any(|e| matches!(e,
                Event::Session(m) if matches!(m.op, atem_client::session::wire::Op::Sessions { .. }))))
        };
        challenge_again(&to_atem, ASTATION, "b");
        // Served in the window, nothing ended yet.
        let request = list();
        channels.send(&link, "mac-1", &mut attached, &request);
        let next = channels.next(&mut link, "mac-1", &mut attached, WAIT).await;
        assert!(is_sessions(&next), "{next:?}");
        // The device's verification now names another account.
        let entry = json!({
            "device_id": DEVICE, "data_account": "acct-other", "sign_gen": 1,
            "astation_sign_pub": "", "astation_enc_pub": "", "recovery_sign_pub": "",
            "device_pub": "", "device_sign_pub": "", "unlock_auth_pub": "",
            "safety_code": "", "epoch_floor": 0, "account_state": null, "account_epoch": 0,
        });
        crate::paths::write_test_file(
            &crate::paths::CredPaths::in_dir(&profile).trust,
            json!({"version":1,"astations":{ASTATION: entry}}).to_string(),
        );
        to_atem
            .send(link_status("authenticated", &[("method", "session_proof")]))
            .unwrap();
        match channels.next(&mut link, "mac-1", &mut attached, WAIT).await {
            Next::Closed(reason) => assert_eq!(reason.as_deref(), Some("closed")),
            other => panic!("the channel outlived the identity change: {other:?}"),
        }
        drop(link);
        // Then the socket itself goes (§11.4 "An identity change": unlock
        // custody's Station link, in every build since the cutover), so the
        // next link is authenticated under the new identity; nothing more
        // of the channel came before it.
        let from = rt.peer.seen.len();
        until_link_closed(&mut rt.peer).await;
        assert!(
            !rt.peer.seen[from..]
                .iter()
                .any(|v| v["type"] == "channel" && v["event"] == "frame"),
            "{:#?}",
            &rt.peer.seen[from..]
        );
        rt.shutdown().await;
    });
}

/// The runtime's `status`, asked as `atem status` asks it.
async fn runtime_status(client: &mut RuntimeClient) -> crate::runtime::protocol::RuntimeStatus {
    client.send(&ClientMsg::Status).await.unwrap();
    expect(client, |m| match m {
        RuntimeMsg::Status { status } => Some(status),
        _ => None,
    })
    .await
}

/// The device list pinned again (here in the next trust generation) or
/// removed (`atem unpair`, its `reload` included) while Astation
/// authenticates the link again: the link's channels end then, each live
/// handle's `close{closed}` on the same socket, before Astation answers.
/// The unpair also drops the link, the window with it, never waiting for
/// Astation's answer or its 15 s.
#[test]
fn a_re_pin_or_an_unpair_in_the_window_ends_the_links_channels() {
    for unpair in [false, true] {
        local(async move {
            let mut rt = Runtime::start_pinned().await;
            let mut client = rt.client().await;
            let profile = rt.dir.path().join("profile");
            let paths = crate::paths::ProfilePaths::in_dir(&profile);
            let peer = &mut rt.peer;
            peer.hello().await;
            challenge_again(&peer.to_atem, ASTATION, "b");
            peer.wait(is_auth).await;
            if unpair {
                // As `atem unpair` removes them (the runtime journal's
                // mirror of the applied head, kept elsewhere here, first).
                std::fs::remove_file(rt.dir.path().join("state/journal/membership_applied"))
                    .unwrap();
                crate::session_protocol::membership::forget_on_unpair(&paths.pairing).unwrap();
                crate::pairing::unpair(&crate::profile::Sources::in_dir(&profile)).unwrap();
            } else {
                test_r9::pin_list(&paths, ACCOUNT, DEVICE, TRUST_GEN + 1);
            }
            let peer = &mut rt.peer;
            let closed = peer.wait(|v| v["type"] == "channel_closed").await;
            assert_eq!(closed["reason"], "closed", "unpair {unpair}: {closed}");
            if unpair {
                let started = Instant::now();
                client.send(&ClientMsg::Reload).await.unwrap();
                until_link_closed(&mut rt.peer).await;
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "dropped by the reload, not at the re-authentication's deadline"
                );
            }
            rt.shutdown().await;
        });
    }
}

/// A `reload` (`atem logout`, say) while Astation authenticates the link
/// again: the link is still the live one, so it is kept with its channel
/// (no parallel connect replaces it), and served after Astation answers.
#[test]
fn a_reload_in_the_window_keeps_the_link_and_its_channels() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let peer = &mut rt.peer;
        peer.hello().await;
        challenge_again(&peer.to_atem, ASTATION, "b");
        peer.wait(is_auth).await;
        client.send(&ClientMsg::Reload).await.unwrap();
        expect(&mut client, |m| {
            matches!(m, RuntimeMsg::Notice { text } if text == "Reloaded").then_some(())
        })
        .await;
        let peer = &mut rt.peer;
        let id = peer.request("list", json!({}));
        assert_eq!(peer.reply(&id).await["op"], "sessions");
        peer.to_atem
            .send(link_status("authenticated", &[("method", "session_proof")]))
            .unwrap();
        peer.drain(Duration::from_millis(500)).await;
        let id = peer.request("list", json!({}));
        assert_eq!(peer.reply(&id).await["op"], "sessions");
        assert!(channel_closes(peer).is_empty(), "{:#?}", peer.seen);
        rt.shutdown().await;
    });
}

/// A re-authentication that fails ends the link's channels with the link:
/// Astation's denial, and a challenge from another Astation than the
/// pinned one (never answered), close the socket (link loss, R9.7a item
/// 6) for the normal reconnect.
#[test]
fn a_failed_re_authentication_ends_the_links_channels_with_the_socket() {
    for foreign in [false, true] {
        local(async move {
            let mut rt = Runtime::start_pinned().await;
            let peer = &mut rt.peer;
            peer.hello().await;
            if foreign {
                challenge_again(&peer.to_atem, "astation-impostor", "b");
            } else {
                challenge_again(&peer.to_atem, ASTATION, "b");
                peer.wait(is_auth).await;
                peer.to_atem
                    .send(link_status(
                        "auth",
                        &[("status", "denied"), ("message", "revoked")],
                    ))
                    .unwrap();
            }
            until_link_closed(peer).await;
            assert!(
                !peer.seen.iter().any(is_auth) || !foreign,
                "answered a foreign Astation: {:#?}",
                peer.seen
            );
            rt.shutdown().await;
        });
    }
}

/// `atem unpair` took effect without telling the runtime (no `reload`
/// delivered): the broker notices the changed pairing on its own and drops
/// the link.
#[test]
fn a_changed_pairing_drops_the_link_without_a_reload() {
    local(async {
        let mut rt = Runtime::start(true).await;
        // The link is served (its hello refused: it carries no session).
        let id = rt.peer.request("hello", json!({"revision": 8}));
        assert_eq!(rt.peer.reply(&id).await["code"], "unsupported_version");
        let profile = crate::profile::Sources::in_dir(&rt.dir.path().join("profile"));
        crate::pairing::unpair(&profile).unwrap();
        tokio::time::timeout(WAIT, async {
            while rt.peer.from_atem.recv().await.is_some() {}
        })
        .await
        .expect("the link of a removed pairing stayed open");
        rt.shutdown().await;
    });
}

/// Every message `client` gets within `time`.
async fn collect(client: &mut RuntimeClient, time: Duration) -> Vec<RuntimeMsg> {
    let mut messages = Vec::new();
    let deadline = tokio::time::Instant::now() + time;
    while let Ok(Ok(Some(message))) = tokio::time::timeout_at(deadline, client.recv()).await {
        messages.push(message);
    }
    messages
}

async fn attach_client(
    client: &mut RuntimeClient,
    sid: &str,
    rows: u16,
    cols: u16,
) -> SessionSummary {
    client
        .send(&ClientMsg::Attach {
            session_id: sid.to_string(),
            rows,
            cols,
        })
        .await
        .unwrap();
    expect(client, |m| match m {
        RuntimeMsg::Attached { session, .. } => Some(session),
        _ => None,
    })
    .await
}

#[test]
fn a_local_paste_is_written_whole_while_astation_types() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let typed = rt.dir.path().join("typed.bin");
        // Raw, bracketed paste on: records every byte it is typed.
        let agent = script(
            rt.dir.path(),
            "recorder",
            &format!(
                "stty raw -echo\nprintf '\\033[?2004hREADY\\r\\n'\nexec cat > '{}'",
                typed.display()
            ),
        );
        let session = rt.launch(&mut client, "codex", &agent, None).await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        let peer = &mut rt.peer;
        peer.hello().await;
        peer.terminal("subscribe", &sid, &pg, json!({}), None);
        let attached = peer.wait(|v| is_terminal(v, "attached")).await;
        let stream = attached["data"]["stream_id"].as_str().unwrap().to_string();
        screen_until(peer, &sid, &pg, "READY").await;
        attach_client(&mut client, &sid, 24, 80).await;

        // Astation holds the lease and types.
        let epoch = peer.acquire(&sid, &pg).await;
        let remote = STANDARD.encode([b'R'; 1000]);
        for sequence in 0..4 {
            peer.terminal(
                "input",
                &sid,
                &pg,
                json!({"stream_id": stream, "sequence": sequence, "bytes": remote}),
                Some(epoch),
            );
        }
        // A local paste larger than one input, while Astation keeps
        // taking the lease back and typing.
        let text = "P".repeat(40 * 1024);
        client
            .send(&ClientMsg::Paste {
                session_id: sid.clone(),
                bytes: STANDARD.encode(&text),
            })
            .await
            .unwrap();
        let peer = &mut rt.peer;
        for round in 0..5u64 {
            let id = peer.request(
                "acquire",
                json!({"binding": peer.binding(&sid, &pg, None), "takeover": false}),
            );
            let lease = peer.reply(&id).await;
            if lease["op"] == "lease" {
                let epoch = lease["binding"]["lease_epoch"].as_u64().unwrap();
                peer.terminal(
                    "input",
                    &sid,
                    &pg,
                    json!({"stream_id": stream, "sequence": 10 + round, "bytes": remote}),
                    Some(epoch),
                );
            }
        }
        let changed = peer
            .wait_from(0, |v| {
                is_session(v, "lease_changed") && v["data"]["reason"] == "local_input"
            })
            .await;
        assert!(changed > 0);
        let expected = format!("\x1b[200~{text}\x1b[201~");
        tokio::time::timeout(WAIT, async {
            loop {
                let written = std::fs::read(&typed).unwrap_or_default();
                if String::from_utf8_lossy(&written).contains("\x1b[201~") {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the paste never arrived");
        tokio::time::sleep(Duration::from_millis(500)).await;
        let written = String::from_utf8(std::fs::read(&typed).unwrap()).unwrap();
        // Intact and contiguous: no remote byte inside it.
        assert!(
            written.contains(&expected),
            "the paste was split or interleaved"
        );
        assert_eq!(written.matches('P').count(), text.len());
        rt.shutdown().await;
    });
}

#[test]
fn a_local_resize_under_a_remote_lease_waits_for_the_reclaim() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let agent = echo_agent(rt.dir.path());
        let session = rt.launch(&mut client, "codex", &agent, None).await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        let peer = &mut rt.peer;
        peer.hello().await;
        peer.terminal("subscribe", &sid, &pg, json!({}), None);
        peer.wait(|v| is_terminal(v, "attached")).await;
        screen_until(peer, &sid, &pg, "READY").await;
        let attached = attach_client(&mut client, &sid, 24, 80).await;
        assert_eq!((attached.rows, attached.cols), (24, 80));
        peer.acquire(&sid, &pg).await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        // The remote controller owns the size: a local resize is kept for later.
        client
            .send(&ClientMsg::Resize {
                session_id: sid.clone(),
                rows: 30,
                cols: 100,
            })
            .await
            .unwrap();
        let heard = collect(&mut client, Duration::from_millis(500)).await;
        assert!(
            !heard
                .iter()
                .any(|m| matches!(m, RuntimeMsg::Attached { session, .. } if session.rows == 30)),
            "{heard:?}"
        );
        client.send(&ClientMsg::List).await.unwrap();
        let sessions = expect(&mut client, |m| match m {
            RuntimeMsg::Sessions { sessions } => Some(sessions),
            _ => None,
        })
        .await;
        let listed = sessions.iter().find(|s| s.id == sid).unwrap();
        assert_eq!((listed.rows, listed.cols), (24, 80));

        // Reclaim: the local size applies.
        client
            .send(&ClientMsg::Reclaim {
                session_id: sid.clone(),
            })
            .await
            .unwrap();
        let session = expect(&mut client, |m| match m {
            RuntimeMsg::Attached { session, .. } if session.rows == 30 => Some(session),
            _ => None,
        })
        .await;
        assert_eq!((session.rows, session.cols), (30, 100));
        rt.shutdown().await;
    });
}

// ── Approvals (§6a): the real hook script under a fake agent ──

/// `tests/fixtures/approvals/fake-agent.py`: runs the real permission hook.
fn approval_agent() -> PathBuf {
    python_ready();
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/approvals/fake-agent.py");
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    if perms.mode() & 0o111 != 0o111 {
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
    }
    path
}

/// The fake agent's next tool call `n` needing permission.
fn ask(fake: &Path, n: u32, request: Value) {
    let tmp = fake.join(format!("tmp-ask-{n}"));
    std::fs::write(&tmp, request.to_string()).unwrap();
    std::fs::rename(&tmp, fake.join(format!("ask-{n}.json"))).unwrap();
}

fn npm_test() -> Value {
    json!({"tool_name": "Bash",
           "tool_input": {"command": "npm test\nnpm run lint", "description": "run the tests"},
           "permission_suggestions": [{"type": "addRules", "behavior": "allow",
               "rules": [{"toolName": "Bash", "ruleContent": "npm test:*"}],
               "destination": "localSettings"}]})
}

/// Waits until the fake agent's events show `line`.
async fn agent_event(fake: &Path, line: &str) {
    let events = fake.join("events");
    tokio::time::timeout(WAIT, async {
        loop {
            let text = std::fs::read_to_string(&events).unwrap_or_default();
            if text.lines().any(|l| l.trim_end() == line.trim_end()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "the agent never showed {line:?}: {}",
            std::fs::read_to_string(&events).unwrap_or_default()
        )
    });
}

/// Waits until the fake agent's terminal delivered exactly `bytes`.
async fn agent_input(fake: &Path, bytes: &[u8]) {
    let path = fake.join("input");
    tokio::time::timeout(WAIT, async {
        while std::fs::read(&path).unwrap_or_default() != bytes {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the agent's input: {:?}", std::fs::read(&path)));
}

/// An r9 sealed push hint (§R9.9) to the relay: `{"type":"relay","op":"push_hint",
/// "hints":[…]}`. What the hints say is sealed to each device; a test here
/// counts them and checks nothing readable leaks (`push_tests.rs` opens them).
fn is_hint(v: &Value) -> bool {
    v["type"] == "relay" && v["op"] == "push_hint"
}

/// A sealed hint of `approval_id` in `state` (`open` or `resolved`): its
/// signed body is plain, the tool and summary are sealed. Hints are resent
/// until acked, so waits name the state, never a count.
fn is_hint_of(v: &Value, approval_id: &str, state: &str) -> bool {
    is_hint(v)
        && v["hints"].as_array().is_some_and(|hints| {
            hints
                .iter()
                .any(|h| h["body"]["approval_id"] == approval_id && h["body"]["state"] == state)
        })
}

/// The index of the first such hint.
async fn hint_state(peer: &mut Peer, approval_id: &str, state: &str) -> usize {
    peer.wait_from(0, |v| is_hint_of(v, approval_id, state))
        .await
}

/// The chat-v1 card of `approval_id` in `state`.
fn is_card(v: &Value, approval_id: &str, state: &str) -> bool {
    is_chat(v, "message")
        && v["data"]["messageId"] == format!("approval-{approval_id}")
        && v["data"]["parts"][0]["kind"] == "approval"
        && v["data"]["parts"][0]["state"] == state
}

impl Runtime {
    /// Launches `provider` running the approval fake agent (control files
    /// in `fake`).
    async fn launch_approval_agent(
        &self,
        client: &mut RuntimeClient,
        provider: &str,
        fake: &Path,
    ) -> SessionSummary {
        self.launch_approval_agent_with(client, provider, fake, &[])
            .await
    }

    /// `launch_approval_agent` with more of the agent's environment.
    async fn launch_approval_agent_with(
        &self,
        client: &mut RuntimeClient,
        provider: &str,
        fake: &Path,
        extra: &[(&str, &str)],
    ) -> SessionSummary {
        let var = if provider == "claude" {
            "CLAUDE_CLI_BIN"
        } else {
            "CODEX_CLI_BIN"
        };
        let hook = crate::chat::codex::hook_command(&self.dir.path().join("run/approval-hook.sh"));
        client
            .send(&ClientMsg::Launch {
                provider: provider.into(),
                args: vec![],
                cwd: self.dir.path().to_path_buf(),
                env: LaunchEnv(
                    [
                        ("PATH".into(), "/usr/bin:/bin".into()),
                        (var.into(), approval_agent().display().to_string()),
                        ("FAKE_DIR".into(), fake.display().to_string()),
                        ("FAKE_CODEX_HOOK".into(), hook),
                    ]
                    .into_iter()
                    .chain(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())))
                    .collect(),
                ),
                rows: 24,
                cols: 80,
            })
            .await
            .unwrap();
        let session = expect(client, |m| match m {
            RuntimeMsg::Launched { session } => Some(session),
            RuntimeMsg::Error { text, .. } => panic!("launch failed: {text}"),
            _ => None,
        })
        .await;
        agent_event(fake, "started").await;
        session
    }
}

#[test]
fn an_approval_without_a_lease_holder_is_carded_pushed_and_answered_from_chat() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let fake = rt.dir.path().join("fake");
        let session = rt.launch_approval_agent(&mut client, "claude", &fake).await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        let peer = &mut rt.peer;
        peer.hello().await;
        assert_eq!(listed(peer, &sid).await["controller"], Value::Null);
        open_chat(peer, "conv-1", &sid, &pg).await;

        ask(&fake, 1, npm_test());
        let request = peer.wait(|v| is_session(v, "approval_request")).await["data"].clone();
        assert_eq!(request["session_id"], sid.as_str());
        assert_eq!(request["process_gen"], pg.as_str());
        assert_eq!(request["tool"], "Bash");
        assert_eq!(request["summary"], "npm test", "the first line only");
        let rules = request["always_rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["label"], "Allow Bash(npm test:*)");
        let aid = request["approval_id"].as_str().unwrap().to_string();
        // One sealed hint goes to the account's devices over the link: the
        // tool and summary are in it only sealed (the clear push is gone).
        let at = peer.wait_from(0, is_hint).await;
        let hint = peer.seen[at].to_string();
        assert!(
            !hint.contains("npm test") && !hint.contains("npm run lint"),
            "{hint}"
        );
        let body = &peer.seen[at]["hints"][0]["body"];
        assert_eq!(body["approval_id"], aid.as_str());
        assert_eq!(body["state"], "open");
        assert_eq!(body["recipient"]["device_id"], r9log::MAC);
        // The chat card, pending.
        let at = peer.wait_from(0, |v| is_card(v, &aid, "pending")).await;
        let card = peer.seen[at]["data"]["parts"][0].clone();
        assert_eq!(card["tool"], "Bash");
        assert_eq!(card["summary"], "npm test");
        assert_eq!(card["always_rules"], request["always_rules"]);
        assert!(card.get("reason").is_none(), "pending: no reason {card}");

        // r8 removed `acquire` on an answer: refused, nothing taken.
        let refused_id = uuid::Uuid::new_v4().to_string();
        peer.chat(
            "submit",
            "conv-1",
            &sid,
            &pg,
            json!({"generation": pg, "requestId": refused_id,
                   "approval": {"approval_id": aid, "decision": "allow_once", "acquire": true}}),
        );
        let refused = peer
            .wait(|v| is_session(v, "error") && v["data"]["code"] == "unsupported_version")
            .await;
        assert!(refused["data"].get("re").is_none(), "{refused}");
        assert_eq!(listed(peer, &sid).await["controller"], Value::Null);
        // r8 §G: answered from chat without the lease, which stays free.
        let request_id = uuid::Uuid::new_v4().to_string();
        peer.chat(
            "submit",
            "conv-1",
            &sid,
            &pg,
            json!({"generation": pg, "requestId": request_id,
                   "approval": {"approval_id": aid, "decision": "allow_once"}}),
        );
        let rid = request_id.clone();
        peer.wait(move |v| is_chat(v, "accepted") && v["data"]["requestId"] == rid.as_str())
            .await;
        agent_event(&fake, "answer 1 allow ").await;
        let rid = request_id.clone();
        let done = peer
            .wait(move |v| {
                (is_chat(v, "complete") || is_chat(v, "error"))
                    && v["data"]["requestId"] == rid.as_str()
            })
            .await;
        assert_eq!(done["data"]["op"], "complete", "{done}");
        let at = peer.wait_from(0, |v| is_card(v, &aid, "allowed")).await;
        // r8 `approval.card_reason`: the final card says why it closed.
        assert_eq!(
            peer.seen[at]["data"]["parts"][0]["reason"],
            "answered_remote"
        );
        // The resolution is a second sealed hint.
        hint_state(peer, &aid, "resolved").await;
        let closed = peer
            .seen
            .iter()
            .find(|v| is_session(v, "approval_closed"))
            .unwrap();
        assert_eq!(closed["data"]["reason"], "answered_remote");
        assert_eq!(listed(peer, &sid).await["controller"], Value::Null);
        rt.shutdown().await;
    });
}

#[test]
fn a_denial_carries_the_message_and_a_terminal_answer_resolves_the_push() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let fake = rt.dir.path().join("fake");
        let session = rt.launch_approval_agent(&mut client, "claude", &fake).await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        let peer = &mut rt.peer;
        peer.hello().await;
        listed(peer, &sid).await;
        open_chat(peer, "conv-1", &sid, &pg).await;
        let lease = peer.acquire(&sid, &pg).await;

        // The lease holder denies with a message: a session-v1 submission.
        ask(&fake, 1, npm_test());
        let request = peer.wait(|v| is_session(v, "approval_request")).await;
        let aid = request["data"]["approval_id"].as_str().unwrap().to_string();
        let request_id = uuid::Uuid::new_v4().to_string();
        let id = peer.request(
            "submit",
            json!({"binding": peer.binding(&sid, &pg, Some(lease)), "request_id": request_id,
                   "kind": "approval",
                   "payload": {"approval_id": aid, "decision": "deny",
                               "message": "use the staging config"}}),
        );
        assert_eq!(peer.reply(&id).await["state"], "accepted");
        agent_event(&fake, "answer 1 deny use the staging config").await;
        let rid = request_id.clone();
        let done = peer
            .wait(move |v| {
                is_session(v, "receipt")
                    && v["data"]["request_id"] == rid.as_str()
                    && !matches!(v["data"]["state"].as_str(), Some("accepted" | "executing"))
            })
            .await;
        assert_eq!(done["data"]["state"], "completed", "{done}");
        let at = peer.wait_from(0, |v| is_card(v, &aid, "denied")).await;
        assert_eq!(
            peer.seen[at]["data"]["parts"][0]["reason"],
            "answered_remote"
        );

        // Answered in the agent's own dialog first: the card and the push
        // resolve, and the hook gets no decision.
        ask(&fake, 2, npm_test());
        let from = peer.seen.len();
        let at = peer
            .wait_from(from, |v| is_session(v, "approval_request"))
            .await;
        let aid = peer.seen[at]["data"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        attach(&mut client, &sid).await;
        std::fs::write(fake.join("terminal-yes-2"), "").unwrap();
        // The tool ran: that ends nothing, but the attached frontend is told
        // how to say the dialog was answered.
        expect(&mut client, |m| {
            matches!(m, RuntimeMsg::Notice { text } if text == crate::runtime::worker_protocol::ANSWER_HINT)
                .then_some(())
        })
        .await;
        client
            .send(&ClientMsg::ApprovalsAnswered {
                session_id: sid.to_string(),
            })
            .await
            .unwrap();
        let a = aid.clone();
        let closed = peer
            .wait(move |v| {
                is_session(v, "approval_closed") && v["data"]["approval_id"] == a.as_str()
            })
            .await;
        assert_eq!(closed["data"]["reason"], "answered_terminal");
        hint_state(peer, &aid, "resolved").await;
        let at = peer
            .wait_from(0, |v| is_card(v, &aid, "answered_terminal"))
            .await;
        assert_eq!(
            peer.seen[at]["data"]["parts"][0]["reason"],
            "answered_terminal"
        );
        agent_event(&fake, "answer 2 none ").await;
        // A late answer is refused.
        let id = peer.request(
            "submit",
            json!({"binding": peer.binding(&sid, &pg, Some(lease)), "request_id": uuid::Uuid::new_v4().to_string(),
                   "kind": "approval",
                   "payload": {"approval_id": aid, "decision": "allow_once"}}),
        );
        assert_eq!(peer.reply(&id).await["code"], "stale_target");
        rt.shutdown().await;
    });
}

#[test]
fn input_to_codex_releases_its_waiting_hooks_first() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let fake = rt.dir.path().join("fake");
        let session = rt.launch_approval_agent(&mut client, "codex", &fake).await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        let peer = &mut rt.peer;
        peer.hello().await;
        listed(peer, &sid).await;

        // Local input: Codex hides its prompt while the hook waits, so the
        // hook is released first and the card closes `released`; the key
        // itself is consumed (the user never saw Codex's dialog).
        ask(
            &fake,
            1,
            json!({"tool_name": "shell", "tool_input": {"command": "cargo build"}}),
        );
        let request = peer.wait(|v| is_session(v, "approval_request")).await;
        let aid = request["data"]["approval_id"].as_str().unwrap().to_string();
        assert_eq!(
            request["data"]["always_rules"],
            json!([]),
            "Codex offers none"
        );
        // The open hint's signed body carries the expiry (300 s for Codex).
        let at = hint_state(peer, &aid, "open").await;
        let body = &peer.seen[at]["hints"][0]["body"];
        assert_eq!(
            body["expires_at"].as_u64().unwrap() - body["created_at"].as_u64().unwrap(),
            300_000
        );
        attach_client(&mut client, &sid, 24, 80).await;
        client.send(&ClientMsg::input(&sid, b"L")).await.unwrap();
        let peer = &mut rt.peer;
        let a = aid.clone();
        let closed = peer
            .wait(move |v| {
                is_session(v, "approval_closed") && v["data"]["approval_id"] == a.as_str()
            })
            .await;
        assert_eq!(closed["data"]["reason"], "released");
        agent_event(&fake, "answer 1 none ").await;
        hint_state(peer, &aid, "resolved").await;
        expect(&mut client, |m| match m {
            RuntimeMsg::Notice { text }
                if text == crate::runtime::worker_protocol::APPROVAL_HANDED_NOTICE =>
            {
                Some(())
            }
            _ => None,
        })
        .await;
        // The next key reaches Codex's own dialog.
        client.send(&ClientMsg::input(&sid, b"M")).await.unwrap();
        agent_input(&fake, b"M").await;
        let peer = &mut rt.peer;

        // The lease holder's terminal input releases it the same way.
        ask(
            &fake,
            2,
            json!({"tool_name": "shell", "tool_input": {"command": "cargo test"}}),
        );
        let from = peer.seen.len();
        let at = peer
            .wait_from(from, |v| is_session(v, "approval_request"))
            .await;
        let aid = peer.seen[at]["data"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        let lease = peer.acquire(&sid, &pg).await;
        peer.terminal("subscribe", &sid, &pg, json!({}), None);
        let attached = peer.wait(|v| is_terminal(v, "attached")).await;
        let stream = attached["data"]["stream_id"].as_str().unwrap().to_string();
        peer.terminal(
            "input",
            &sid,
            &pg,
            json!({"stream_id": stream, "sequence": 0, "bytes": STANDARD.encode("R")}),
            Some(lease),
        );
        let a = aid.clone();
        let closed = peer
            .wait(move |v| {
                is_session(v, "approval_closed") && v["data"]["approval_id"] == a.as_str()
            })
            .await;
        assert_eq!(closed["data"]["reason"], "released");
        // Acked as not written.
        let at = peer.wait_from(0, |v| is_terminal(v, "written")).await;
        let written = &peer.seen[at];
        assert_eq!(written["data"]["sequence"], 0);
        assert_eq!(
            written["data"]["error"],
            crate::runtime::worker_protocol::APPROVAL_HANDED
        );
        agent_event(&fake, "answer 2 none ").await;
        // The next one is written.
        peer.terminal(
            "input",
            &sid,
            &pg,
            json!({"stream_id": stream, "sequence": 1, "bytes": STANDARD.encode("S")}),
            Some(lease),
        );
        let from = peer.seen.len();
        let at = peer.wait_from(from, |v| is_terminal(v, "written")).await;
        assert_eq!(peer.seen[at]["data"]["sequence"], 1);
        assert_eq!(peer.seen[at]["data"]["error"], Value::Null);
        agent_input(&fake, b"MS").await;
        // Only the keys typed at Codex's own dialog reached it.
        let input = std::fs::read(fake.join("input")).unwrap_or_default();
        assert_eq!(input, b"MS", "{input:?}");
        let events = std::fs::read_to_string(fake.join("events")).unwrap();
        let lines: Vec<&str> = events.lines().collect();
        let at = |prefix: &str| lines.iter().position(|l| l.starts_with(prefix)).unwrap();
        let inputs: Vec<usize> = (0..lines.len())
            .filter(|i| lines[*i].starts_with("input "))
            .collect();
        assert_eq!(inputs.len(), 2, "{events}");
        assert!(at("answer 1 none") < inputs[0], "{events}");
        assert!(at("answer 2 none") < inputs[1], "{events}");
        rt.shutdown().await;
    });
}

/// Codex running the fake approval agent (`FAKE_DIR` = `fake`) in a worker
/// in this process: its input releases a waiting approval hook first.
async fn approval_codex(dir: &Path, fake: &Path) -> crate::runtime::broker::BrokerSession {
    use crate::runtime::adopt::SpawnRequest;
    let launcher = Launcher::InProcess(InProcess {
        state: dir.join("state"),
        socket_dir: dir.join("ws"),
        chat_root: dir.join("chat"),
    });
    let request = SpawnRequest {
        model: None,
        models: Vec::new(),
        session_id: crate::session::SessionId::new(),
        process_gen: uuid::Uuid::new_v4().to_string(),
        provider: crate::session::Provider::Codex,
        args: vec![],
        cwd: dir.to_path_buf(),
        rows: 24,
        cols: 80,
        workspace: None,
        no_repo_config: false,
        cred_rows: Default::default(),
        credentials: false,
        profile_id: None,
    };
    let hook = crate::chat::codex::hook_command(&dir.join("chat/approval-hook.sh"));
    let env = LaunchEnv(vec![
        ("PATH".into(), "/usr/bin:/bin".into()),
        (
            "CODEX_CLI_BIN".into(),
            approval_agent().display().to_string(),
        ),
        ("FAKE_DIR".into(), fake.display().to_string()),
        ("FAKE_CODEX_HOOK".into(), hook),
    ]);
    let (handle, created_at_ms) = launcher.spawn(request.clone(), env).await.unwrap();
    crate::runtime::broker::BrokerSession::launched(handle, &request, created_at_ms)
}

#[tokio::test]
async fn adoption_tells_the_worker_which_approvals_the_broker_knows() {
    use crate::runtime::worker_approvals::Event;
    let _sweep = HookSweep;
    let dir = short_dir();
    let fake = dir.path().join("fake");
    let mut session = approval_codex(dir.path(), &fake).await;
    agent_event(&fake, "started").await;
    ask(
        &fake,
        1,
        json!({"tool_name": "shell", "tool_input": {"command": "ls"}}),
    );
    // The worker reports it to this connection (as it did to a broker that
    // went away without answering).
    let worker_id = tokio::time::timeout(WAIT, async {
        loop {
            session.pump();
            if let Some(Event::Request { request_id, .. }) = session.take_approvals().pop() {
                return request_id;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("no approval request");
    let mut bridge =
        super::HostBridge::open(&dir.path().join("journal"), None, Clock::default()).unwrap();
    bridge.check_adoption(&mut session);
    agent_event(&fake, "answer 1 none ").await;
    // The worker closes it `released`.
    let closed = tokio::time::timeout(WAIT, async {
        loop {
            session.pump();
            if let Some(event) = session.take_approvals().pop() {
                return event;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("no close");
    assert_eq!(
        closed,
        Event::Closed {
            request_id: worker_id,
            reason: crate::session_protocol::wire::ApprovalCloseReason::Released
        }
    );
    assert!(bridge.open_approvals().is_empty());
    let _ = session.stop();
}

/// Claude with its tool hooks (PreToolUse with `tool_use_id`, as Claude
/// Code sends them): a request denied remotely, then the same command
/// asked again and answered in Claude's own dialog. The tool's result
/// closes nothing by itself; the person saying so (the prefix `a`) closes
/// the retry's card `answered_terminal`.
#[test]
fn a_retry_answered_in_the_terminal_closes_when_the_person_says_so() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let fake = rt.dir.path().join("fake");
        let session = rt
            .launch_approval_agent_with(&mut client, "claude", &fake, &[("FAKE_PRETOOLUSE", "1")])
            .await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        let peer = &mut rt.peer;
        peer.hello().await;
        listed(peer, &sid).await;
        ask(&fake, 1, npm_test());
        let at = peer
            .wait_from(0, |v| is_session(v, "approval_request"))
            .await;
        let first = peer.seen[at]["data"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        // Denied remotely (lease-free, r8 §G): the call never runs.
        let id = peer.request(
            "submit",
            json!({"binding": peer.binding(&sid, &pg, None), "request_id": uuid::Uuid::new_v4().to_string(),
                   "kind": "approval", "payload": {"approval_id": first, "decision": "deny"}}),
        );
        assert_eq!(peer.reply(&id).await["state"], "accepted");
        agent_event(&fake, "answer 1 deny Denied from Astation").await;
        // The same command again, answered in Claude's own dialog.
        ask(&fake, 2, npm_test());
        let from = peer.seen.len();
        let at = peer
            .wait_from(from, |v| is_session(v, "approval_request"))
            .await;
        let second = peer.seen[at]["data"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        std::fs::write(fake.join("terminal-yes-2"), "").unwrap();
        answered_here(&mut client, &sid).await;
        let a = second.clone();
        let closed = peer
            .wait(move |v| {
                is_session(v, "approval_closed") && v["data"]["approval_id"] == a.as_str()
            })
            .await;
        assert_eq!(closed["data"]["reason"], "answered_terminal");
        rt.shutdown().await;
    });
}

#[test]
fn a_view_only_link_gets_no_approval_requests_and_no_cards() {
    local(async {
        // A native holding only `view` beside the Mac.
        let mut rt = Runtime::start_pinned_with(|log| {
            log.add_native("dev-view", &["view"]);
        })
        .await;
        rt.peer.who = "dev-view";
        let mut client = rt.client().await;
        let fake = rt.dir.path().join("fake");
        let session = rt.launch_approval_agent(&mut client, "claude", &fake).await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        let peer = &mut rt.peer;
        let welcome = peer.hello().await;
        assert_eq!(welcome["permissions"], json!(["view"]));
        listed(peer, &sid).await;
        open_chat(peer, "conv-1", &sid, &pg).await;
        ask(&fake, 1, npm_test());
        // The sealed hint still goes out (to the account's devices with
        // control: the Mac, not this one).
        let push = peer.wait(is_hint).await;
        assert_eq!(push["hints"].as_array().unwrap().len(), 1, "{push}");
        let aid = push["hints"][0]["body"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        peer.drain(Duration::from_millis(800)).await;
        assert!(
            !peer.seen.iter().any(|v| is_session(v, "approval_request")),
            "{:#?}",
            peer.seen
        );
        assert!(!peer.seen.iter().any(|v| is_card(v, &aid, "pending")));
        // Nor in the history of a conversation opened now.
        let from = peer.seen.len();
        open_chat(peer, "conv-2", &sid, &pg).await;
        peer.drain(Duration::from_millis(500)).await;
        assert!(
            !peer.seen[from..]
                .iter()
                .any(|v| v.to_string().contains(&format!("approval-{aid}")))
        );
        rt.shutdown().await;
    });
}

#[test]
fn a_hand_off_the_agent_never_confirms_closes_its_card_at_the_deadline() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let fake = rt.dir.path().join("fake");
        let session = rt.launch_approval_agent(&mut client, "claude", &fake).await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        let peer = &mut rt.peer;
        peer.hello().await;
        listed(peer, &sid).await;
        open_chat(peer, "conv-1", &sid, &pg).await;
        ask(&fake, 1, npm_test());
        let request = peer.wait(|v| is_session(v, "approval_request")).await;
        let aid = request["data"]["approval_id"].as_str().unwrap().to_string();
        // The hook stops: the decision is handed over but never taken.
        std::fs::write(fake.join("stop-1"), "").unwrap();
        agent_event(&fake, "stopped 1").await;
        let request_id = uuid::Uuid::new_v4().to_string();
        let lease = peer.acquire(&sid, &pg).await;
        peer.chat(
            "submit",
            "conv-1",
            &sid,
            &pg,
            json!({"generation": pg, "lease_epoch": lease, "requestId": request_id,
                   "approval": {"approval_id": aid, "decision": "allow_once"}}),
        );
        peer.wait_from(0, |v| is_card(v, &aid, "allowed")).await;
        rt.clock
            .skip(crate::session_protocol::host::APPROVAL_HANDOFF_MS + 1);
        let peer = &mut rt.peer;
        let rid = request_id.clone();
        let done = peer
            .wait(move |v| is_chat(v, "error") && v["data"]["requestId"] == rid.as_str())
            .await;
        assert_eq!(done["data"]["code"], "outcome_unknown", "{done}");
        let at = peer.wait_from(0, |v| is_card(v, &aid, "closed")).await;
        // Closed after the remote answer: the close reason stays that one.
        assert_eq!(
            peer.seen[at]["data"]["parts"][0]["reason"],
            "answered_remote"
        );
        rt.shutdown().await;
    });
}

fn fixture_program(name: &str) -> PathBuf {
    python_ready();
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/chat")
        .join(name);
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    if perms.mode() & 0o111 != 0o111 {
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
    }
    path
}

fn fake_codex() -> PathBuf {
    fixture_program("fake-codex.py")
}

/// npm's `codex` stand-in: runs fake-codex.py as its child.
fn codex_wrapper() -> PathBuf {
    fake_codex();
    fixture_program("codex-wrapper.py")
}

impl Runtime {
    /// Launches Codex as the fake Codex TUI (control files in `fake`), with
    /// Atem's hooks installed in its own `CODEX_HOME` as `atem agent launch
    /// codex` installs them.
    async fn launch_fake_codex(
        &self,
        client: &mut RuntimeClient,
        fake: &Path,
        binary: &Path,
    ) -> SessionSummary {
        let home = self.dir.path().join("codex-home");
        crate::chat::codex::install(&home, &self.dir.path().join("run/approval-hook.sh")).unwrap();
        client
            .send(&ClientMsg::Launch {
                provider: "codex".into(),
                args: vec![],
                cwd: self.dir.path().to_path_buf(),
                env: LaunchEnv(vec![
                    ("PATH".into(), "/usr/bin:/bin".into()),
                    ("CODEX_CLI_BIN".into(), binary.display().to_string()),
                    ("CODEX_HOME".into(), home.display().to_string()),
                    ("FAKE_DIR".into(), fake.display().to_string()),
                ]),
                rows: 24,
                cols: 80,
            })
            .await
            .unwrap();
        let session = expect(client, |m| match m {
            RuntimeMsg::Launched { session } => Some(session),
            RuntimeMsg::Error { text, .. } => panic!("launch failed: {text}"),
            _ => None,
        })
        .await;
        agent_event(fake, "started").await;
        session
    }
}

/// Waits until the session's descriptor shows `activity`.
async fn activity_until(peer: &mut Peer, sid: &str, activity: &str) {
    tokio::time::timeout(WAIT, async {
        loop {
            if listed(peer, sid).await["activity"] == activity {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the activity never became {activity}"));
}

#[test]
fn codex_chat_first_prompt_local_then_remote_prompts_an_interrupt_and_an_approval() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let fake = rt.dir.path().join("fake");
        let session = rt
            .launch_fake_codex(&mut client, &fake, &fake_codex())
            .await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        let peer = &mut rt.peer;
        peer.hello().await;
        let descriptor = listed(peer, &sid).await;
        assert_eq!(
            descriptor["capabilities"],
            json!(["terminal-v1", "chat-v1"])
        );
        assert_eq!(descriptor["activity"], "unknown");

        // Before Codex's first prompt: chat opens (status unknown, with the
        // hint) and says what it can't provide; a prompt is refused, never
        // typed.
        peer.chat("open", "conv-1", &sid, &pg, json!({}));
        let opened = peer.wait(|v| is_chat(v, "opened")).await;
        assert_eq!(opened["data"]["status"]["state"], "unknown", "{opened}");
        let detail = opened["data"]["status"]["detail"].as_str().unwrap();
        assert!(
            detail.contains("type a first prompt in the terminal"),
            "{detail}"
        );
        assert_eq!(
            opened["data"]["unavailable"],
            json!(["streaming", "reasoning", "error_details"])
        );
        let lease = peer.acquire(&sid, &pg).await;
        let request_id = uuid::Uuid::new_v4().to_string();
        let refused =
            submit_until_complete(peer, "conv-1", &sid, &pg, lease, &request_id, "too early").await;
        let refused = &refused.last().unwrap()["data"];
        assert_eq!(refused["code"], "rejected", "{refused}");
        assert!(
            refused["text"]
                .as_str()
                .unwrap()
                .contains("type a first prompt"),
            "{refused}"
        );

        // The first prompt, typed in the terminal (a local turn).
        attach_client(&mut client, &sid, 24, 80).await;
        client
            .send(&ClientMsg::input(&sid, b"local one\r"))
            .await
            .unwrap();
        agent_event(&fake, "prompt turn-1 local one").await;
        let peer = &mut rt.peer;
        peer.wait_from(0, |v| {
            is_chat(v, "message")
                && v["data"]["origin"] == "local"
                && v.to_string().contains("local one")
        })
        .await;
        activity_until(peer, &sid, "working").await;
        std::fs::write(fake.join("complete"), "").unwrap();
        agent_event(&fake, "completed turn-1").await;
        peer.wait_from(0, |v| {
            is_chat(v, "message") && v.to_string().contains("reply 1")
        })
        .await;
        activity_until(peer, &sid, "ready").await;

        // A remote prompt: pasted through the worker, accepted once the
        // hook and the rollout both named it, its reply, its completion.
        // Each step that needs the lease renews it first: one 15 s lease
        // doesn't last these turns on a slow runner.
        let send = |peer: &mut Peer, lease: u64, rid: &str, text: &str| {
            peer.chat(
                "submit",
                "conv-1",
                &sid,
                &pg,
                json!({"generation": pg, "requestId": rid, "text": text, "lease_epoch": lease}),
            )
        };
        let accepted = |rid: String| {
            move |v: &Value| is_chat(v, "accepted") && v["data"]["requestId"] == rid.as_str()
        };
        let completed = |rid: String| {
            move |v: &Value| {
                (is_chat(v, "complete") || is_chat(v, "error"))
                    && v["data"]["requestId"] == rid.as_str()
            }
        };
        let r2 = uuid::Uuid::new_v4().to_string();
        let from = peer.seen.len();
        let lease = peer.fresh_lease(&sid, &pg).await;
        send(peer, lease, &r2, "remote two");
        let at_accepted = peer.wait_from(from, accepted(r2.clone())).await;
        agent_event(&fake, "prompt turn-2 remote two").await;
        // The prompt's own message carries the request id (the hook and
        // the rollout both named it).
        let rid = r2.clone();
        peer.wait_from(from, move |v| {
            is_chat(v, "message")
                && v["data"]["role"] == "user"
                && v["data"]["requestId"] == rid.as_str()
        })
        .await;
        std::fs::write(fake.join("complete"), "").unwrap();
        let at_done = peer.wait_from(from, completed(r2.clone())).await;
        let done = peer.seen[at_done].clone();
        assert!(is_chat(&done, "complete"), "{done}");
        assert_eq!(done["data"]["outcome"], "done");
        assert_eq!(done["data"]["turnId"], "turn-2");
        let reply = peer.seen[from..]
            .iter()
            .position(|v| is_chat(v, "message") && v.to_string().contains("reply 2"))
            .expect("the agent's reply")
            + from;
        assert!(at_accepted < reply && reply < at_done);
        activity_until(peer, &sid, "ready").await;

        // An interrupt while a turn runs: Esc, completed at the turn's end.
        let r3 = uuid::Uuid::new_v4().to_string();
        let from = peer.seen.len();
        let lease = peer.fresh_lease(&sid, &pg).await;
        send(peer, lease, &r3, "remote three");
        peer.wait_from(from, accepted(r3.clone())).await;
        activity_until(peer, &sid, "working").await;
        let lease = peer.fresh_lease(&sid, &pg).await;
        let interrupt = uuid::Uuid::new_v4().to_string();
        let id = peer.request(
            "submit",
            json!({"binding": peer.binding(&sid, &pg, Some(lease)),
                   "request_id": interrupt, "kind": "interrupt", "payload": {}}),
        );
        assert_eq!(peer.reply(&id).await["state"], "accepted");
        agent_event(&fake, "interrupted turn-3").await;
        let i = interrupt.clone();
        peer.wait_from(from, move |v| {
            is_session(v, "receipt")
                && v["data"]["request_id"] == i.as_str()
                && v["data"]["state"] == "completed"
        })
        .await;
        let at_done = peer.wait_from(from, completed(r3.clone())).await;
        assert_eq!(peer.seen[at_done]["data"]["outcome"], "interrupted");
        // The prompt's receipt carries the outcome too (journaled, no text).
        let id = peer.request(
            "receipt_query",
            json!({"binding": peer.binding(&sid, &pg, None), "request_ids": [r3]}),
        );
        let receipts = peer.reply(&id).await;
        assert_eq!(receipts["receipts"][0]["state"], "completed", "{receipts}");
        assert_eq!(
            receipts["receipts"][0]["detail"], "interrupted",
            "{receipts}"
        );
        activity_until(peer, &sid, "ready").await;

        // An approval in a remote turn: waiting, its card, answered from
        // chat; the turn goes on and completes.
        let r4 = uuid::Uuid::new_v4().to_string();
        let from = peer.seen.len();
        let lease = peer.fresh_lease(&sid, &pg).await;
        send(peer, lease, &r4, "remote four");
        peer.wait_from(from, accepted(r4.clone())).await;
        // `accepted` is the receipt's durable acceptance: the paste may not
        // have reached the agent yet. The tool call asks for permission
        // inside this turn, so wait until the agent has started it. (Asked
        // earlier, a slow runner let the request open before the prompt
        // reached the agent; the prompt, newer than the request, then closed
        // it with no decision, and the answer below was `stale_target`.)
        agent_event(&fake, "prompt turn-4 remote four").await;
        ask(
            &fake,
            1,
            json!({"tool_name": "Bash", "tool_input": {"command": "touch made.txt"}}),
        );
        let request = peer.wait(|v| is_session(v, "approval_request")).await["data"].clone();
        let aid = request["approval_id"].as_str().unwrap().to_string();
        assert_eq!(request["summary"], "touch made.txt");
        activity_until(peer, &sid, "waiting").await;
        peer.wait_from(from, |v| is_card(v, &aid, "pending")).await;
        let answer = uuid::Uuid::new_v4().to_string();
        peer.chat(
            "submit",
            "conv-1",
            &sid,
            &pg,
            json!({"generation": pg, "lease_epoch": lease, "requestId": answer,
                   "approval": {"approval_id": aid, "decision": "allow_once"}}),
        );
        agent_event(&fake, "answer 1 allow").await;
        let peer = &mut rt.peer;
        activity_until(peer, &sid, "working").await;
        std::fs::write(fake.join("complete"), "").unwrap();
        let at_done = peer.wait_from(from, completed(r4.clone())).await;
        assert!(is_chat(&peer.seen[at_done], "complete"));
        assert!(peer.seen[from..].iter().any(|v| is_chat(v, "message")
            && v["data"]["parts"][0]["kind"] == "tool"
            && v.to_string().contains("touch made.txt")));
        activity_until(peer, &sid, "ready").await;

        // An interrupt Codex ignores: no turn end within 10 s, unknown.
        std::fs::write(fake.join("deaf"), "").unwrap();
        let lease = peer.fresh_lease(&sid, &pg).await;
        let r5 = uuid::Uuid::new_v4().to_string();
        let from = peer.seen.len();
        peer.chat(
            "submit",
            "conv-1",
            &sid,
            &pg,
            json!({"generation": pg, "requestId": r5, "text": "remote five", "lease_epoch": lease}),
        );
        agent_event(&fake, "prompt turn-5 remote five").await;
        let peer = &mut rt.peer;
        activity_until(peer, &sid, "working").await;
        let lease = peer.fresh_lease(&sid, &pg).await;
        let interrupt = uuid::Uuid::new_v4().to_string();
        let id = peer.request(
            "submit",
            json!({"binding": peer.binding(&sid, &pg, Some(lease)),
                   "request_id": interrupt, "kind": "interrupt", "payload": {}}),
        );
        assert_eq!(peer.reply(&id).await["state"], "accepted");
        peer.drain(Duration::from_millis(300)).await;
        rt.clock.skip(10_001);
        let peer = &mut rt.peer;
        let unknown = final_receipt(peer, &interrupt).await;
        assert_eq!(unknown["state"], "outcome_unknown", "{unknown}");
        assert_eq!(unknown["detail"], "no interrupt observed");
        let _ = from;
        rt.shutdown().await;
    });
}

/// Local input gives a waiting Codex approval back to Codex's own dialog
/// ("no decision"): the session stays waiting until the tool runs there.
#[test]
fn codex_stays_waiting_at_its_own_dialog_after_a_release() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let fake = rt.dir.path().join("fake");
        let session = rt
            .launch_fake_codex(&mut client, &fake, &fake_codex())
            .await;
        let sid = session.id.clone();
        rt.peer.hello().await;
        listed(&mut rt.peer, &sid).await;
        attach_client(&mut client, &sid, 24, 80).await;
        client
            .send(&ClientMsg::input(&sid, b"one\r"))
            .await
            .unwrap();
        agent_event(&fake, "prompt turn-1 one").await;
        ask(
            &fake,
            1,
            json!({"tool_name": "Bash", "tool_input": {"command": "touch one.txt"}}),
        );
        let peer = &mut rt.peer;
        peer.wait(|v| is_session(v, "approval_request")).await;
        activity_until(peer, &sid, "waiting").await;
        // typing in the terminal releases it (the key is consumed): Codex
        // shows its own dialog
        client.send(&ClientMsg::input(&sid, b"a")).await.unwrap();
        agent_event(&fake, "answer 1 none").await;
        let peer = &mut rt.peer;
        peer.drain(Duration::from_millis(500)).await;
        assert_eq!(listed(peer, &sid).await["activity"], "waiting");
        // allowed there: the tool runs (PostToolUse), which ends nothing by
        // itself (no result is proven to be the asking call's)
        client.send(&ClientMsg::input(&sid, b"y")).await.unwrap();
        agent_event(&fake, "dialog 1 allow").await;
        let peer = &mut rt.peer;
        peer.drain(Duration::from_millis(500)).await;
        assert_eq!(listed(peer, &sid).await["activity"], "waiting");
        // the person at the terminal says it was answered: working again
        client
            .send(&ClientMsg::ApprovalsAnswered {
                session_id: sid.clone(),
            })
            .await
            .unwrap();
        activity_until(&mut rt.peer, &sid, "working").await;
        rt.shutdown().await;
    });
}

/// Codex behind npm's wrapper (the agent is the wrapper, the real binary
/// its child): `/new` re-pins chat and approvals, and remote prompts and
/// approvals go on in the new session.
#[test]
fn codex_behind_a_wrapper_keeps_chat_and_approvals_across_new() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let fake = rt.dir.path().join("fake");
        let session = rt
            .launch_fake_codex(&mut client, &fake, &codex_wrapper())
            .await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        rt.peer.hello().await;
        listed(&mut rt.peer, &sid).await;
        open_chat_any(&mut rt.peer, "conv-1", &sid, &pg).await;
        attach_client(&mut client, &sid, 24, 80).await;
        client
            .send(&ClientMsg::input(&sid, b"one\r"))
            .await
            .unwrap();
        agent_event(&fake, "prompt turn-1 one").await;
        // an approval in the first session (pins the approvals through the
        // wrapper)
        ask(
            &fake,
            1,
            json!({"tool_name": "Bash", "tool_input": {"command": "touch one.txt"}}),
        );
        let peer = &mut rt.peer;
        let request = peer.wait(|v| is_session(v, "approval_request")).await["data"].clone();
        let aid = request["approval_id"].as_str().unwrap().to_string();
        activity_until(peer, &sid, "waiting").await;
        let lease = peer.acquire(&sid, &pg).await;
        let id = peer.request(
            "submit",
            json!({"binding": peer.binding(&sid, &pg, Some(lease)), "request_id": uuid::Uuid::new_v4().to_string(),
                   "kind": "approval", "payload": {"approval_id": aid, "decision": "allow_once"}}),
        );
        peer.reply(&id).await;
        agent_event(&fake, "answer 1 allow").await;
        std::fs::write(fake.join("complete"), "").unwrap();
        agent_event(&fake, "completed turn-1").await;
        activity_until(&mut rt.peer, &sid, "ready").await;
        // /new, then a prompt typed in the new session
        client
            .send(&ClientMsg::input(&sid, b"/new\r"))
            .await
            .unwrap();
        client
            .send(&ClientMsg::input(&sid, b"two\r"))
            .await
            .unwrap();
        agent_event(&fake, "prompt turn-2 two").await;
        let peer = &mut rt.peer;
        peer.wait_from(0, |v| {
            is_chat(v, "message")
                && v["data"]["origin"] == "local"
                && v.to_string().contains("\"two\"")
        })
        .await;
        activity_until(peer, &sid, "working").await;
        std::fs::write(fake.join("complete"), "").unwrap();
        agent_event(&fake, "completed turn-2").await;
        let peer = &mut rt.peer;
        activity_until(peer, &sid, "ready").await;
        // a remote prompt in the new session: accepted, completed
        let lease = peer.acquire(&sid, &pg).await;
        let rid = uuid::Uuid::new_v4().to_string();
        let from = peer.seen.len();
        peer.chat(
            "submit",
            "conv-1",
            &sid,
            &pg,
            json!({"generation": pg, "requestId": rid, "text": "three", "lease_epoch": lease}),
        );
        let r = rid.clone();
        peer.wait_from(from, move |v| {
            is_chat(v, "message")
                && v["data"]["role"] == "user"
                && v["data"]["requestId"] == r.as_str()
        })
        .await;
        // and an approval of the new session: reported, waiting
        ask(
            &fake,
            2,
            json!({"tool_name": "Bash", "tool_input": {"command": "touch three.txt"}}),
        );
        let peer = &mut rt.peer;
        let request = peer
            .wait_from(from, |v| is_session(v, "approval_request"))
            .await;
        let aid = peer.seen[request]["data"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        activity_until(peer, &sid, "waiting").await;
        let id = peer.request(
            "submit",
            json!({"binding": peer.binding(&sid, &pg, Some(lease)), "request_id": uuid::Uuid::new_v4().to_string(),
                   "kind": "approval", "payload": {"approval_id": aid, "decision": "deny"}}),
        );
        peer.reply(&id).await;
        agent_event(&fake, "answer 2 deny").await;
        let peer = &mut rt.peer;
        activity_until(peer, &sid, "working").await;
        std::fs::write(fake.join("complete"), "").unwrap();
        let r = rid.clone();
        let done = peer
            .wait_from(from, move |v| {
                (is_chat(v, "complete") || is_chat(v, "error"))
                    && v["data"]["requestId"] == r.as_str()
            })
            .await;
        assert!(is_chat(&peer.seen[done], "complete"), "{}", peer.seen[done]);
        assert_eq!(peer.seen[done]["data"]["turnId"], "turn-3");
        rt.shutdown().await;
    });
}

/// Opens `conversation` (any status).
async fn open_chat_any(peer: &mut Peer, conversation: &str, sid: &str, pg: &str) -> Value {
    let from = peer.seen.len();
    peer.chat("open", conversation, sid, pg, json!({}));
    let c = conversation.to_string();
    let at = peer
        .wait_from(from, move |v| {
            is_chat(v, "opened") && v["data"]["conversationId"] == c.as_str()
        })
        .await;
    peer.seen[at].clone()
}

/// Atem session rules (§6a r7.2): a Codex card's "Always allow this
/// command" keeps a rule in the worker; the same command then runs with no
/// approval (an `auto_allowed` card), the rule is listed in session-v1 and
/// chat-v1 until it is revoked from chat; an interrupt that only hands a
/// waiting approval to Codex's dialog says so.
#[test]
fn codex_session_rules_allow_the_same_command_until_revoked() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let fake = rt.dir.path().join("fake");
        let session = rt
            .launch_fake_codex(&mut client, &fake, &fake_codex())
            .await;
        let (sid, pg) = (session.id.clone(), session.generation.clone());
        rt.peer.hello().await;
        listed(&mut rt.peer, &sid).await;
        attach_client(&mut client, &sid, 24, 80).await;
        client
            .send(&ClientMsg::input(&sid, b"one\r"))
            .await
            .unwrap();
        agent_event(&fake, "prompt turn-1 one").await;
        let peer = &mut rt.peer;
        peer.chat("open", "conv-1", &sid, &pg, json!({}));
        let opened = peer.wait(|v| is_chat(v, "opened")).await;
        assert_eq!(opened["data"]["approvalRules"], json!([]));

        // The card offers a session rule; allow_always keeps it.
        let touch = json!({"tool_name": "Bash", "tool_input": {"command": "touch a.txt"}});
        ask(&fake, 1, touch.clone());
        let request = peer.wait(|v| is_session(v, "approval_request")).await["data"].clone();
        let aid = request["approval_id"].as_str().unwrap().to_string();
        let rule = request["always_rules"][0].clone();
        assert_eq!(rule["scope"], "session", "{request}");
        assert!(
            rule["label"]
                .as_str()
                .unwrap()
                .starts_with("Always allow `touch a.txt` in "),
            "{rule}"
        );
        let rule_id = rule["rule_id"].as_str().unwrap().to_string();
        let from = peer.seen.len();
        let lease = peer.acquire(&sid, &pg).await;
        peer.chat(
            "submit",
            "conv-1",
            &sid,
            &pg,
            json!({"generation": pg, "lease_epoch": lease, "requestId": uuid::Uuid::new_v4().to_string(),
                   "approval": {"approval_id": aid, "decision": "allow_always",
                                "rule_id": rule_id}}),
        );
        agent_event(&fake, "answer 1 allow").await;
        let peer = &mut rt.peer;
        let r = rule_id.clone();
        let listed_rules = peer
            .wait_from(from, move |v| {
                is_session(v, "approval_rules") && v["data"]["rules"][0]["rule_id"] == r.as_str()
            })
            .await;
        assert_eq!(peer.seen[listed_rules]["data"]["process_gen"], pg.as_str());
        let r = rule_id.clone();
        peer.wait_from(from, move |v| {
            is_chat(v, "rules") && v["data"]["approvalRules"][0]["rule_id"] == r.as_str()
        })
        .await;

        // The same command again: allowed by the worker, no approval.
        let from = peer.seen.len();
        ask(&fake, 2, touch.clone());
        agent_event(&fake, "answer 2 allow").await;
        let peer = &mut rt.peer;
        let r = rule_id.clone();
        let card = peer
            .wait_from(from, move |v| {
                is_chat(v, "message")
                    && v["data"]["parts"][0]["state"] == "auto_allowed"
                    && v["data"]["parts"][0]["rule_id"] == r.as_str()
            })
            .await;
        assert_eq!(
            peer.seen[card]["data"]["parts"][0]["summary"],
            "touch a.txt"
        );
        peer.drain(Duration::from_millis(300)).await;
        assert!(
            !peer.seen[from..]
                .iter()
                .any(|v| is_session(v, "approval_request") || v["type"] == "relay"),
            "no approval and no push for an auto-allowed request"
        );
        // A new conversation lists the rule.
        peer.chat("open", "conv-2", &sid, &pg, json!({}));
        let opened = peer
            .wait(|v| is_chat(v, "opened") && v["data"]["conversationId"] == "conv-2")
            .await;
        assert_eq!(
            opened["data"]["approvalRules"][0]["rule_id"],
            rule_id.as_str()
        );

        // The broker restarts: the worker kept the rule, the new broker
        // lists it after the snapshot and it still allows the command.
        drop(client);
        let pinned = rt.peer.pinned.take();
        let dir = rt.shutdown().await;
        let mut rt = Runtime::start_in(dir, "rt2.sock").await;
        rt.peer.pinned = pinned;
        let peer = &mut rt.peer;
        peer.hello().await;
        let from = peer.seen.len();
        listed(peer, &sid).await;
        let r = rule_id.clone();
        peer.wait_from(from, move |v| {
            is_session(v, "approval_rules") && v["data"]["rules"][0]["rule_id"] == r.as_str()
        })
        .await;
        peer.chat("open", "conv-3", &sid, &pg, json!({}));
        let opened = peer
            .wait(|v| is_chat(v, "opened") && v["data"]["conversationId"] == "conv-3")
            .await;
        assert_eq!(
            opened["data"]["approvalRules"][0]["rule_id"],
            rule_id.as_str()
        );
        let from = peer.seen.len();
        ask(&fake, 4, touch.clone());
        agent_event(&fake, "answer 4 allow").await;
        let peer = &mut rt.peer;
        let r = rule_id.clone();
        peer.wait_from(from, move |v| {
            is_chat(v, "message")
                && v["data"]["parts"][0]["state"] == "auto_allowed"
                && v["data"]["parts"][0]["rule_id"] == r.as_str()
        })
        .await;

        // Revoked from chat without the lease (r7.3: `control` is enough;
        // no lease is held after the restart): completed, the list empties,
        // and still no lease is held.
        let revoke = uuid::Uuid::new_v4().to_string();
        let from = peer.seen.len();
        peer.chat(
            "submit",
            "conv-1",
            &sid,
            &pg,
            json!({"generation": pg, "requestId": revoke,
                   "approval_rule_revoke": {"rule_id": rule_id}}),
        );
        let rv = revoke.clone();
        peer.wait_from(from, move |v| {
            is_chat(v, "complete") && v["data"]["requestId"] == rv.as_str()
        })
        .await;
        peer.wait_from(from, |v| {
            is_session(v, "approval_rules") && v["data"]["rules"] == json!([])
        })
        .await;
        assert!(
            !peer.seen[from..]
                .iter()
                .any(|v| is_session(v, "lease") || is_session(v, "lease_changed")),
            "a revoke never takes or moves the lease"
        );
        let lease = peer.acquire(&sid, &pg).await;

        // The worker stops allowing at once: the same command asks again; an interrupt now only hands the
        // waiting approval to Codex's dialog, and says so.
        ask(&fake, 5, touch);
        let peer = &mut rt.peer;
        let from = peer.seen.len();
        peer.wait_from(from, |v| is_session(v, "approval_request"))
            .await;
        activity_until(peer, &sid, "waiting").await;
        let interrupt = uuid::Uuid::new_v4().to_string();
        let id = peer.request(
            "submit",
            json!({"binding": peer.binding(&sid, &pg, Some(lease)),
                   "request_id": interrupt, "kind": "interrupt", "payload": {}}),
        );
        assert_eq!(peer.reply(&id).await["state"], "accepted");
        let rejected = final_receipt(peer, &interrupt).await;
        assert_eq!(rejected["state"], "rejected", "{rejected}");
        assert_eq!(
            rejected["detail"],
            "the approval was handed to the terminal; interrupt again to stop the turn"
        );
        agent_event(&fake, "answer 5 none").await;
        rt.shutdown().await;
    });
}

/// A session rule outlives a broker restart only under the same identity
/// and trust: after `atem unpair` then `atem pair` (a new trust generation)
/// or under another account, the new broker drops the adopted worker's rule
/// and the same command asks again.
#[test]
fn adopted_session_rules_of_another_identity_or_trust_are_dropped() {
    for change in ["trust", "account"] {
        local(adopted_rules_dropped_after(change));
    }
}

async fn adopted_rules_dropped_after(change: &str) {
    let mut rt = Runtime::start_pinned().await;
    let mut client = rt.client().await;
    let fake = rt.dir.path().join("fake");
    let session = rt
        .launch_fake_codex(&mut client, &fake, &fake_codex())
        .await;
    let (sid, pg) = (session.id.clone(), session.generation.clone());
    rt.peer.hello().await;
    listed(&mut rt.peer, &sid).await;
    attach_client(&mut client, &sid, 24, 80).await;
    client
        .send(&ClientMsg::input(&sid, b"one\r"))
        .await
        .unwrap();
    agent_event(&fake, "prompt turn-1 one").await;
    let peer = &mut rt.peer;
    peer.chat("open", "conv-1", &sid, &pg, json!({}));
    peer.wait(|v| is_chat(v, "opened")).await;
    let touch = json!({"tool_name": "Bash", "tool_input": {"command": "touch a.txt"}});
    ask(&fake, 1, touch.clone());
    let request = peer.wait(|v| is_session(v, "approval_request")).await["data"].clone();
    let aid = request["approval_id"].as_str().unwrap().to_string();
    let rule_id = request["always_rules"][0]["rule_id"]
        .as_str()
        .unwrap()
        .to_string();
    let from = peer.seen.len();
    let lease = peer.acquire(&sid, &pg).await;
    peer.chat(
        "submit",
        "conv-1",
        &sid,
        &pg,
        json!({"generation": pg, "lease_epoch": lease, "requestId": uuid::Uuid::new_v4().to_string(),
               "approval": {"approval_id": aid, "decision": "allow_always",
                            "rule_id": rule_id}}),
    );
    agent_event(&fake, "answer 1 allow").await;
    let peer = &mut rt.peer;
    let r = rule_id.clone();
    peer.wait_from(from, move |v| {
        is_session(v, "approval_rules") && v["data"]["rules"][0]["rule_id"] == r.as_str()
    })
    .await;

    // The broker stops; the profile changes; a new broker adopts the worker.
    drop(client);
    let dir = rt.shutdown().await;
    let profile = dir.path().join("profile");
    match change {
        "trust" => crate::pairing::tests::write_bound(
            &profile,
            ASTATION,
            TRUST_GEN + 1,
            "binding-2",
            ("session-1", "token-1"),
        ),
        _ => {
            let path = crate::paths::CredPaths::in_dir(&profile).trust;
            let mut state: Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            state["astations"][ASTATION]["data_account"] = json!("account-other");
            state["astations"][ASTATION]["device_id"] = json!("device-other");
            std::fs::write(&path, state.to_string()).unwrap();
        }
    }
    // The list is the new identity's: pinned again, as its verification would.
    let (account, device, trust_gen) = match change {
        "trust" => (ACCOUNT, DEVICE, TRUST_GEN + 1),
        _ => ("account-other", "device-other", TRUST_GEN),
    };
    let pinned = test_r9::repin_list(
        &crate::paths::ProfilePaths::in_dir(&profile),
        &dir.path().join("state").join("journal"),
        account,
        device,
        trust_gen,
    );
    let mut rt = Runtime::start_in(dir, "rt2.sock").await;
    rt.peer.pinned = Some(pinned);
    rt.peer.host = device;
    let peer = &mut rt.peer;
    let welcome = peer.hello().await;
    match change {
        "trust" => assert_eq!(welcome["host_trust_gen"], TRUST_GEN + 1, "{welcome}"),
        _ => assert_eq!(welcome["account_id"], "account-other", "{welcome}"),
    }
    listed(peer, &sid).await;
    // The same command asks: no auto-allow, and the rule is gone.
    let from = peer.seen.len();
    ask(&fake, 2, touch);
    let peer = &mut rt.peer;
    let at = peer
        .wait_from(from, |v| {
            is_session(v, "approval_request")
                || (is_chat(v, "message") && v["data"]["parts"][0]["state"] == "auto_allowed")
        })
        .await;
    assert!(
        is_session(&peer.seen[at], "approval_request"),
        "{}",
        peer.seen[at]
    );
    peer.drain(Duration::from_millis(300)).await;
    let r = rule_id.clone();
    assert!(
        !peer.seen[from..]
            .iter()
            .any(|v| is_session(v, "approval_rules")
                && v["data"]["rules"][0]["rule_id"] == r.as_str()),
        "the old rule is never listed"
    );
    rt.shutdown().await;
}

#[test]
fn the_revoke_log_line_names_the_rule_and_session_only() {
    assert_eq!(
        super::rule_revoked_line("ses-aaaaaaaaaaaa", "s-0123456789abcdef", true),
        "atem runtime: ses-aaaaaaaaaaaa: session rule s-0123456789abcdef revoked"
    );
    assert_eq!(
        super::rule_revoked_line("ses-aaaaaaaaaaaa", "s-0123456789abcdef", false),
        "atem runtime: ses-aaaaaaaaaaaa: session rule s-0123456789abcdef not revoked (no longer active)"
    );
}

#[test]
fn the_auto_allowed_log_line_names_the_rule_never_the_command() {
    let line = super::auto_allowed_line("ses-aaaaaaaaaaaa", "Bash", "s-0123456789abcdef");
    assert_eq!(
        line,
        "atem runtime: ses-aaaaaaaaaaaa: Bash allowed by session rule s-0123456789abcdef"
    );
}

/// The worker's next session-rules report (`approval_rules`), skipping
/// other approval events.
async fn next_rules(
    sessions: &mut std::collections::BTreeMap<
        crate::session::SessionId,
        crate::runtime::broker::BrokerSession,
    >,
) -> Vec<crate::runtime::worker_protocol::HeldRule> {
    use crate::runtime::worker_approvals::Event;
    tokio::time::timeout(WAIT, async {
        loop {
            for session in sessions.values_mut() {
                session.pump();
                for event in session.take_approvals() {
                    if let Event::Rules(rules) = event {
                        return rules;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("no approval_rules")
}

/// Has the worker of the only session keep a session rule for `command`
/// (a Codex card answered `allow_always`, the `n`th tool call).
async fn keep_a_rule(
    sessions: &mut std::collections::BTreeMap<
        crate::session::SessionId,
        crate::runtime::broker::BrokerSession,
    >,
    fake: &Path,
    n: u32,
    command: &str,
) -> String {
    use crate::runtime::worker_approvals::Event;
    ask(
        fake,
        n,
        json!({"tool_name": "Bash", "cwd": "/p", "tool_input": {"command": command}}),
    );
    let session = sessions.values_mut().next().unwrap();
    let (worker_id, rule_id) = tokio::time::timeout(WAIT, async {
        loop {
            session.pump();
            for event in session.take_approvals() {
                if let Event::Request { request_id, info } = event {
                    return (request_id, info.always_rules[0].rule_id.clone());
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("no approval request");
    session
        .approval_decision(
            &worker_id,
            crate::session_protocol::wire::ApprovalDecision::AllowAlways,
            Some((
                rule_id.clone(),
                crate::runtime::worker_protocol::RuleGrant {
                    account_id: "account-a".into(),
                    atem_device_id: "device-a".into(),
                    host_trust_gen: 1,
                },
            )),
            None,
        )
        .unwrap();
    agent_event(fake, &format!("answer {n} allow ")).await;
    let rules = next_rules(sessions).await;
    assert!(rules.iter().any(|r| r.rule.rule_id == rule_id), "{rules:?}");
    rule_id
}

/// Session rules across host rebinds: a new account/device or a new trust
/// generation makes every worker drop them all.
#[tokio::test]
async fn host_rebinds_drop_the_workers_session_rules() {
    use crate::runtime::adopt::SpawnRequest;
    let _sweep = HookSweep;
    let dir = short_dir();
    let fake = dir.path().join("fake");
    let launcher = Launcher::InProcess(InProcess {
        state: dir.path().join("state"),
        socket_dir: dir.path().join("ws"),
        chat_root: dir.path().join("chat"),
    });
    let request = SpawnRequest {
        model: None,
        models: Vec::new(),
        session_id: crate::session::SessionId::new(),
        process_gen: uuid::Uuid::new_v4().to_string(),
        provider: crate::session::Provider::Codex,
        args: vec![],
        cwd: dir.path().to_path_buf(),
        rows: 24,
        cols: 80,
        workspace: None,
        no_repo_config: false,
        cred_rows: Default::default(),
        credentials: false,
        profile_id: None,
    };
    let hook = crate::chat::codex::hook_command(&dir.path().join("chat/approval-hook.sh"));
    let env = LaunchEnv(vec![
        ("PATH".into(), "/usr/bin:/bin".into()),
        (
            "CODEX_CLI_BIN".into(),
            approval_agent().display().to_string(),
        ),
        ("FAKE_DIR".into(), fake.display().to_string()),
        ("FAKE_CODEX_HOOK".into(), hook),
    ]);
    let (handle, created_at_ms) = launcher.spawn(request.clone(), env).await.unwrap();
    let session = crate::runtime::broker::BrokerSession::launched(handle, &request, created_at_ms);
    agent_event(&fake, "started").await;
    let mut sessions = std::collections::BTreeMap::new();
    sessions.insert(session.id.clone(), session);
    keep_a_rule(&mut sessions, &fake, 1, "npm test").await;

    let mut bridge =
        super::HostBridge::open(&dir.path().join("journal"), None, Clock::default()).unwrap();
    let client = AstationClient::new();
    // Another account and device: every rule dropped.
    let other = super::Identity {
        account_id: "account-b".into(),
        atem_device_id: "device-b".into(),
        host_trust_gen: 1,
    };
    {
        let mut cx = super::Cx {
            client: &client,
            sessions: &mut sessions,
        };
        assert!(bridge.adopt_identity(&other, &mut cx));
    }
    assert!(next_rules(&mut sessions).await.is_empty());
    assert!(
        bridge
            .host
            .approval_rules(request.session_id.as_str())
            .is_empty()
    );

    // A new trust generation under that identity: dropped as well.
    keep_a_rule(&mut sessions, &fake, 2, "make").await;
    let newer = super::Identity {
        host_trust_gen: 2,
        ..other
    };
    {
        let mut cx = super::Cx {
            client: &client,
            sessions: &mut sessions,
        };
        assert!(bridge.adopt_identity(&newer, &mut cx));
    }
    assert!(next_rules(&mut sessions).await.is_empty());
    for session in sessions.values() {
        let _ = session.stop();
    }
}

// ── Refusal lines in runtime.log ──

const MARKER: &str = "SECRET-MARKER-7f3a";

/// The refusal lines written on this thread so far.
fn refusal_lines() -> Vec<String> {
    super::refusal_log::WRITTEN.with(|w| w.borrow().clone())
}

/// Waits until a refusal line `pick` accepts was written; that line.
async fn refusal_line(pick: impl Fn(&str) -> bool) -> String {
    tokio::time::timeout(WAIT, async {
        loop {
            if let Some(line) = refusal_lines().into_iter().find(|l| pick(l)) {
                return line;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no such refusal line; written: {:#?}", refusal_lines()))
}

/// The link carries no session (every host refuses r8): each request on it
/// is refused `unsupported_version` with one runtime.log line naming its
/// family, op, kind and session and why, never its content (a decode
/// failure keeps its category and a field name).
#[test]
fn refused_requests_are_logged_by_family_op_and_code_without_their_content() {
    local(async {
        super::refusal_log::WRITTEN.with(|w| w.borrow_mut().clear());
        let mut rt = Runtime::start(true).await;
        let (sid, pg) = ("ses-aaaaaaaaaaaa", uuid::Uuid::new_v4().to_string());
        let peer = &mut rt.peer;
        peer.attachment = uuid::Uuid::new_v4().to_string();

        // An r8 hello, and why it is refused.
        let id = peer.request("hello", json!({"revision": 8}));
        assert_eq!(peer.reply(&id).await["code"], "unsupported_version");
        let line = refusal_line(|l| l.contains("refused session/hello")).await;
        assert_eq!(
            line,
            "atem runtime: refused session/hello unsupported_version (no device list pinned)"
        );

        // A chat-v1 revoke of the wrong shape: a decode failure whose serde
        // error names the field (and would echo values).
        peer.chat(
            "submit",
            "conv-1",
            sid,
            &pg,
            json!({"generation": pg, "requestId": uuid::Uuid::new_v4().to_string(),
                   "approval_rule_revoke": {"rule": MARKER}}),
        );
        let line = refusal_line(|l| l.contains("refused agentChat/submit")).await;
        assert_eq!(
            line,
            format!(
                "atem runtime: refused agentChat/submit kind=approval_rule_revoke \
                 unsupported_version session={sid} \
                 (decode: agentChat: approval_rule_revoke: unknown field `rule`)"
            )
        );

        // A session-v1 submit whose kind is a value serde would echo.
        let id = peer.request(
            "submit",
            json!({"binding": peer.binding(sid, &pg, None),
                   "request_id": uuid::Uuid::new_v4().to_string(),
                   "kind": MARKER, "payload": {"text": MARKER}}),
        );
        assert_eq!(peer.reply(&id).await["code"], "unsupported_version");
        let line = refusal_line(|l| l.contains("refused session/submit")).await;
        assert_eq!(
            line,
            format!(
                "atem runtime: refused session/submit unsupported_version session={sid} \
                 (decode: unknown variant)"
            )
        );

        // A session-v1 revoke whose payload has the wrong shape.
        let id = peer.request(
            "submit",
            json!({"binding": peer.binding(sid, &pg, None),
                   "request_id": uuid::Uuid::new_v4().to_string(),
                   "kind": "approval_rule_revoke", "payload": {"rule": MARKER}}),
        );
        assert_eq!(peer.reply(&id).await["code"], "unsupported_version");
        let line = refusal_line(|l| {
            l.contains("kind=approval_rule_revoke") && l.contains("session/submit")
        })
        .await;
        assert!(
            line.starts_with(&format!(
                "atem runtime: refused session/submit kind=approval_rule_revoke \
                 unsupported_version session={sid} (decode: "
            )),
            "{line}"
        );

        // A well-formed terminal-v1 subscribe: the link has no session.
        peer.terminal("subscribe", sid, &pg, json!({}), None);
        let line = refusal_line(|l| l.contains("refused terminal/subscribe")).await;
        assert_eq!(
            line,
            format!(
                "atem runtime: refused terminal/subscribe unsupported_version session={sid} \
                 (no session on the link)"
            )
        );

        for line in refusal_lines() {
            assert!(!line.contains(MARKER), "{line}");
            assert!(!line.contains('{'), "{line}");
        }
        rt.shutdown().await;
    });
}

/// A link that isn't a verified pairing is refused as any link is, its
/// lines written the same way.
#[test]
fn an_unverified_link_is_refused_and_logged_as_any_link() {
    local(async {
        super::refusal_log::WRITTEN.with(|w| w.borrow_mut().clear());
        let mut rt = Runtime::start(false).await;
        let peer = &mut rt.peer;
        let id = peer.request("list", json!({}));
        assert_eq!(peer.reply(&id).await["code"], "unsupported_version");
        let line = refusal_line(|l| l.contains("refused session/list")).await;
        assert_eq!(
            line,
            "atem runtime: refused session/list unsupported_version (no session on the link)"
        );
        let id = uuid::Uuid::new_v4().to_string();
        peer.send(json!({"type":"session","data":{"v":1,"op":"hello","id":id,"x":MARKER}}));
        let refused = peer.reply(&id).await;
        assert_eq!(refused["code"], "unsupported_version", "{refused}");
        assert_eq!(refused["revision"], 9, "{refused}");
        let line = refusal_line(|l| l.contains("refused session/hello")).await;
        assert_eq!(
            line,
            "atem runtime: refused session/hello unsupported_version (no device list pinned)"
        );
        assert!(refusal_lines().iter().all(|l| !l.contains(MARKER)));
        rt.shutdown().await;
    });
}

#[test]
fn a_looping_client_gets_twenty_refusal_lines_per_window_and_a_summary() {
    local(async {
        super::refusal_log::WRITTEN.with(|w| w.borrow_mut().clear());
        let mut rt = Runtime::start(true).await;
        let peer = &mut rt.peer;
        let mut last = String::new();
        for _ in 0..35 {
            last = uuid::Uuid::new_v4().to_string();
            peer.send(json!({"type":"session","data":{"v":2,"op":"list","id":last,"x":MARKER}}));
        }
        peer.reply(&last).await;
        let refused = |lines: &[String]| lines.iter().filter(|l| l.contains("refused ")).count();
        assert_eq!(refused(&refusal_lines()), 20, "{:#?}", refusal_lines());
        assert!(!refusal_lines().iter().any(|l| l.contains("suppressed")));
        // The window ends: one summary line for the other 15.
        rt.clock.skip(super::refusal_log::WINDOW_MS);
        let line = refusal_line(|l| l.contains("suppressed")).await;
        assert_eq!(line, "atem runtime: \u{2026} 15 more refusals suppressed");
        assert_eq!(refused(&refusal_lines()), 20);
        rt.shutdown().await;
    });
}

// ── receipt result replies (r8 §D) ──

fn message(
    id: &str,
    role: crate::chat::session::Role,
    turn: &str,
) -> crate::chat::session::ChatMessage {
    crate::chat::session::ChatMessage {
        message_id: id.into(),
        role,
        origin: None,
        turn_id: turn.into(),
        request_id: None,
        created_at_ms: 0,
        parts: vec![crate::chat::adapter::Part::Text {
            id: "text".into(),
            markdown: "x".into(),
        }],
        task: None,
    }
}

fn chat_with(history: Vec<crate::chat::session::ChatMessage>) -> crate::chat::session::ChatSession {
    let mut snapshot = crate::chat::session::ChatSession::new("g".into(), 0).snapshot(0, 0);
    snapshot.history = history;
    crate::chat::session::ChatSession::restore("g".into(), snapshot)
}

/// A turn's replies from the retained history: its assistant messages
/// without cards, timeline order; complete while its user message is
/// retained, partial once it was evicted (or an id can't be named),
/// unavailable when nothing of the turn is left.
#[test]
fn turn_replies_follow_the_retained_history() {
    use crate::chat::adapter::{ApprovalCard, ApprovalCardState, Part};
    use crate::chat::session::{MAX_HISTORY_MESSAGES, Role};
    use crate::session_protocol::wire::Coverage;
    let mut card = message("approval-a1", Role::Assistant, "t7");
    card.parts = vec![Part::Approval(ApprovalCard {
        id: "approval".into(),
        approval_id: "a1".into(),
        tool: "Bash".into(),
        summary: "ls".into(),
        always_rules: Vec::new(),
        state: ApprovalCardState::Pending,
        rule_id: None,
        note: None,
        reason: None,
    })];
    let history = vec![
        message("t6-u", Role::User, "t6"),
        message("t6-a", Role::Assistant, "t6"),
        message("t7-u", Role::User, "t7"),
        message("t7-a-1", Role::Assistant, "t7"),
        card,
        message("t7-a-2", Role::Assistant, "t7"),
    ];
    let chat = chat_with(history.clone());
    let r = crate::chat::history::turn_replies(&chat, "t7", "t7-u");
    assert_eq!(r.ids, vec!["t7-a-1", "t7-a-2"]);
    assert_eq!(r.coverage, Coverage::Complete);
    assert_eq!(
        crate::chat::history::turn_replies(&chat, "t9", "t9-u").coverage,
        Coverage::Unavailable
    );

    // Late content shows; an id that can't be named makes it partial.
    let mut more = history.clone();
    more.push(message("t7-a-3", Role::Assistant, "t7"));
    more.push(message("t7 bad", Role::Assistant, "t7"));
    let r = crate::chat::history::turn_replies(&chat_with(more), "t7", "t7-u");
    assert_eq!(r.ids, vec!["t7-a-1", "t7-a-2", "t7-a-3"]);
    assert_eq!(r.coverage, Coverage::Partial);

    // Eviction (oldest first): the user message and the first reply go.
    let mut long = vec![
        message("t7-u", Role::User, "t7"),
        message("t7-a-1", Role::Assistant, "t7"),
    ];
    for i in 0..MAX_HISTORY_MESSAGES {
        long.push(message(&format!("t7-b-{i}"), Role::Assistant, "t7"));
    }
    let chat = chat_with(long);
    let r = crate::chat::history::turn_replies(&chat, "t7", "t7-u");
    assert_eq!(r.ids.len(), MAX_HISTORY_MESSAGES);
    assert_eq!(r.ids[0], "t7-b-0");
    assert_eq!(r.coverage, Coverage::Partial);
}

async fn status(client: &mut RuntimeClient) -> crate::runtime::protocol::RuntimeStatus {
    client.send(&ClientMsg::Status).await.unwrap();
    expect(client, |m| match m {
        RuntimeMsg::Status { status } => Some(status),
        _ => None,
    })
    .await
}

/// What the server's `status` reply carries about authorization: whether a
/// device list is pinned (`list_pinned`, from the bridge) and whether the
/// journal halted. No attachment, welcome or refusal is reported.
#[test]
fn the_status_reply_reports_the_pin_and_the_journal() {
    local(async {
        let mut rt = Runtime::start(true).await;
        let mut client = rt.client().await;
        let s = status(&mut client).await;
        assert!(!s.list_pinned);
        assert!(!s.journal_halted);
        assert!(s.host_error.is_none());
        rt.shutdown().await;

        let mut rt = Runtime::start_prepared(true, |profile| {
            let paths = crate::paths::ProfilePaths::in_dir(profile);
            test_r9::pin_list(&paths, ACCOUNT, DEVICE, TRUST_GEN);
        })
        .await;
        let mut client = rt.client().await;
        let deadline = std::time::Instant::now() + WAIT;
        loop {
            let s = status(&mut client).await;
            if s.list_pinned {
                assert!(!s.journal_halted);
                assert!(s.host_error.is_none());
                break;
            }
            assert!(std::time::Instant::now() < deadline, "list never pinned");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        rt.shutdown().await;
    });
}

/// r9 §R9.3: a device list that can't be opened is a typed state (Task 7
/// refuses r9 admission on it), distinct from "no device list", and leaves
/// the session host up (no `host_error`).
#[test]
fn a_device_list_that_cant_be_opened_is_reported_apart_from_none() {
    use crate::session_protocol::membership::DeviceList;
    let dir = short_dir();
    let profile = dir.path().join("profile");
    let sources = crate::profile::Sources::in_dir(&profile);
    let journal = dir.path().join("journal");
    let bridge = super::HostBridge::open(&journal, Some(&sources), Clock::default()).unwrap();
    assert!(matches!(bridge.device_list(), DeviceList::None));
    drop(bridge);
    let pairing = &sources.paths.pairing;
    crate::session_protocol::membership::store::private_dir(pairing.dir()).unwrap();
    std::fs::write(&pairing.membership, b"{damaged").unwrap();
    let bridge = super::HostBridge::open(&journal, Some(&sources), Clock::default()).unwrap();
    assert!(matches!(bridge.device_list(), DeviceList::Failed));
    assert!(
        bridge.host_error().is_none(),
        "the session host is unaffected"
    );
}

/// No host sends a clear push (`push_approval`, `push_resolved`): the link
/// carries no session, so an approval on a host without a device list
/// opens and ends with nothing about it in clear to the relay. (A host
/// with a list sends R9.9's sealed hints instead.)
#[test]
fn no_host_sends_a_clear_push() {
    local(async {
        let mut rt = Runtime::start(true).await;
        let mut client = rt.client().await;
        let fake = rt.dir.path().join("fake");
        let session = rt.launch_approval_agent(&mut client, "codex", &fake).await;
        let sid = session.id.clone();
        ask(
            &fake,
            1,
            json!({"tool_name": "shell", "tool_input": {"command": "cargo build"}}),
        );
        // Its hook asked and waits; the broker opens the approval meanwhile.
        agent_event(&fake, "asked 1").await;
        rt.peer.drain(Duration::from_millis(800)).await;
        // It ends (released by local input).
        attach_client(&mut client, &sid, 24, 80).await;
        client.send(&ClientMsg::input(&sid, b"L")).await.unwrap();
        agent_event(&fake, "answer 1 none ").await;
        let peer = &mut rt.peer;
        peer.drain(Duration::from_millis(800)).await;
        assert!(
            !peer.seen.iter().any(|v| v["type"] == "relay"),
            "nothing in clear to the relay: {:#?}",
            peer.seen
        );
        rt.shutdown().await;
    });
    // A pinned host: the broker demonstrably opened the approval and ended
    // it (R9.9's sealed hints, open then resolved), and still nothing in
    // clear went with them.
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let mut client = rt.client().await;
        let fake = rt.dir.path().join("fake");
        let session = rt.launch_approval_agent(&mut client, "codex", &fake).await;
        let sid = session.id.clone();
        let peer = &mut rt.peer;
        peer.hello().await;
        listed(peer, &sid).await;
        ask(
            &fake,
            1,
            json!({"tool_name": "shell", "tool_input": {"command": "cargo build"}}),
        );
        let hint = peer.wait(is_hint).await;
        let aid = hint["hints"][0]["body"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        attach_client(&mut client, &sid, 24, 80).await;
        client.send(&ClientMsg::input(&sid, b"L")).await.unwrap();
        agent_event(&fake, "answer 1 none ").await;
        let peer = &mut rt.peer;
        hint_state(peer, &aid, "resolved").await;
        peer.drain(Duration::from_millis(500)).await;
        assert!(
            !peer.seen.iter().any(|v| {
                v["type"] == "relay"
                    && matches!(v["op"].as_str(), Some("push_approval" | "push_resolved"))
            }),
            "nothing in clear: {:#?}",
            peer.seen
        );
        rt.shutdown().await;
    });
}

/// What a pinned host's bare Astation link answers today with no session
/// (characterization, #128): an r8 `hello`, a revision 9 one, one with no
/// revision, a `list` before any hello, a terminal-v1 `subscribe` and a
/// chat-v1 `open`.
#[test]
fn a_pinned_hosts_link_answers_without_a_session() {
    local(async {
        let mut rt = Runtime::start_pinned().await;
        let peer = &mut rt.peer;
        // Never `hello`: the link stays bare, no channel.
        let sent = [
            peer.request("hello", json!({"revision": 8})),
            peer.request("hello", json!({"revision": 9})),
            peer.request("hello", json!({})),
            peer.request("list", json!({})),
        ];
        let detail = "this host has a device list: connect with atem-session revision 9";
        // A hello (any revision, or none): `unsupported_version`, revision 9.
        for (n, id) in sent[..3].iter().enumerate() {
            let r = peer.reply(id).await;
            assert_eq!(
                (r["op"].as_str(), r["code"].as_str()),
                (Some("error"), Some("unsupported_version")),
                "hello {n}: {r}"
            );
            assert_eq!(r["revision"], 9, "hello {n}: {r}");
            assert_eq!(r["detail"], detail, "hello {n}: {r}");
            assert_eq!(r["re"], id.as_str());
        }
        // A `list` before any hello: the same code, but no revision or detail.
        let r = peer.reply(&sent[3]).await;
        assert_eq!(
            (r["op"].as_str(), r["code"].as_str()),
            (Some("error"), Some("unsupported_version")),
            "list: {r}"
        );
        assert!(
            r.get("revision").is_none() && r.get("detail").is_none(),
            "list: {r}"
        );
        assert_eq!(r["re"], sent[3].as_str());
        // A terminal `subscribe` and a chat `open` (they carry no request id,
        // so no `re`): a session `error` `unsupported_version`, nothing more,
        // in the order sent.
        peer.send(json!({"type": "terminal", "data": {
            "v": 1, "op": "subscribe", "terminal_id": "ses-aaaaaaaaaaaa"}}));
        peer.send(json!({"type": "agentChat", "data": {
            "v": 1, "op": "open", "conversationId": "c1", "agentId": "ses-aaaaaaaaaaaa"}}));
        let from = peer.seen.len();
        peer.drain(Duration::from_millis(800)).await;
        let later: Vec<&Value> = peer.seen[from..].iter().collect();
        assert_eq!(later.len(), 2, "{later:#?}");
        for r in later {
            assert_eq!(r["type"], "session", "{r}");
            let d = &r["data"];
            assert_eq!(
                (d["op"].as_str(), d["code"].as_str()),
                (Some("error"), Some("unsupported_version")),
                "{r}"
            );
            for absent in ["re", "revision", "detail"] {
                assert!(d.get(absent).is_none(), "{absent} in {r}");
            }
        }
        rt.shutdown().await;
    });
}

/// M-b (66ea556): a pin seen half written (its key and applied head, the
/// list not yet) is opened once it is finished, even when the list lands
/// right after the reopen read the files: the stamp kept is the one read
/// before opening, so the next pass sees the change. With the stamp read
/// again after the open, the list landing in that window would never be
/// opened.
#[test]
fn a_pin_finished_right_after_a_reopen_is_opened_on_the_next_pass() {
    use crate::session_protocol::membership::r9log::{TestLog, secret};
    use crate::session_protocol::membership::{HostPin, MembershipHost};
    use std::sync::atomic::{AtomicBool, Ordering};
    local(async {
        let mut rt = Runtime::start(true).await;
        let mut client = rt.client().await;
        // The runtime serves its link (an r8 hello refused: no list yet).
        let id = rt.peer.request("hello", json!({"revision": 8}));
        assert_eq!(rt.peer.reply(&id).await["code"], "unsupported_version");
        let pairing = crate::paths::ProfilePaths::in_dir(&rt.dir.path().join("profile")).pairing;
        let journal = rt.dir.path().join("state").join("journal");
        // The whole pin, written elsewhere first.
        let staging = rt.dir.path().join("staging");
        let staged = crate::paths::ProfilePaths::in_dir(&staging).pairing;
        let staged_journal = staging.join("journal");
        crate::session_protocol::membership::store::private_dir(&staged_journal).unwrap();
        let mut log = TestLog::genesis(ACCOUNT, &secret("bridge astation"));
        log.add_host(DEVICE, TRUST_GEN, &secret("bridge host"));
        let pin = HostPin {
            host_id: DEVICE.into(),
            host_trust_gen: TRUST_GEN,
        };
        MembershipHost::pin(
            &staged,
            &staged_journal,
            &pin,
            &log.log,
            &secret("bridge host"),
        )
        .unwrap();
        // The list lands right after the reopen that saw the rest.
        let fired = std::sync::Arc::new(AtomicBool::new(false));
        let (list_from, list_to, flag) = (
            staged.membership.clone(),
            pairing.membership.clone(),
            fired.clone(),
        );
        super::AFTER_REOPEN.lock().unwrap().push((
            pairing.dir().to_path_buf(),
            Box::new(move || {
                std::fs::copy(&list_from, &list_to).unwrap();
                flag.store(true, Ordering::SeqCst);
            }),
        ));
        // The key and the applied head first, as the pin writes them.
        crate::session_protocol::membership::store::private_dir(pairing.dir()).unwrap();
        std::fs::copy(&staged.host_channel_key, &pairing.host_channel_key).unwrap();
        std::fs::copy(
            staged_journal.join("membership_applied"),
            journal.join("membership_applied"),
        )
        .unwrap();
        let deadline = std::time::Instant::now() + WAIT;
        loop {
            let state = status(&mut client).await.device_list.map(|d| d.state);
            if fired.load(Ordering::SeqCst) && state.as_deref() == Some("open") {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the finished pin was never opened (hook fired: {}, state {state:?})",
                fired.load(Ordering::SeqCst)
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        rt.shutdown().await;
    });
}

/// Re-review N3: a missing `runtime_epoch` next to the journal's state was
/// lost, not fresh: the counter never restarts at 1 (a reused epoch could
/// match an old clean close or clean checkpoint). The previous run isn't
/// vouched for, even by a clean close naming the old epoch, and the new
/// epoch is above every earlier one.
#[test]
fn a_lost_runtime_epoch_never_restarts_the_counter() {
    let dir = short_dir();
    let journal = dir.path().join("journal");
    let mut bridge = super::HostBridge::open(&journal, None, Clock::default()).unwrap();
    let first = bridge.host().context().runtime_epoch;
    assert_eq!(first, 1);
    bridge.close_cleanly();
    drop(bridge);
    assert!(journal.join("clean_close").exists());
    std::fs::remove_file(journal.join("runtime_epoch")).unwrap();
    let bridge = super::HostBridge::open(&journal, None, Clock::default()).unwrap();
    assert!(
        !bridge.host().previous_run_clean(),
        "a lost counter vouches for no clean close"
    );
    let epoch = bridge.host().context().runtime_epoch;
    assert!(
        epoch > 1_000_000_000_000,
        "above every earlier epoch: {epoch}"
    );
    assert!(bridge.host_error().is_none());
    drop(bridge);
    let again = super::HostBridge::open(&journal, None, Clock::default()).unwrap();
    assert_eq!(again.host().context().runtime_epoch, epoch + 1);
}

/// Re-review F2: after the whole journal directory is lost, a surviving
/// file that names an earlier epoch (the device list's clean checkpoint, a
/// fault record) makes the counter lost, not fresh, and the next epoch is
/// above every epoch they name, even one above the wall clock in ms.
#[test]
fn a_lost_journal_takes_an_epoch_above_every_recorded_one() {
    let dir = short_dir();
    let journal = dir.path().join("journal");
    std::fs::create_dir_all(&journal).unwrap();
    let pairing = crate::paths::ProfilePaths::in_dir(&dir.path().join("profile")).pairing;
    crate::paths::write_test_file(&pairing.membership, b"{}");
    // Nothing names an epoch: fresh.
    assert_eq!(
        super::current_runtime_epoch(&journal, Some(&pairing)).unwrap(),
        super::PreviousEpoch::Known(0)
    );
    let high = 9_000_000_000_000_000u64;
    for (path, body) in [
        (
            pairing.membership.clone(),
            serde_json::json!({"checkpoint": {"runtime_epoch": high, "at_wall": 1}}),
        ),
        (
            pairing.fault.clone(),
            serde_json::json!({"v": 1, "runtime_epoch": high + 5}),
        ),
        (
            journal.join("membership_fault"),
            serde_json::json!({"v": 1, "runtime_epoch": high + 9}),
        ),
    ] {
        crate::paths::write_test_file(&path, body.to_string());
        assert_eq!(
            super::current_runtime_epoch(&journal, Some(&pairing)).unwrap(),
            super::PreviousEpoch::Lost
        );
    }
    let epoch = super::next_runtime_epoch(&journal, Some(&pairing)).unwrap();
    assert_eq!(epoch, high + 10);
    assert_eq!(
        super::next_runtime_epoch(&journal, Some(&pairing)).unwrap(),
        high + 11
    );
}

/// §R9.7b: the relay link answers the relay's `host_challenge` only on a
/// host with a pinned device list that can serve, at most once per
/// challenge and one at a time, for
/// the link's own room; the proof verifies with the shared verifier
/// against the host's log. Held or frozen: nothing.
#[test]
fn the_host_route_is_answered_only_with_a_pinned_list_that_can_serve() {
    use crate::session_protocol::membership::r9log::{TestLog, secret};
    use crate::session_protocol::membership::{HostPin, MembershipHost};
    use crate::session_protocol::r9::route::{self, LinkRoute, RouteState};
    use atem_client::host_route::{HostChallenge, verify_host_route_message};
    const ROOM: &str = "astation-room";
    const ATEM_ID: &str = "hosta-0000000-1a2b3c4d";
    let dir = short_dir();
    let sources = crate::profile::Sources::in_dir(&dir.path().join("profile"));
    let journal = dir.path().join("journal");
    let challenge = |room: &str| HostChallenge::new(room).to_json().to_string();

    // No device list: no answer.
    let bridge = super::HostBridge::open(&journal, Some(&sources), Clock::default()).unwrap();
    let handle = route::new_handle();
    route::set(&handle, bridge.route_state());
    assert!(matches!(
        bridge.route_state(),
        RouteState::Off("no device list")
    ));
    assert_eq!(
        LinkRoute::new(handle.clone(), ROOM, ATEM_ID).answer(&challenge(ROOM)),
        None
    );
    drop(bridge);

    // A pinned list: answered at its head, verified by the relay's verifier.
    let mut log = TestLog::genesis(ACCOUNT, &secret("bridge astation"));
    log.add_host(DEVICE, TRUST_GEN, &secret("bridge host"));
    let pairing = sources.paths.pairing.clone();
    let pin = HostPin {
        host_id: DEVICE.into(),
        host_trust_gen: TRUST_GEN,
    };
    MembershipHost::pin(&pairing, &journal, &pin, &log.log, &secret("bridge host")).unwrap();
    let bridge = super::HostBridge::open(&journal, Some(&sources), Clock::default()).unwrap();
    // Nothing held: no recovery wait keeps the runtime up (#234 item 2).
    assert!(!bridge.recovery_holds_runtime());
    route::set(&handle, bridge.route_state());
    let mut link = LinkRoute::new(handle.clone(), ROOM, ATEM_ID);
    let first = HostChallenge::new(ROOM);
    let text = first.to_json().to_string();
    let answer = link.answer(&text).expect("answered");
    let route = verify_host_route_message(&log.log, answer.as_bytes(), &first.nonce, ROOM, ATEM_ID)
        .unwrap();
    assert_eq!(route.host_id, DEVICE);
    assert_eq!(route.head, log.log.head());
    // One challenge at a time: a repeat or a new one is ignored while the
    // link's proof has no verdict.
    assert_eq!(link.answer(&text), None);
    assert_eq!(link.answer(&challenge(ROOM)), None, "one at a time");
    // Never for another room; a malformed one ignored.
    let mut fresh = LinkRoute::new(handle.clone(), ROOM, ATEM_ID);
    assert_eq!(fresh.answer(&challenge("another-room")), None);
    assert_eq!(
        fresh.answer(r#"{"type":"relay","op":"host_challenge","v":1,"room":"astation-room"}"#),
        None
    );
    assert!(fresh.answer(&challenge(ROOM)).is_some());
    drop(bridge);

    // Held (a fault record): nothing.
    crate::paths::write_test_file(
        &pairing.fault,
        json!({"v": 1, "runtime_epoch": 1}).to_string(),
    );
    let bridge = super::HostBridge::open(&journal, Some(&sources), Clock::default()).unwrap();
    assert!(matches!(
        bridge.route_state(),
        RouteState::Off("device list held")
    ));
    route::set(&handle, bridge.route_state());
    assert_eq!(
        LinkRoute::new(handle.clone(), ROOM, ATEM_ID).answer(&challenge(ROOM)),
        None
    );
    drop(bridge);
}

/// Astation's 6a (the cutover's follow-up): Astation's "Deny and revoke"
/// commits `remove_host` of this host. The pinned list still opens, but it
/// no longer holds this host: the route signs no proof the relay would
/// refuse (`unknown_host`), so nothing reconnects for one, and the device
/// list's status is `removed`, with the entry and how to re-pair, from the
/// runtime and from the files alike.
#[test]
fn a_host_its_list_removed_answers_no_host_challenge_and_says_so() {
    use crate::session_protocol::membership::r9log::{MAC, TestLog, secret};
    use crate::session_protocol::membership::{
        HOST_REMOVED, HostPin, HostRemoved, MembershipHost, host_removed_text, passive_status,
    };
    use crate::session_protocol::r9::route::{self, LinkRoute, RouteState};
    use atem_client::host_route::HostChallenge;
    use atem_client::membership::entry::Action;
    let dir = short_dir();
    let sources = crate::profile::Sources::in_dir(&dir.path().join("profile"));
    let journal = dir.path().join("journal");
    let mut log = TestLog::genesis(ACCOUNT, &secret("bridge astation"));
    log.add_host(DEVICE, TRUST_GEN, &secret("bridge host"));
    log.append(
        MAC,
        Action::RemoveHost {
            host_id: DEVICE.into(),
        },
    );
    let removed_at = log.log.head().seq;
    log.add_native("dev-phone", &["control", "view"]);
    let pairing = sources.paths.pairing.clone();
    let pin = HostPin {
        host_id: DEVICE.into(),
        host_trust_gen: TRUST_GEN,
    };
    MembershipHost::pin(&pairing, &journal, &pin, &log.log, &secret("bridge host")).unwrap();
    let bridge = super::HostBridge::open(&journal, Some(&sources), Clock::default()).unwrap();
    assert!(
        matches!(bridge.route_state(), RouteState::Off(why) if why == HOST_REMOVED),
        "no proof for a host the list removed"
    );
    let handle = route::new_handle();
    route::set(&handle, bridge.route_state());
    let text = HostChallenge::new("astation-room").to_json().to_string();
    assert_eq!(
        LinkRoute::new(handle, "astation-room", "atem-x").answer(&text),
        None
    );
    let status = bridge.device_list_status().expect("a pinned list");
    assert_eq!(status.state, "removed");
    let expected = host_removed_text(HostRemoved {
        seq: Some(removed_at),
    });
    assert_eq!(
        expected,
        format!(
            "this host was removed from the device list (remove_host at seq {removed_at}); remote access is off; re-pair: atem unpair, then atem pair"
        )
    );
    assert!(status.text.starts_with(&expected), "{}", status.text);
    // The files, with no runtime: the same.
    let (state, passive, _, _) = passive_status(&pairing).expect("the files");
    assert_eq!((state, passive), ("removed", expected));
}

/// #292's review: a host the list removed while the runtime runs, its
/// host channel key loaded (the list was open at the start): once the
/// `remove_host` of it commits, the route is off and no challenge is
/// answered, though the key is still loaded.
#[test]
fn a_host_removed_while_it_runs_signs_no_more_proofs() {
    use crate::session_protocol::membership::r9log::{MAC, secret};
    use crate::session_protocol::membership::{HOST_REMOVED, HostFences, HostPin, MembershipHost};
    use crate::session_protocol::r9::route::{self, LinkRoute, RouteState};
    use atem_client::host_route::HostChallenge;
    use atem_client::membership::entry::Action;
    const ROOM: &str = "astation-room";
    let dir = short_dir();
    let sources = crate::profile::Sources::in_dir(&dir.path().join("profile"));
    let journal = dir.path().join("journal");
    let mut log = TestLog::genesis(ACCOUNT, &secret("bridge astation"));
    log.add_host(DEVICE, TRUST_GEN, &secret("bridge host"));
    let pin = HostPin {
        host_id: DEVICE.into(),
        host_trust_gen: TRUST_GEN,
    };
    let pairing = sources.paths.pairing.clone();
    MembershipHost::pin(&pairing, &journal, &pin, &log.log, &secret("bridge host")).unwrap();
    let mut bridge = super::HostBridge::open(&journal, Some(&sources), Clock::default()).unwrap();
    assert!(bridge.host_key.is_some(), "the key loaded at the start");
    let handle = route::new_handle();
    route::set(&handle, bridge.route_state());
    assert!(matches!(bridge.route_state(), RouteState::Ready { .. }));
    let challenge = || HostChallenge::new(ROOM).to_json().to_string();
    assert!(
        LinkRoute::new(handle.clone(), ROOM, "atem-x")
            .answer(&challenge())
            .is_some(),
        "answered before the removal"
    );
    // Astation's "Deny and revoke", carried live.
    let removal = log.append(
        MAC,
        Action::RemoveHost {
            host_id: DEVICE.into(),
        },
    );
    let removal =
        atem_client::canonical::StrictValue::parse(removal.to_string().as_bytes(), usize::MAX)
            .unwrap();
    let membership = bridge.membership.as_mut().unwrap();
    let mut fences = HostFences::new(&mut bridge.host);
    membership.apply_carriage(&[removal], &r9log::host_now(), &mut fences);
    assert_eq!(bridge.membership.as_ref().unwrap().head(), log.log.head());
    assert!(bridge.host_key.is_some(), "the key is still loaded");
    assert!(
        matches!(bridge.route_state(), RouteState::Off(why) if why == HOST_REMOVED),
        "the route is off"
    );
    route::set(&handle, bridge.route_state());
    assert_eq!(
        LinkRoute::new(handle, ROOM, "atem-x").answer(&challenge()),
        None,
        "no proof after the removal"
    );
    assert_eq!(bridge.device_list_status().unwrap().state, "removed");
}

/// #292's review, the negative case: a `remove_host` of another host
/// leaves this host's list open and its route serving, from the runtime
/// and from the files, and custody's facts don't read it as this host's
/// removal.
#[test]
fn removing_another_host_leaves_this_host_open() {
    use crate::session_protocol::membership::r9log::{MAC, secret};
    use crate::session_protocol::membership::{
        HostPin, MembershipHost, host_removed_at, passive_status,
    };
    use crate::session_protocol::r9::route::RouteState;
    use atem_client::membership::entry::Action;
    let dir = short_dir();
    let sources = crate::profile::Sources::in_dir(&dir.path().join("profile"));
    let journal = dir.path().join("journal");
    let mut log = TestLog::genesis(ACCOUNT, &secret("bridge astation"));
    log.add_host(DEVICE, TRUST_GEN, &secret("bridge host"));
    log.add_host("device-2", 1, &secret("another host"));
    log.append(
        MAC,
        Action::RemoveHost {
            host_id: "device-2".into(),
        },
    );
    let pin = HostPin {
        host_id: DEVICE.into(),
        host_trust_gen: TRUST_GEN,
    };
    let pairing = sources.paths.pairing.clone();
    MembershipHost::pin(&pairing, &journal, &pin, &log.log, &secret("bridge host")).unwrap();
    let mut bridge = super::HostBridge::open(&journal, Some(&sources), Clock::default()).unwrap();
    assert!(matches!(bridge.route_state(), RouteState::Ready { .. }));
    assert_eq!(bridge.device_list_status().unwrap().state, "open");
    assert_eq!(passive_status(&pairing).unwrap().0, "open");
    let m = bridge.membership.as_ref().unwrap();
    assert_eq!(host_removed_at(m.membership(), DEVICE), None);
    assert!(host_removed_at(m.membership(), "device-2").is_some());
    let facts = bridge.custody_facts(0);
    assert!(!facts.list.expect("a list").removed());
}

/// #292's review: the list's own state is said before "removed" (a
/// reading of an open committed head), everywhere: a frozen or held list
/// that also holds a `remove_host` of this host is frozen or held to the
/// runtime's device list status, to the files' and to the route.
#[test]
fn a_frozen_or_held_list_is_said_before_a_removal() {
    use crate::session_protocol::membership::r9log::{MAC, secret};
    use crate::session_protocol::membership::{HostPin, MembershipHost, passive_status};
    use crate::session_protocol::r9::route::RouteState;
    use atem_client::membership::entry::Action;
    for (state, route) in [
        ("frozen", "device list frozen"),
        ("held", "device list held"),
    ] {
        let dir = short_dir();
        let sources = crate::profile::Sources::in_dir(&dir.path().join("profile"));
        let journal = dir.path().join("journal");
        let mut log = TestLog::genesis(ACCOUNT, &secret("bridge astation"));
        log.add_host(DEVICE, TRUST_GEN, &secret("bridge host"));
        log.append(
            MAC,
            Action::RemoveHost {
                host_id: DEVICE.into(),
            },
        );
        let pin = HostPin {
            host_id: DEVICE.into(),
            host_trust_gen: TRUST_GEN,
        };
        let pairing = sources.paths.pairing.clone();
        MembershipHost::pin(&pairing, &journal, &pin, &log.log, &secret("bridge host")).unwrap();
        match state {
            // A freeze file that can't be read: frozen, fail closed.
            "frozen" => crate::paths::write_test_file(&pairing.freeze, b"{damaged"),
            _ => crate::paths::write_test_file(
                &pairing.fault,
                json!({"v": 1, "runtime_epoch": 1}).to_string(),
            ),
        }
        let bridge = super::HostBridge::open(&journal, Some(&sources), Clock::default()).unwrap();
        assert!(
            matches!(bridge.route_state(), RouteState::Off(why) if why == route),
            "{state}: the route is off for the list's state"
        );
        let status = bridge.device_list_status().expect("a pinned list");
        assert_eq!(status.state, state, "{}", status.text);
        assert!(!status.text.contains("removed"), "{}", status.text);
        let (passive, text, _, _) = passive_status(&pairing).expect("the files");
        assert_eq!(passive, state, "{text}");
        assert!(!text.contains("removed"), "{text}");
    }
    // The files with an unfinished write to replay: that first too.
    let dir = short_dir();
    let sources = crate::profile::Sources::in_dir(&dir.path().join("profile"));
    let journal = dir.path().join("journal");
    let mut log = TestLog::genesis(ACCOUNT, &secret("bridge astation"));
    log.add_host(DEVICE, TRUST_GEN, &secret("bridge host"));
    log.append(
        MAC,
        Action::RemoveHost {
            host_id: DEVICE.into(),
        },
    );
    let pin = HostPin {
        host_id: DEVICE.into(),
        host_trust_gen: TRUST_GEN,
    };
    let pairing = sources.paths.pairing.clone();
    MembershipHost::pin(&pairing, &journal, &pin, &log.log, &secret("bridge host")).unwrap();
    assert_eq!(passive_status(&pairing).unwrap().0, "removed");
    crate::paths::write_test_file(&pairing.carriage, b"{}");
    let (passive, text, _, _) = passive_status(&pairing).unwrap();
    assert_eq!(passive, "replay", "{text}");
}

/// #292's review: a list that no longer holds this host though no entry
/// names it (never with a verified pin) claims no `remove_host` entry.
#[test]
fn a_removal_no_entry_names_claims_no_entry() {
    use crate::session_protocol::membership::r9log::secret;
    use crate::session_protocol::membership::{HostRemoved, host_removed_at, host_removed_text};
    let mut log = TestLog::genesis(ACCOUNT, &secret("bridge astation"));
    log.add_host(DEVICE, TRUST_GEN, &secret("bridge host"));
    let removed = host_removed_at(&log.log, "never-added").expect("not in the list");
    assert_eq!(removed, HostRemoved { seq: None });
    assert_eq!(
        host_removed_text(removed),
        "this host was removed from the device list; remote access is off; re-pair: atem unpair, then atem pair"
    );
}

/// #234 item 2 (option B; owner decision 2026-12-20): a host paired during
/// the account's recovery, its own `add_host` held behind the kit manager's
/// pending `recovery_add`. The list opens and its key loads (the held
/// `add_host`'s), but the route signs no proof (it isn't in its committed
/// list yet), and the device list's status says it waits, with when, from
/// the runtime and from the files alike; the Authorization line says so
/// too.
#[test]
fn a_host_paired_during_the_accounts_recovery_waits_with_no_route() {
    use crate::session_protocol::membership::r9log::{TestLog, secret};
    use crate::session_protocol::membership::{
        HostPin, MembershipHost, RECOVERY_WAIT_ROUTE, passive_recovery_wait, passive_status,
    };
    use crate::session_protocol::r9::route::{self, LinkRoute, RouteState};
    use atem_client::host_route::HostChallenge;
    use atem_client::membership::{HeldTail, Membership};
    let dir = short_dir();
    let sources = crate::profile::Sources::in_dir(&dir.path().join("profile"));
    let journal = dir.path().join("journal");
    let mut log = TestLog::genesis(ACCOUNT, &secret("lost mac"));
    log.recovery_add_keyed("dev-kit", &secret("bridge astation"));
    let host_pub = ed25519_dalek::SigningKey::from_bytes(&secret("bridge host"))
        .verifying_key()
        .to_bytes();
    log.add_host_pub_by("dev-kit", DEVICE, TRUST_GEN, &host_pub);
    let verified =
        Membership::verify_chain(ACCOUNT, &log.genesis_hash(), &log.entries, &log.now).unwrap();
    let (index, on) = verified.deferred.expect("held behind the recovery");
    let held = HeldTail {
        on,
        entries: log.entries[index..].to_vec(),
    };
    let pairing = sources.paths.pairing.clone();
    let pin = HostPin {
        host_id: DEVICE.into(),
        host_trust_gen: TRUST_GEN,
    };
    crate::session_protocol::membership::store::private_dir(&journal).unwrap();
    MembershipHost::pin_locked(
        &pairing,
        &journal,
        &pin,
        &verified.membership,
        Some(&held),
        &secret("bridge host"),
        None,
    )
    .unwrap();
    let bridge = super::HostBridge::open(&journal, Some(&sources), Clock::default()).unwrap();
    assert!(
        matches!(bridge.route_state(), RouteState::Off(why) if why == RECOVERY_WAIT_ROUTE),
        "no proof while waiting"
    );
    let handle = route::new_handle();
    route::set(&handle, bridge.route_state());
    let text = HostChallenge::new("astation-room").to_json().to_string();
    assert_eq!(
        LinkRoute::new(handle, "astation-room", "atem-x").answer(&text),
        None
    );
    let status = bridge.device_list_status().expect("a pinned list");
    assert_eq!(status.state, "waiting");
    assert!(
        status.text.starts_with(
            "paired, waiting for the recovery (usable after about 24 h more of this host running)"
        ),
        "{}",
        status.text
    );
    assert!(
        status
            .authorization
            .as_deref()
            .is_some_and(|a| a.starts_with(
                "not authorized (paired, waiting for the account's recovery: usable after about 24 h more of this host running"
            )),
        "{status:?}"
    );
    // The files, with no runtime: the same.
    let (state, passive, _, _) = passive_status(&pairing).expect("the files");
    assert_eq!(state, "waiting");
    assert_eq!(
        passive,
        "paired, waiting for the recovery (usable after about 24 h more of this host running)"
    );
    assert!(passive_recovery_wait(&pairing).is_some());
    // The runtime stays up while it waits on an open list (re-review M3)…
    assert!(bridge.recovery_holds_runtime());
    drop(bridge);
    // …and not once the list's own state stops it (a freeze file that
    // doesn't read: frozen).
    crate::paths::write_test_file(&pairing.freeze, b"{damaged");
    let bridge = super::HostBridge::open(&journal, Some(&sources), Clock::default()).unwrap();
    assert!(!bridge.recovery_holds_runtime());
}

/// §R9.7b: a frozen device list answers no challenge.
#[test]
fn a_frozen_host_answers_no_host_challenge() {
    use crate::session_protocol::membership::r9log::{TestLog, secret};
    use crate::session_protocol::membership::{HostPin, MembershipHost};
    use crate::session_protocol::r9::route::{self, LinkRoute, RouteState};
    use atem_client::host_route::HostChallenge;
    let dir = short_dir();
    let sources = crate::profile::Sources::in_dir(&dir.path().join("profile"));
    let journal = dir.path().join("journal");
    let mut log = TestLog::genesis(ACCOUNT, &secret("bridge astation"));
    log.add_host(DEVICE, TRUST_GEN, &secret("bridge host"));
    let pairing = sources.paths.pairing.clone();
    let pin = HostPin {
        host_id: DEVICE.into(),
        host_trust_gen: TRUST_GEN,
    };
    MembershipHost::pin(&pairing, &journal, &pin, &log.log, &secret("bridge host")).unwrap();
    // A freeze file that can't be read: frozen, fail closed.
    crate::paths::write_test_file(&pairing.freeze, b"{damaged");
    let bridge = super::HostBridge::open(&journal, Some(&sources), Clock::default()).unwrap();
    assert!(matches!(
        bridge.route_state(),
        RouteState::Off("device list frozen")
    ));
    let handle = route::new_handle();
    route::set(&handle, bridge.route_state());
    let text = HostChallenge::new("astation-room").to_json().to_string();
    assert_eq!(
        LinkRoute::new(handle, "astation-room", "atem-x").answer(&text),
        None
    );
}

/// Task 17 review M4 (design I.1.3, Decision 13): at the call site a
/// native member is delegated only while the host's device list is open
/// and serving (pinned, not held, frozen or faulted), and only with
/// `host.delegated` on; otherwise it is v1, whatever the list says of it.
#[test]
fn a_native_member_is_v1_unless_the_device_list_is_open() {
    use crate::runtime::delegated::{DelegatedSender, SenderClass};
    use crate::runtime::test_hooks::HostFeatures;
    use crate::session_protocol::membership::r9log::{TestLog, secret};
    use crate::session_protocol::membership::{HostPin, MembershipHost};
    let on = HostFeatures::parse("host.delegated").unwrap();
    let native = SenderClass::Delegated(DelegatedSender::Native {
        device_id: "dev-phone".into(),
    });
    let class = |sources: &crate::profile::Sources, journal: &Path, features| {
        let mut bridge = super::HostBridge::open(journal, Some(sources), Clock::default()).unwrap();
        bridge.features = features;
        bridge.sender_class("member:dev-phone")
    };
    // A profile with this host's list pinned, a native phone on it.
    let pinned = |dir: &tempfile::TempDir| {
        let sources = crate::profile::Sources::in_dir(&dir.path().join("profile"));
        let journal = dir.path().join("journal");
        let mut log = TestLog::genesis(ACCOUNT, &secret("bridge astation"));
        log.add_host(DEVICE, TRUST_GEN, &secret("bridge host"));
        log.add_native("dev-phone", &["control", "view"]);
        let pin = HostPin {
            host_id: DEVICE.into(),
            host_trust_gen: TRUST_GEN,
        };
        MembershipHost::pin(
            &sources.paths.pairing,
            &journal,
            &pin,
            &log.log,
            &secret("bridge host"),
        )
        .unwrap();
        (sources, journal)
    };

    // No device list.
    let dir = short_dir();
    let sources = crate::profile::Sources::in_dir(&dir.path().join("profile"));
    assert_eq!(
        class(&sources, &dir.path().join("journal"), on),
        SenderClass::V1
    );

    // Pinned and serving: delegated with the hook, v1 without it.
    let dir = short_dir();
    let (sources, journal) = pinned(&dir);
    assert_eq!(class(&sources, &journal, on), native);
    assert_eq!(
        class(&sources, &journal, HostFeatures::default()),
        SenderClass::V1
    );

    // Held (a fault record).
    crate::paths::write_test_file(
        &sources.paths.pairing.fault,
        json!({"v": 1, "runtime_epoch": 1}).to_string(),
    );
    assert_eq!(class(&sources, &journal, on), SenderClass::V1);

    // Frozen (a freeze file that can't be read: frozen, fail closed).
    let dir = short_dir();
    let (sources, journal) = pinned(&dir);
    crate::paths::write_test_file(&sources.paths.pairing.freeze, b"{damaged");
    assert_eq!(class(&sources, &journal, on), SenderClass::V1);

    // Damaged (fails to open).
    let dir = short_dir();
    let (sources, journal) = pinned(&dir);
    crate::paths::write_test_file(&sources.paths.pairing.membership, b"{damaged");
    assert_eq!(class(&sources, &journal, on), SenderClass::V1);
}

// ── The `host-work` principal (session-v1 R9.14 item 1) ──

/// An App with no Astation link that never reconnects: passes run only the
/// host's own work.
fn idle_app() -> App {
    let mut app = App::new();
    app.hosted = Some(Default::default());
    app.astation_reconnect = false;
    app
}

/// One broker pass with no sessions of its own.
fn pass(bridge: &mut super::HostBridge, app: &mut App) {
    let mut sessions = std::collections::BTreeMap::new();
    bridge.tick(app, &mut sessions, false);
}

/// Whether the journal's durable control states name `principal`.
fn principals_name(journal: &Path, principal: &str) -> bool {
    std::fs::read_to_string(journal.join("principals"))
        .is_ok_and(|text| text.contains(&format!("\"{principal}\"")))
}

/// Debug-only hook off (the default), nothing of the principal exists, as
/// on main; a runtime started with it has the internal attachment; started
/// again without it, none.
#[test]
fn host_work_attachment_exists_only_with_the_hook() {
    use crate::runtime::test_hooks::HostFeatures;
    use crate::session_protocol::wire::{HOST_WORK_PRINCIPAL, Permission};
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let journal = dir.path().join("journal");
    let mut app = idle_app();

    let mut bridge = super::HostBridge::open(&journal, None, Clock::default()).unwrap();
    assert_eq!(bridge.features, HostFeatures::default());
    for _ in 0..3 {
        pass(&mut bridge, &mut app);
    }
    assert_eq!(bridge.host_work_attachment(), None);
    assert_eq!(bridge.host().welcomed_attachments(), 0);
    assert!(!principals_name(&journal, HOST_WORK_PRINCIPAL));
    bridge.close_cleanly();
    drop(bridge);

    let mut bridge = super::HostBridge::open(&journal, None, Clock::default()).unwrap();
    bridge.features = HostFeatures::parse("host.delegated").unwrap();
    pass(&mut bridge, &mut app);
    let att = bridge
        .host_work_attachment()
        .expect("made with the hook")
        .to_string();
    let host = bridge.host();
    assert_eq!(host.attachment_principal(&att), Some(HOST_WORK_PRINCIPAL));
    assert!(host.attachment_can(&att, Permission::View));
    assert!(host.attachment_can(&att, Permission::Control));
    assert_eq!(host.welcomed_attachments(), 1, "welcomed");
    assert_eq!(host.control_gen(HOST_WORK_PRINCIPAL), 1);
    assert!(principals_name(&journal, HOST_WORK_PRINCIPAL));
    pass(&mut bridge, &mut app);
    assert_eq!(bridge.host_work_attachment(), Some(att.as_str()));
    bridge.close_cleanly();
    drop(bridge);

    let mut bridge = super::HostBridge::open(&journal, None, Clock::default()).unwrap();
    for _ in 0..3 {
        pass(&mut bridge, &mut app);
    }
    assert_eq!(bridge.host_work_attachment(), None);
    assert_eq!(bridge.host().welcomed_attachments(), 0);
}

/// A new attachment (and so a new `controller_session`) at every start,
/// the session host's restart under a new identity included; a `hello` on
/// it is `unauthorized`, and nothing addressed to it leaves the host.
#[test]
fn host_work_attachment_is_new_at_each_start_and_never_welcomed_over_a_link() {
    use crate::session_protocol::host::Effect;
    use crate::session_protocol::wire::{Envelope, ErrorCode, HOST_WORK_PRINCIPAL, Op};
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let journal = dir.path().join("journal");
    let mut app = idle_app();
    let open = || {
        let mut bridge = super::HostBridge::open(&journal, None, Clock::default()).unwrap();
        bridge.features.delegated = true;
        bridge
    };

    let mut bridge = open();
    pass(&mut bridge, &mut app);
    let first = bridge.host_work_attachment().unwrap().to_string();
    // Welcomed only through the internal path: a `hello` on it is refused
    // `unauthorized` (R9.14 item 1), and nothing else happens.
    let hello = json!({"type": "session", "data": {"v": 1, "op": "hello",
        "id": uuid::Uuid::new_v4().to_string(), "revision": 8}});
    let now = bridge.clock.now();
    let effects = bridge
        .host
        .receive(&first, hello.to_string().as_bytes(), now);
    assert_eq!(effects.len(), 1, "{effects:?}");
    let sent: Vec<&Op> = effects
        .iter()
        .filter_map(|e| match e {
            Effect::Send {
                attachment,
                message: Envelope::Session(m),
            } if *attachment == first => Some(&m.op),
            _ => None,
        })
        .collect();
    assert!(
        matches!(
            sent.as_slice(),
            [Op::Error {
                code: ErrorCode::Unauthorized,
                ..
            }]
        ),
        "{sent:?}"
    );
    // Nothing addressed to it leaves the host (`send`, `send_chat`: r9
    // channels only).
    assert!(!bridge.r9.owns(&first));
    pass(&mut bridge, &mut app);
    assert_eq!(bridge.host_work_attachment(), Some(first.as_str()));
    bridge.close_cleanly();
    drop(bridge);

    // The next start: a new one; the old one is unknown.
    let mut bridge = open();
    pass(&mut bridge, &mut app);
    let second = bridge.host_work_attachment().unwrap().to_string();
    assert_ne!(second, first);
    assert_eq!(bridge.host().attachment_principal(&first), None);
    assert_eq!(
        bridge.host().attachment_principal(&second),
        Some(HOST_WORK_PRINCIPAL)
    );

    // The session host restarts under a new identity: new again.
    let mut sessions = std::collections::BTreeMap::new();
    let mut cx = super::Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    let identity = super::Identity {
        account_id: "acct-2".into(),
        atem_device_id: "host-2".into(),
        host_trust_gen: 1,
    };
    assert!(bridge.adopt_identity(&identity, &mut cx));
    assert_eq!(bridge.host_work_attachment(), None);
    pass(&mut bridge, &mut app);
    let third = bridge.host_work_attachment().unwrap().to_string();
    assert_ne!(third, second);
    assert_eq!(bridge.host().attachment_principal(&second), None);
    assert_eq!(bridge.host().control_gen(HOST_WORK_PRINCIPAL), 1);
}

/// I.4.2: while its turn runs, the host-work holder's lease is renewed on
/// the runtime's own pass every 5 s (a 15 s lease), never sooner, and it is
/// released at the pass after the turn ends. Another controller's lease is
/// none of its business.
#[test]
fn host_work_renews_every_5s_while_its_turn_runs_and_releases_at_the_end() {
    use crate::session_protocol::host::{
        Attach, DispatchReport, LEASE_MS, Provenance, SessionSpec,
    };
    use crate::session_protocol::wire::{ClientKind, Permission, ReceiptState};
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    // Moved only by the test: no margin against real time (PR 5 review I3).
    let clock = Clock::manual();
    let mut app = idle_app();
    let mut bridge =
        super::HostBridge::open(&dir.path().join("journal"), None, clock.clone()).unwrap();
    bridge.features.delegated = true;
    pass(&mut bridge, &mut app);
    let att = bridge.host_work_attachment().unwrap().to_string();
    // Sessions the host serves; the prompt's dispatch isn't performed here,
    // so its turn runs until its end is reported.
    let (sid, other) = ("ses-aaaaaaaaaaaa", "ses-bbbbbbbbbbbb");
    let process_gen = uuid::Uuid::new_v4().to_string();
    for session_id in [sid, other] {
        bridge
            .host
            .add_session(SessionSpec {
                session_id: session_id.into(),
                process_gen: process_gen.clone(),
                provider: "claude".into(),
                cwd_label: "work".into(),
                chat: true,
                rows: 24,
                cols: 80,
                model: None,
                models: Vec::new(),
                sign_in: false,
            })
            .unwrap();
    }
    let ctx = bridge.host().context().clone();
    let target = |session_id: &str| {
        json!({"account_id": ctx.account_id, "atem_device_id": ctx.atem_device_id,
               "host_trust_gen": ctx.host_trust_gen, "session_id": session_id,
               "process_gen": process_gen})
    };
    let rid = uuid::Uuid::new_v4().to_string();
    let data = json!({"v": 1, "op": "submit", "id": uuid::Uuid::new_v4().to_string(),
        "binding": {"target": target(sid), "attachment_gen": att},
        "request_id": rid, "kind": "prompt", "payload": {"text": "run the tests"},
        "acquire": true});
    bridge.host.advance(clock.now());
    // The start check host-work installs (R9.14 item 3; none withdraws).
    bridge
        .host
        .set_start_check(Box::new(crate::session_protocol::host::StartVerdict::Go));
    let _ = bridge.host.submit_host_work(
        &att,
        data,
        Provenance {
            task_id: uuid::Uuid::new_v4().to_string(),
            sender: "member:phone-1".into(),
        },
    );
    assert_eq!(
        bridge.host().receipt(&rid).unwrap().state,
        ReceiptState::Executing
    );
    assert_eq!(bridge.host().lease_holder(sid), Some(att.as_str()));
    let granted = bridge.host().lease_deadline(sid).unwrap();

    // Another controller's lease on another session.
    let c1 = uuid::Uuid::new_v4().to_string();
    let effects = bridge
        .host
        .connect(Attach {
            client: "c1".into(),
            principal: "c1".into(),
            attachment_gen: c1.clone(),
            permissions: vec![Permission::View, Permission::Control],
            client_kind: ClientKind::Native,
            authorization_ms: 24 * 60 * 60 * 1000,
        })
        .unwrap();
    drop(effects);
    bridge.host.welcome_r9(&c1, clock.now()).unwrap();
    let acquire = json!({"type": "session", "data": {"v": 1, "op": "acquire",
        "id": uuid::Uuid::new_v4().to_string(),
        "binding": {"target": target(other), "attachment_gen": c1}, "takeover": false}});
    let _ = bridge
        .host
        .receive(&c1, acquire.to_string().as_bytes(), clock.now());
    let theirs = bridge.host().lease_deadline(other).unwrap();

    // Within 5 s of the grant: left as it is.
    clock.skip(4_000);
    pass(&mut bridge, &mut app);
    assert_eq!(bridge.host().lease_deadline(sid), Some(granted));
    // 5 s after it: renewed for a full lease.
    clock.skip(1_000);
    pass(&mut bridge, &mut app);
    let renewed = bridge.host().lease_deadline(sid).unwrap();
    assert_eq!(renewed, granted + 5_000);
    assert_eq!(renewed, clock.now() + LEASE_MS);
    assert_eq!(bridge.host().lease_deadline(other), Some(theirs));
    // While the turn runs (30 s, a pass a second): held throughout, renewed
    // every 5 s and never sooner; the other lease lapses on its own.
    let (mut renewals, mut last) = (0, renewed);
    for _ in 0..30 {
        clock.skip(1_000);
        pass(&mut bridge, &mut app);
        let deadline = bridge.host().lease_deadline(sid).expect("still held");
        if deadline != last {
            assert_eq!(deadline, last + 5_000);
            renewals += 1;
            last = deadline;
        }
        assert_eq!(bridge.host().lease_holder(sid), Some(att.as_str()));
    }
    assert_eq!(renewals, 6);
    assert_eq!(
        bridge.host().lease_holder(other),
        None,
        "expired, never renewed"
    );

    // The turn ends: the next pass releases it.
    let _ = bridge.host.dispatch_report(
        &rid,
        DispatchReport::Completed {
            detail: Some("done".into()),
            turn_id: Some("turn-1".into()),
            user_message_id: Some("turn-1-u".into()),
        },
    );
    assert_eq!(bridge.host().lease_holder(sid), Some(att.as_str()));
    pass(&mut bridge, &mut app);
    assert_eq!(bridge.host().lease_holder(sid), None);
    assert_eq!(
        bridge.host().receipt(&rid).unwrap().state,
        ReceiptState::Completed
    );
}

// ── Interrupt with host authority (session-v1 R9.14 item 5) ──

/// Host-work's attempt on `id`'s session: the session registered with the
/// host (offering chat-v1, as Codex with Atem's hooks on does), the attempt
/// submitted and started. Its prompt isn't pasted here (the dispatch is
/// left undone): `show_turn` shows its turn. Its request id.
fn host_work_attempt(
    bridge: &mut super::HostBridge,
    id: &crate::session::SessionId,
    cx: &mut super::Cx<'_>,
) -> String {
    use crate::session_protocol::host::{Provenance, StartVerdict};
    use crate::session_protocol::wire::ReceiptState;
    cx.sessions.get_mut(id).unwrap().chat_offered = true;
    bridge.register(id, cx);
    let att = bridge
        .host_work_attachment()
        .expect("with host.delegated")
        .to_string();
    let ctx = bridge.host().context().clone();
    let request_id = uuid::Uuid::new_v4().to_string();
    let data = json!({"v": 1, "op": "submit", "id": uuid::Uuid::new_v4().to_string(),
        "binding": {"target": {"account_id": ctx.account_id, "atem_device_id": ctx.atem_device_id,
            "host_trust_gen": ctx.host_trust_gen, "session_id": id.to_string(),
            "process_gen": cx.sessions[id].process_gen}, "attachment_gen": att},
        "request_id": request_id, "kind": "prompt", "payload": {"text": "run the tests"},
        "acquire": true});
    bridge.host.set_start_check(Box::new(StartVerdict::Go));
    let _undone = bridge.host.submit_host_work(
        &att,
        data,
        Provenance {
            task_id: uuid::Uuid::new_v4().to_string(),
            sender: "member:phone-1".into(),
        },
    );
    assert_eq!(
        bridge.host().receipt(&request_id).unwrap().state,
        ReceiptState::Executing
    );
    request_id
}

/// The chat of a session whose current turn host-work's attempt
/// `request_id` began and still runs (its prompt accepted: the hook and
/// the log agree; the agent working): what the turn check reads. The fake
/// agents keep no chat of their own. What the chat produced, as the
/// worker's batches bring it to a pass.
fn show_turn(
    session: &mut crate::runtime::broker::BrokerSession,
    request_id: &str,
) -> Vec<crate::chat::session::Out> {
    use crate::chat::adapter::{AgentEvent, LogItem};
    use crate::chat::session::{ChatSession, State};
    let generation = session.process_gen.clone();
    let mut chat = ChatSession::new(generation.clone(), 0);
    let mut outs = chat.on_event(
        AgentEvent::SessionStarted {
            session_id: "fake-session".into(),
            log_path: PathBuf::new(),
            source: "startup".into(),
            same_log: false,
        },
        1,
        0,
    );
    let text = chat
        .submit(request_id, &generation, "run the tests", 0, false)
        .unwrap();
    chat.mark_pasted(request_id, Instant::now(), 2);
    outs.extend(chat.on_event(
        AgentEvent::PromptSubmitted {
            text: text.clone(),
            turn_id: None,
            at_ms: Some(3),
        },
        3,
        0,
    ));
    outs.extend(chat.on_log(
        LogItem::UserMessage {
            id: "user-1".into(),
            turn_id: "turn-1".into(),
            text,
            created_at_ms: 3,
        },
        3,
        0,
    ));
    assert_eq!(chat.current_request_id(), Some(request_id));
    assert_eq!(chat.status().state, State::Working);
    session.chat = chat;
    session.chat_v1 = true;
    outs
}

/// Pumps `id`'s worker until it answered a write, hands the answers to the
/// bridge, and returns what host-work was told since the last call.
async fn answered(
    bridge: &mut super::HostBridge,
    id: &crate::session::SessionId,
    cx: &mut super::Cx<'_>,
) -> Vec<(String, super::InterruptReport)> {
    let results = tokio::time::timeout(WAIT, async {
        loop {
            let session = cx.sessions.get_mut(id).unwrap();
            session.pump();
            let results = session.take_results();
            if !results.is_empty() {
                return results;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the worker answers the write");
    for result in results {
        bridge.write_result(id.as_str(), result, cx);
    }
    bridge.host_interrupt_reports()
}

/// The sequence number of `request_id`'s host interrupt write still waiting
/// for the worker's answer.
fn pending_interrupt(bridge: &super::HostBridge, sid: &str, request_id: &str) -> Option<u64> {
    bridge.pending.iter().find_map(|((s, seq), p)| {
        matches!(p, super::Pending::HostInterrupt(r) if s == sid && r == request_id).then_some(*seq)
    })
}

/// The worker's answer to a host interrupt's write, as host-work hears it.
#[test]
fn interrupt_reports_follow_the_write_outcome() {
    use super::super::broker::WriteOutcome;
    use super::InterruptReport;
    let outcome = |ok, dropped, no_effect, consumed| WriteOutcome {
        seq: 0,
        ok,
        dropped,
        no_effect,
        consumed,
        error: None,
    };
    let cases = [
        ((true, false, false, false), InterruptReport::Ok),
        // The worker's `consumed` answer also says nothing was written.
        ((false, false, true, true), InterruptReport::Consumed),
        ((false, true, false, false), InterruptReport::Dropped),
        ((false, false, true, false), InterruptReport::NoEffect),
        (
            (false, false, false, false),
            InterruptReport::ErrorAfterQueue,
        ),
    ];
    for ((ok, dropped, no_effect, consumed), want) in cases {
        assert_eq!(
            super::interrupt_report(&outcome(ok, dropped, no_effect, consumed)),
            want
        );
    }
}

/// Codex with an approval hook waiting: the Esc only hands the approval to
/// Codex's own dialog, and the worker consumes it (`CONSUME_INPUT`):
/// reported `Consumed`, once, and nothing reached the agent. Written again
/// on later passes, it reaches the agent once the worker's consume window
/// passed, reported `Ok`. Then only the revocation repeats: nothing more is
/// written.
#[tokio::test]
async fn a_consumed_write_is_reported_for_a_retry() {
    use super::{InterruptReport, Interrupted};
    use crate::runtime::worker_approvals::Event;
    use crate::session_protocol::wire::ReceiptState;
    let _sweep = HookSweep;
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let fake = dir.path().join("fake");
    let mut session = approval_codex(dir.path(), &fake).await;
    agent_event(&fake, "started").await;
    ask(
        &fake,
        1,
        json!({"tool_name": "shell", "tool_input": {"command": "ls"}}),
    );
    tokio::time::timeout(WAIT, async {
        loop {
            session.pump();
            let events = session.take_approvals();
            if events.iter().any(|e| matches!(e, Event::Request { .. })) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("no approval request");
    let mut app = idle_app();
    let mut bridge =
        super::HostBridge::open(&dir.path().join("journal"), None, Clock::default()).unwrap();
    bridge.features.delegated = true;
    pass(&mut bridge, &mut app);
    let id = session.id.clone();
    let sid = id.to_string();
    let mut sessions = std::collections::BTreeMap::from([(id.clone(), session)]);
    let mut cx = super::Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    let rid = host_work_attempt(&mut bridge, &id, &mut cx);
    show_turn(cx.sessions.get_mut(&id).unwrap(), &rid);

    assert_eq!(
        bridge.host_interrupt(&sid, &rid, &mut cx),
        Interrupted::Written
    );
    assert_eq!(
        answered(&mut bridge, &id, &mut cx).await,
        [(rid.clone(), InterruptReport::Consumed)]
    );
    assert_eq!(bridge.host_interrupt_reports(), [], "reported once");
    // The hook got "no decision" (Codex's own dialog asks); the Esc itself
    // never reached the agent.
    agent_event(&fake, "answer 1 none").await;
    assert_eq!(std::fs::read(fake.join("input")).unwrap_or_default(), b"");

    // The retry, as a later pass makes it while the intent is pending.
    let deadline = Instant::now() + WAIT;
    loop {
        show_turn(cx.sessions.get_mut(&id).unwrap(), &rid);
        assert_eq!(
            bridge.host_interrupt(&sid, &rid, &mut cx),
            Interrupted::Written
        );
        match answered(&mut bridge, &id, &mut cx).await.as_slice() {
            [(r, InterruptReport::Ok)] if *r == rid => break,
            // Within the worker's consume window.
            [(r, InterruptReport::Consumed)] if *r == rid && Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await
            }
            other => panic!("{other:?}"),
        }
    }
    agent_input(&fake, b"\x1b").await;
    // Delivered: later passes repeat only the revocation (nobody else
    // holds the lease here), and nothing more is written.
    show_turn(cx.sessions.get_mut(&id).unwrap(), &rid);
    assert_eq!(
        bridge.host_interrupt_revoke_lease(&sid, &rid, &mut cx),
        Interrupted::Revoked
    );
    assert!(!bridge.host_interrupt_outstanding(&sid, &rid));
    // No receipt of its own: the attempt's prompt still runs its turn.
    assert_eq!(
        bridge.host().receipt(&rid).unwrap().state,
        ReceiptState::Executing
    );
    let _ = cx.sessions.get_mut(&id).unwrap().stop();
}

/// The chat must show the attempt's turn running first (today's Esc rule):
/// until then nothing is written. A writer error after the write was
/// queued (the Esc may have reached the terminal) is reported
/// `ErrorAfterQueue` once: the same answer again, or the worker's own for
/// that write, reports nothing. A write the session's end leaves
/// unanswered is reported `NoEffect` (nothing left to interrupt), once.
#[tokio::test]
async fn an_error_after_queueing_is_reported_once() {
    use super::super::broker::{SessionState as BrokerState, WriteOutcome};
    use super::{InterruptReport, Interrupted};
    use crate::session_protocol::host::HostInterrupt;
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let session = broker_session(dir.path()).await;
    let mut app = idle_app();
    let mut bridge =
        super::HostBridge::open(&dir.path().join("journal"), None, Clock::default()).unwrap();
    bridge.features.delegated = true;
    pass(&mut bridge, &mut app);
    let id = session.id.clone();
    let sid = id.to_string();
    let mut sessions = std::collections::BTreeMap::from([(id.clone(), session)]);
    let mut cx = super::Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    let rid = host_work_attempt(&mut bridge, &id, &mut cx);
    // Its prompt not taken yet: the chat shows no turn of it.
    let epoch = bridge.host().input_epoch(&sid);
    assert_eq!(
        bridge.host_interrupt(&sid, &rid, &mut cx),
        Interrupted::Refused(HostInterrupt::NotCurrentTurn)
    );
    assert_eq!(bridge.host().input_epoch(&sid), epoch);
    assert!(!bridge.host_interrupt_outstanding(&sid, &rid));

    show_turn(cx.sessions.get_mut(&id).unwrap(), &rid);
    assert_eq!(
        bridge.host_interrupt(&sid, &rid, &mut cx),
        Interrupted::Written
    );
    let seq = pending_interrupt(&bridge, &sid, &rid).expect("waits for the worker's answer");
    let failed = WriteOutcome {
        seq,
        ok: false,
        dropped: false,
        no_effect: false,
        consumed: false,
        error: Some("Input/output error".into()),
    };
    bridge.write_result(&sid, failed.clone(), &mut cx);
    assert_eq!(
        bridge.host_interrupt_reports(),
        [(rid.clone(), InterruptReport::ErrorAfterQueue)]
    );
    assert_eq!(bridge.host_interrupt_reports(), []);
    bridge.write_result(&sid, failed, &mut cx);
    assert_eq!(answered(&mut bridge, &id, &mut cx).await, [], "never twice");

    // Written again; the session ends before the worker's answer is read.
    show_turn(cx.sessions.get_mut(&id).unwrap(), &rid);
    assert_eq!(
        bridge.host_interrupt(&sid, &rid, &mut cx),
        Interrupted::Written
    );
    assert!(bridge.host_interrupt_outstanding(&sid, &rid));
    let session = cx.sessions.get_mut(&id).unwrap();
    session.stop().unwrap();
    tokio::time::timeout(WAIT, async {
        while session.state == BrokerState::Running {
            session.pump();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the agent exits");
    bridge.sync_state(&id, &mut cx);
    assert_eq!(
        bridge.host_interrupt_reports(),
        [(rid.clone(), InterruptReport::NoEffect)]
    );
    bridge.worker_reports(&mut cx);
    assert_eq!(bridge.host_interrupt_reports(), []);
}

/// A native member's attachment (`view`, `control`) on the bridge's host,
/// welcomed as r9 admission welcomes one (it is on no link: what is sent
/// to it goes nowhere).
fn native(bridge: &mut super::HostBridge) -> String {
    use crate::session_protocol::host::Attach;
    use crate::session_protocol::wire::{ClientKind, Permission};
    let att = uuid::Uuid::new_v4().to_string();
    bridge
        .host
        .connect(Attach {
            client: "c1".into(),
            principal: "c1".into(),
            attachment_gen: att.clone(),
            permissions: vec![Permission::View, Permission::Control],
            client_kind: ClientKind::Native,
            authorization_ms: 24 * 60 * 60 * 1000,
        })
        .unwrap();
    let now = bridge.clock.now();
    bridge.host.welcome_r9(&att, now).unwrap();
    let _ = bridge.host.take_effects();
    att
}

/// `att`'s binding to `id`'s session, with its lease epoch if any.
fn native_binding(
    bridge: &super::HostBridge,
    att: &str,
    id: &crate::session::SessionId,
    cx: &super::Cx<'_>,
    lease: Option<u64>,
) -> Value {
    let ctx = bridge.host().context();
    let mut binding = json!({"target": {"account_id": ctx.account_id,
        "atem_device_id": ctx.atem_device_id, "host_trust_gen": ctx.host_trust_gen,
        "session_id": id.to_string(), "process_gen": cx.sessions[id].process_gen},
        "attachment_gen": att});
    if let Some(epoch) = lease {
        binding["lease_epoch"] = epoch.into();
    }
    binding
}

/// `att` sends `message`; the bridge performs what it causes. Its effects.
fn from_native(
    bridge: &mut super::HostBridge,
    att: &str,
    cx: &mut super::Cx<'_>,
    message: Value,
) -> Vec<crate::session_protocol::host::Effect> {
    let now = bridge.clock.now();
    let effects = bridge
        .host
        .receive(att, message.to_string().as_bytes(), now);
    bridge.exec(effects.clone(), cx);
    effects
}

/// The native `att` takes `id`'s lease over, and the pass syncs the
/// workers' epochs as every pass does. Its lease epoch.
fn take_over(
    bridge: &mut super::HostBridge,
    att: &str,
    id: &crate::session::SessionId,
    cx: &mut super::Cx<'_>,
) -> u64 {
    let binding = native_binding(bridge, att, id, cx, None);
    from_native(
        bridge,
        att,
        cx,
        json!({"type": "session", "data": {"v": 1, "op": "acquire",
            "id": uuid::Uuid::new_v4().to_string(), "binding": binding, "takeover": true}}),
    );
    assert_eq!(bridge.host().lease_holder(id.as_str()), Some(att));
    bridge.sync_all(cx);
    bridge.host().lease_epoch(id.as_str()).unwrap()
}

/// The native `att`, holding `id`'s lease at `lease`, subscribes and types
/// `chunks` chunks of 8 KiB, which the bridge hands to the worker.
fn native_types(
    bridge: &mut super::HostBridge,
    att: &str,
    id: &crate::session::SessionId,
    cx: &mut super::Cx<'_>,
    lease: u64,
    chunks: u64,
) {
    use crate::session_protocol::host::Effect;
    let (sid, pg) = (id.to_string(), cx.sessions[id].process_gen.clone());
    let binding = native_binding(bridge, att, id, cx, None);
    let effects = from_native(
        bridge,
        att,
        cx,
        json!({"type": "terminal", "data": {"v": 1, "op": "subscribe",
            "terminal_id": sid, "generation": pg, "binding": binding}}),
    );
    let stream = effects
        .iter()
        .find_map(|e| match e {
            Effect::StreamOpened { stream_id, .. } => Some(stream_id.clone()),
            _ => None,
        })
        .expect("subscribed");
    let binding = native_binding(bridge, att, id, cx, Some(lease));
    let chunk = STANDARD.encode([b'r'; 8 * 1024]);
    for sequence in 0..chunks {
        from_native(
            bridge,
            att,
            cx,
            json!({"type": "terminal", "data": {"v": 1, "op": "input",
                "terminal_id": sid, "generation": pg, "binding": binding,
                "stream_id": stream, "sequence": sequence, "bytes": chunk}}),
        );
    }
    assert_eq!(bridge.per[&sid].remote.len() as u64, chunks, "admitted");
    bridge.drain_remote(cx);
    assert!(bridge.per[&sid].remote.is_empty(), "handed to the worker");
}

/// The input epochs a refusal must leave alone: the host's, the one the
/// bridge last synced the worker to (`per.host_epoch`), and the worker's
/// (as the session holds it).
fn epochs(
    bridge: &super::HostBridge,
    id: &crate::session::SessionId,
    cx: &super::Cx<'_>,
) -> (Option<u64>, u64, u64) {
    (
        bridge.host().input_epoch(id.as_str()),
        bridge.per[id.as_str()].host_epoch,
        cx.sessions[id].input_epoch(),
    )
}

/// The chat's half refuses before anything moves: with no turn shown
/// running (no turn state) or another one shown, another holder's lease,
/// the host's input epoch and the worker's stay, and nothing is written.
/// With the attempt's turn shown, the interrupt revokes that lease and the
/// worker's epoch rises.
#[tokio::test]
async fn a_chat_refusal_leaves_another_holders_lease_and_the_workers_epoch() {
    use super::Interrupted;
    use crate::session_protocol::host::HostInterrupt;
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let session = broker_session(dir.path()).await;
    let mut app = idle_app();
    let mut bridge =
        super::HostBridge::open(&dir.path().join("journal"), None, Clock::default()).unwrap();
    bridge.features.delegated = true;
    pass(&mut bridge, &mut app);
    let id = session.id.clone();
    let sid = id.to_string();
    let mut sessions = std::collections::BTreeMap::from([(id.clone(), session)]);
    let mut cx = super::Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    let rid = host_work_attempt(&mut bridge, &id, &mut cx);
    let c1 = native(&mut bridge);
    take_over(&mut bridge, &c1, &id, &mut cx);
    let before = epochs(&bridge, &id, &cx);
    let other = uuid::Uuid::new_v4().to_string();
    for shown in [None, Some(other.as_str())] {
        if let Some(other) = shown {
            show_turn(cx.sessions.get_mut(&id).unwrap(), other);
        }
        assert_eq!(
            bridge.host_interrupt(&sid, &rid, &mut cx),
            Interrupted::Refused(HostInterrupt::NotCurrentTurn),
            "{shown:?}"
        );
        assert_eq!(
            bridge.host_interrupt_revoke_lease(&sid, &rid, &mut cx),
            Interrupted::Refused(HostInterrupt::NotCurrentTurn),
            "{shown:?}"
        );
        assert_eq!(bridge.host().lease_holder(&sid), Some(c1.as_str()));
        assert_eq!(epochs(&bridge, &id, &cx), before, "{shown:?}");
        assert!(!bridge.host_interrupt_outstanding(&sid, &rid));
    }
    // Task 15's re-review (N1): the attempt's own request is the chat's
    // current one, but no turn is known to run (today's Esc rule): its
    // chat withdrawn (`chat_v1` false), its turn ended (`ready`), or the
    // chat's agent gone (`unknown`). Refused alike, nothing moved.
    for state in ["withdrawn", "ready", "unknown"] {
        use crate::chat::adapter::AgentEvent;
        use crate::chat::session::State;
        let session = cx.sessions.get_mut(&id).unwrap();
        show_turn(session, &rid);
        match state {
            "withdrawn" => session.chat_v1 = false,
            "ready" => {
                session
                    .chat
                    .on_event(AgentEvent::TurnEnded { at_ms: Some(10) }, 10, 0);
                assert_eq!(session.chat.status().state, State::Ready);
            }
            _ => {
                session.chat.on_process_exit(10);
                assert_eq!(session.chat.status().state, State::Unknown);
            }
        }
        assert_eq!(session.chat.current_request_id(), Some(rid.as_str()));
        assert!(session.is_live());
        assert_eq!(
            bridge.host_interrupt(&sid, &rid, &mut cx),
            Interrupted::Refused(HostInterrupt::NotCurrentTurn),
            "{state}"
        );
        assert_eq!(
            bridge.host_interrupt_revoke_lease(&sid, &rid, &mut cx),
            Interrupted::Refused(HostInterrupt::NotCurrentTurn),
            "{state}"
        );
        assert_eq!(bridge.host().lease_holder(&sid), Some(c1.as_str()));
        assert_eq!(epochs(&bridge, &id, &cx), before, "{state}");
        assert!(!bridge.host_interrupt_outstanding(&sid, &rid));
    }

    show_turn(cx.sessions.get_mut(&id).unwrap(), &rid);
    assert_eq!(
        bridge.host_interrupt(&sid, &rid, &mut cx),
        Interrupted::Written
    );
    assert_eq!(bridge.host().lease_holder(&sid), None);
    let after = epochs(&bridge, &id, &cx);
    assert!(
        after.0 > before.0 && after.1 > before.1,
        "{before:?} {after:?}"
    );
    assert!(
        after.2 > before.2,
        "the worker's epoch: {before:?} {after:?}"
    );
    let _ = cx.sessions.get_mut(&id).unwrap().stop();
}

/// While a write for the attempt is outstanding, `host_interrupt` runs
/// only the revoke-only step: no second Esc, still the one write waiting
/// for its answer. Once that came (one report), it writes again.
#[tokio::test]
async fn an_outstanding_write_is_never_written_twice() {
    use super::{InterruptReport, Interrupted};
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let session = broker_session(dir.path()).await;
    let mut app = idle_app();
    let mut bridge =
        super::HostBridge::open(&dir.path().join("journal"), None, Clock::default()).unwrap();
    bridge.features.delegated = true;
    pass(&mut bridge, &mut app);
    let id = session.id.clone();
    let sid = id.to_string();
    let mut sessions = std::collections::BTreeMap::from([(id.clone(), session)]);
    let mut cx = super::Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    let rid = host_work_attempt(&mut bridge, &id, &mut cx);
    show_turn(cx.sessions.get_mut(&id).unwrap(), &rid);
    let writes = |bridge: &super::HostBridge| {
        bridge
            .pending
            .values()
            .filter(|p| matches!(p, super::Pending::HostInterrupt(r) if *r == rid))
            .count()
    };

    assert!(!bridge.host_interrupt_outstanding(&sid, &rid));
    assert_eq!(
        bridge.host_interrupt(&sid, &rid, &mut cx),
        Interrupted::Written
    );
    assert!(bridge.host_interrupt_outstanding(&sid, &rid));
    let seq = pending_interrupt(&bridge, &sid, &rid).unwrap();
    for _ in 0..3 {
        assert_eq!(
            bridge.host_interrupt(&sid, &rid, &mut cx),
            Interrupted::Revoked
        );
        assert_eq!(writes(&bridge), 1);
        assert_eq!(pending_interrupt(&bridge, &sid, &rid), Some(seq));
    }
    assert_eq!(
        answered(&mut bridge, &id, &mut cx).await,
        [(rid.clone(), InterruptReport::Ok)]
    );
    assert!(!bridge.host_interrupt_outstanding(&sid, &rid));
    // The worker's chat batches replace the shown turn: shown again.
    show_turn(cx.sessions.get_mut(&id).unwrap(), &rid);
    assert_eq!(
        bridge.host_interrupt(&sid, &rid, &mut cx),
        Interrupted::Written
    );
    assert_eq!(writes(&bridge), 1);
    assert_ne!(pending_interrupt(&bridge, &sid, &rid), Some(seq));
    let _ = cx.sessions.get_mut(&id).unwrap().stop();
}

/// Every message the broker sent `id`'s worker so far was handled: the
/// answer to a screen request sent after them came back. No other screen
/// request may be outstanding (its answer would come first and prove
/// nothing of what was sent after it; Task 16a's review, M4): a launched
/// session asks for none.
async fn worker_caught_up(cx: &mut super::Cx<'_>, id: &crate::session::SessionId) {
    let session = cx.sessions.get_mut(id).unwrap();
    assert!(
        !session.request_screen_now(),
        "a screen request was outstanding"
    );
    tokio::time::timeout(WAIT, async {
        while !session.pump().resync {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the worker answers its screen request");
}

/// A native's bytes already handed to the worker are dropped there once
/// its lease ends: by the interrupt on one session, by the revoke-only call
/// on another. No timing (Task 15's re-review, N2): the agents read nothing
/// until the test opens their gate (a file it creates once each worker
/// handled every message sent to it, the epoch's rise included), so the
/// writes queue at the worker (192 KiB is far past what a PTY buffers); it
/// answers `dropped` for the chunks still queued, and the interrupt's Esc,
/// written under the new epoch, lands once the agent reads. The control:
/// the same traffic on a third session, with no interrupt, is written
/// whole.
#[tokio::test]
async fn a_natives_bytes_at_the_worker_are_dropped_after_the_interrupt() {
    use super::super::broker::WriteOutcome;
    use super::{InterruptReport, Interrupted};
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let gate = dir.path().join("gate");
    let mut sessions = std::collections::BTreeMap::new();
    let mut ids = Vec::new();
    for name in ["gated-1", "gated-2", "gated-3"] {
        // Raw, no echo: reads nothing until the gate opens.
        let agent = script(
            dir.path(),
            name,
            &format!(
                "stty raw -echo\nprintf 'GATED\\r\\n'\nwhile [ ! -e '{}' ]; do sleep 0.02; done\nexec cat",
                gate.display()
            ),
        );
        let session = session_running(dir.path(), &agent).await;
        ids.push(session.id.clone());
        sessions.insert(session.id.clone(), session);
    }
    let mut app = idle_app();
    let mut bridge =
        super::HostBridge::open(&dir.path().join("journal"), None, Clock::default()).unwrap();
    bridge.features.delegated = true;
    pass(&mut bridge, &mut app);
    let mut cx = super::Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    let c1 = native(&mut bridge);
    let mut rids = Vec::new();
    for id in &ids {
        let rid = host_work_attempt(&mut bridge, id, &mut cx);
        show_turn(cx.sessions.get_mut(id).unwrap(), &rid);
        let lease = take_over(&mut bridge, &c1, id, &mut cx);
        native_types(&mut bridge, &c1, id, &mut cx, lease, 24);
        rids.push(rid);
    }
    let control = bridge.host().lease_epoch(ids[2].as_str());
    assert_eq!(
        bridge.host_interrupt(ids[0].as_str(), &rids[0], &mut cx),
        Interrupted::Written
    );
    assert_eq!(
        bridge.host_interrupt_revoke_lease(ids[1].as_str(), &rids[1], &mut cx),
        Interrupted::Revoked
    );
    for id in &ids[..2] {
        assert_eq!(bridge.host().lease_holder(id.as_str()), None);
    }
    assert_eq!(
        bridge.host().lease_holder(ids[2].as_str()),
        Some(c1.as_str())
    );
    assert_eq!(bridge.host().lease_epoch(ids[2].as_str()), control);
    for id in &ids {
        worker_caught_up(&mut cx, id).await;
    }
    std::fs::write(&gate, b"").unwrap();

    // Every write is answered once the agents read.
    for (id, writes, interrupted) in [
        (&ids[0], 25, true),
        (&ids[1], 24, true),
        (&ids[2], 24, false),
    ] {
        let mut results: Vec<WriteOutcome> = Vec::new();
        tokio::time::timeout(WAIT, async {
            while results.len() < writes {
                let session = cx.sessions.get_mut(id).unwrap();
                session.pump();
                results.extend(session.take_results());
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("unanswered writes of {id}"));
        let dropped = results.iter().filter(|r| r.dropped).count();
        if interrupted {
            assert!(dropped > 0, "nothing queued was dropped: {results:?}");
        } else {
            assert_eq!(dropped, 0, "{results:?}");
            assert!(results.iter().all(|r| r.ok), "{results:?}");
        }
        for result in results {
            bridge.write_result(id.as_str(), result, &mut cx);
        }
    }
    assert_eq!(
        bridge.host_interrupt_reports(),
        [(rids[0].clone(), InterruptReport::Ok)]
    );
    for id in &ids {
        let _ = cx.sessions.get_mut(id).unwrap().stop();
    }
}

// ── §H recovery: host-work's executing prompts at a start (session-v1
//    R9.14 items 5, 6) ──

/// As `show_turn`, and the bridge reads what the chat produced, as a pass
/// does: the prompt's acceptance journals the turn it started.
fn accept_turn(
    bridge: &mut super::HostBridge,
    id: &crate::session::SessionId,
    cx: &mut super::Cx<'_>,
    request_id: &str,
) {
    use crate::chat::session::Out;
    let outs = show_turn(cx.sessions.get_mut(id).unwrap(), request_id);
    assert!(
        outs.iter()
            .any(|o| matches!(o, Out::Accepted { request_id: r } if r == request_id)),
        "{outs:?}"
    );
    // As the prompt's dispatch (its paste) records it.
    bridge.prompts.insert(request_id.into(), id.to_string());
    bridge.chat_outs(id.as_str(), outs, cx);
}

/// What an adopted worker's `chat_snapshot` carries of `session`'s chat:
/// the worker's own session never submitted, so no message names a
/// request.
fn worker_snapshot(
    session: &crate::runtime::broker::BrokerSession,
) -> crate::chat::session::ChatSnapshot {
    use crate::chat::session::{MAX_HISTORY_BYTES, MAX_HISTORY_MESSAGES};
    let mut snapshot = session
        .chat
        .snapshot(MAX_HISTORY_MESSAGES, MAX_HISTORY_BYTES);
    for message in &mut snapshot.history {
        message.request_id = None;
    }
    snapshot
}

/// `session` as a new broker adopts it: its worker connected, its chat not
/// arrived yet.
fn adopted(session: &mut crate::runtime::broker::BrokerSession) {
    session.chat = crate::chat::session::ChatSession::new(session.process_gen.clone(), 0);
    session.chat_v1 = false;
    session.chat_synced = false;
}

/// The worker's `chat_snapshot` reaches the broker (`BrokerSession`'s
/// `ChatSnapshot` arm).
fn snapshot_arrives(
    session: &mut crate::runtime::broker::BrokerSession,
    snapshot: crate::chat::session::ChatSnapshot,
) {
    session.chat =
        crate::chat::session::ChatSession::restore(session.process_gen.clone(), snapshot);
    session.chat_v1 = true;
    session.chat_synced = true;
}

/// A broker pass over `sessions`.
fn pass_with(
    bridge: &mut super::HostBridge,
    app: &mut App,
    sessions: &mut std::collections::BTreeMap<
        crate::session::SessionId,
        crate::runtime::broker::BrokerSession,
    >,
) {
    bridge.tick(app, sessions, false);
}

/// R9.14 items 5, 6 (Task 15's review, Q2): at a start, host-work's
/// `executing` prompt is decided from the adopted worker's chat, never by
/// the plain `Unknown` a v1 prompt gets, and only once that chat arrived
/// (until then it stays `executing` and the turn check refuses). Its turn,
/// journaled at the chat's acceptance:
/// - still running: it stays `executing`, the restored chat's current turn
///   is rebound to it (`current_request_id`), so the host interrupt writes
///   once and the turn's end completes the receipt;
/// - ended: completed with its outcome; the interrupt writes nothing;
/// - its worker gone: `outcome_unknown`, `agent exited`;
/// - no turn journaled (a crash between the acceptance and its write):
///   `outcome_unknown` at once (fail closed).
#[tokio::test]
async fn executing_host_work_is_reconciled_or_outcome_unknown() {
    use super::{InterruptReport, Interrupted};
    use crate::chat::adapter::AgentEvent;
    use crate::session_protocol::host::{
        DETAIL_AGENT_EXITED, DETAIL_TURN_DONE, DETAIL_UNRECONCILED, HostInterrupt,
    };
    use crate::session_protocol::wire::ReceiptState;
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let journal = dir.path().join("journal");
    let mut app = idle_app();
    let mut sessions = std::collections::BTreeMap::new();
    let mut ids = Vec::new();
    for _ in 0..4 {
        let session = broker_session(dir.path()).await;
        ids.push(session.id.clone());
        sessions.insert(session.id.clone(), session);
    }
    let (running, ended, gone, unjournaled) = (0, 1, 2, 3);
    let mut bridge = super::HostBridge::open(&journal, None, Clock::default()).unwrap();
    bridge.features.delegated = true;
    pass(&mut bridge, &mut app);
    let mut rids = Vec::new();
    let mut cx = super::Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    // The workers' own chats (the fake agent has none) are in: what the
    // test shows below isn't replaced when a worker is pumped.
    for id in &ids {
        worker_caught_up(&mut cx, id).await;
    }
    for (i, id) in ids.iter().enumerate() {
        let rid = host_work_attempt(&mut bridge, id, &mut cx);
        if i == unjournaled {
            show_turn(cx.sessions.get_mut(id).unwrap(), &rid);
            assert_eq!(bridge.host().recorded_turn(&rid), None);
        } else {
            accept_turn(&mut bridge, id, &mut cx, &rid);
            let turn = bridge.host().recorded_turn(&rid).expect("journaled");
            assert_eq!(
                (turn.turn_id.as_str(), turn.user_message_id.as_str()),
                ("turn-1", "user-1")
            );
        }
        assert_eq!(
            bridge.host().receipt(&rid).unwrap().state,
            ReceiptState::Executing
        );
        rids.push(rid);
    }
    // The ended one's turn ends after the old broker read its last batch.
    let _unread = cx.sessions.get_mut(&ids[ended]).unwrap().chat.on_event(
        AgentEvent::TurnEnded { at_ms: Some(10) },
        10,
        0,
    );
    // The broker goes (no clean close); the gone one's worker with it.
    drop(bridge);
    let gone_session = sessions.remove(&ids[gone]).unwrap();
    let _ = gone_session.stop();
    let mut snapshots = std::collections::BTreeMap::new();
    for i in [running, ended, unjournaled] {
        let session = sessions.get_mut(&ids[i]).unwrap();
        snapshots.insert(i, worker_snapshot(session));
        adopted(session);
    }

    // The next broker: its first pass recovers; the adopted chats haven't
    // arrived.
    let mut bridge = super::HostBridge::open(&journal, None, Clock::default()).unwrap();
    bridge.features.delegated = true;
    pass_with(&mut bridge, &mut app, &mut sessions);
    let receipt = |bridge: &super::HostBridge, i: usize| bridge.host().receipt(&rids[i]).unwrap();
    for i in [running, ended] {
        assert_eq!(receipt(&bridge, i).state, ReceiptState::Executing, "{i}");
        assert!(bridge.host_work_reconciling(&rids[i]), "{i}");
    }
    let r = receipt(&bridge, gone);
    assert_eq!(
        (r.state, r.detail.as_deref()),
        (ReceiptState::OutcomeUnknown, Some(DETAIL_AGENT_EXITED))
    );
    let r = receipt(&bridge, unjournaled);
    assert_eq!(
        (r.state, r.detail.as_deref()),
        (ReceiptState::OutcomeUnknown, Some(DETAIL_UNRECONCILED))
    );
    assert!(!bridge.host_work_reconciling(&rids[gone]));
    assert!(!bridge.host_work_reconciling(&rids[unjournaled]));
    {
        let mut cx = super::Cx {
            client: &app.astation_client,
            sessions: &mut sessions,
        };
        // No turn state yet: the turn check refuses, nothing moves.
        assert_eq!(
            bridge.host_interrupt(ids[running].as_str(), &rids[running], &mut cx),
            Interrupted::Refused(HostInterrupt::NotCurrentTurn)
        );
    }
    // Passes go by: still waiting for the chat.
    pass_with(&mut bridge, &mut app, &mut sessions);
    assert!(bridge.host_work_reconciling(&rids[running]));

    // The chats arrive.
    for i in [running, ended, unjournaled] {
        let snapshot = snapshots.remove(&i).unwrap();
        snapshot_arrives(sessions.get_mut(&ids[i]).unwrap(), snapshot);
    }
    pass_with(&mut bridge, &mut app, &mut sessions);
    for i in [running, ended] {
        assert!(!bridge.host_work_reconciling(&rids[i]), "{i}");
    }
    // Ended: completed with its outcome and its turn.
    let r = receipt(&bridge, ended);
    assert_eq!(
        (r.state, r.detail.as_deref()),
        (ReceiptState::Completed, Some(DETAIL_TURN_DONE))
    );
    let result = r.result.expect("its turn");
    assert_eq!(
        (result.turn_id.as_str(), result.user_message_id.as_str()),
        ("turn-1", "user-1")
    );
    // Running: still executing, its turn rebound.
    assert_eq!(receipt(&bridge, running).state, ReceiptState::Executing);
    assert_eq!(
        sessions[&ids[running]].chat.current_request_id(),
        Some(rids[running].as_str())
    );
    // The unjournaled one stays as it was.
    assert_eq!(
        receipt(&bridge, unjournaled).state,
        ReceiptState::OutcomeUnknown
    );

    let mut cx = super::Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    // The host interrupt: written once on the running turn, nothing on the
    // others.
    assert_eq!(
        bridge.host_interrupt(ids[running].as_str(), &rids[running], &mut cx),
        Interrupted::Written
    );
    for i in [ended, gone, unjournaled] {
        assert_eq!(
            bridge.host_interrupt(ids[i].as_str(), &rids[i], &mut cx),
            Interrupted::Refused(HostInterrupt::NotExecuting),
            "{i}"
        );
    }
    assert_eq!(
        answered(&mut bridge, &ids[running], &mut cx).await,
        [(rids[running].clone(), InterruptReport::Ok)]
    );
    assert_eq!(bridge.pending.len(), 0, "one write, answered");

    // The turn ends: its receipt completes, with its turn.
    let outs = cx.sessions.get_mut(&ids[running]).unwrap().chat.on_event(
        AgentEvent::TurnEnded { at_ms: Some(20) },
        20,
        0,
    );
    bridge.chat_outs(ids[running].as_str(), outs, &mut cx);
    let r = receipt(&bridge, running);
    assert_eq!(
        (r.state, r.detail.as_deref()),
        (ReceiptState::Completed, Some(DETAIL_TURN_DONE))
    );
    let result = r.result.expect("its turn");
    assert_eq!(
        (result.turn_id.as_str(), result.user_message_id.as_str()),
        ("turn-1", "user-1")
    );
    for id in &ids {
        if let Some(session) = cx.sessions.get_mut(id) {
            let _ = session.stop();
        }
    }
}

/// Host-work attempts on `ids`' sessions, each prompt accepted by the chat
/// (its turn journaled, `turn-1`), `before(i, session)` then run on each
/// session; the broker goes (no clean close) and the next one, over the
/// same journal on `clock`, adopts the sessions (their chats not arrived)
/// and runs its first pass. The new bridge, the request ids, and each
/// session's chat as its worker's `chat_snapshot` carries it.
async fn restarted(
    dir: &Path,
    app: &mut App,
    sessions: &mut std::collections::BTreeMap<
        crate::session::SessionId,
        crate::runtime::broker::BrokerSession,
    >,
    ids: &[crate::session::SessionId],
    clock: Clock,
    before: impl Fn(usize, &mut crate::runtime::broker::BrokerSession),
) -> (
    super::HostBridge,
    Vec<String>,
    Vec<crate::chat::session::ChatSnapshot>,
) {
    let journal = dir.join("journal");
    let mut bridge = super::HostBridge::open(&journal, None, clock.clone()).unwrap();
    bridge.features.delegated = true;
    pass(&mut bridge, app);
    let mut rids = Vec::new();
    let mut cx = super::Cx {
        client: &app.astation_client,
        sessions,
    };
    for id in ids {
        worker_caught_up(&mut cx, id).await;
    }
    for (i, id) in ids.iter().enumerate() {
        let rid = host_work_attempt(&mut bridge, id, &mut cx);
        accept_turn(&mut bridge, id, &mut cx, &rid);
        assert!(bridge.host().recorded_turn(&rid).is_some());
        before(i, cx.sessions.get_mut(id).unwrap());
        rids.push(rid);
    }
    drop(bridge);
    let mut snapshots = Vec::new();
    for id in ids {
        let session = sessions.get_mut(id).unwrap();
        snapshots.push(worker_snapshot(session));
        adopted(session);
    }
    let mut bridge = super::HostBridge::open(&journal, None, clock).unwrap();
    bridge.features.delegated = true;
    pass_with(&mut bridge, app, sessions);
    (bridge, rids, snapshots)
}

/// Task 16a's review (M2): the reconciliation's other branches, end to
/// end. The adopted chat shows another turn current (one typed at the
/// terminal after the prompt's), or arrives without chat-v1 (withdrawn):
/// `outcome_unknown`, `outcome could not be established`, and nothing is
/// rebound; a turn that ended interrupted: `completed`, `interrupted`.
#[tokio::test]
async fn a_reconciled_turn_shown_as_another_or_without_chat_is_unknown_and_an_interrupted_one_completes_so()
 {
    use crate::chat::adapter::{LogItem, Outcome};
    use crate::session_protocol::host::{DETAIL_TURN_INTERRUPTED, DETAIL_UNRECONCILED};
    use crate::session_protocol::wire::ReceiptState;
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let mut app = idle_app();
    let mut sessions = std::collections::BTreeMap::new();
    let mut ids = Vec::new();
    for _ in 0..3 {
        let session = broker_session(dir.path()).await;
        ids.push(session.id.clone());
        sessions.insert(session.id.clone(), session);
    }
    let (another, withdrawn, interrupted) = (0, 1, 2);
    let (mut bridge, rids, snapshots) = restarted(
        dir.path(),
        &mut app,
        &mut sessions,
        &ids,
        Clock::default(),
        |i, session| {
            let item = match i {
                // A turn typed at the terminal after the prompt's.
                0 => LogItem::UserMessage {
                    id: "user-2".into(),
                    turn_id: "turn-2".into(),
                    text: "typed here".into(),
                    created_at_ms: 20,
                },
                2 => LogItem::TurnEnded {
                    turn_id: "turn-1".into(),
                    outcome: Outcome::Interrupted,
                    at_ms: 20,
                },
                _ => return,
            };
            let _unread = session.chat.on_log(item, 20, 0);
        },
    )
    .await;
    for i in [another, withdrawn, interrupted] {
        assert!(bridge.host_work_reconciling(&rids[i]), "{i}");
    }
    for (i, snapshot) in snapshots.into_iter().enumerate() {
        let session = sessions.get_mut(&ids[i]).unwrap();
        snapshot_arrives(session, snapshot);
        if i == withdrawn {
            session.chat_v1 = false;
        }
    }
    pass_with(&mut bridge, &mut app, &mut sessions);
    let receipt = |i: usize| bridge.host().receipt(&rids[i]).unwrap();
    for i in [another, withdrawn] {
        let r = receipt(i);
        assert_eq!(
            (r.state, r.detail.as_deref()),
            (ReceiptState::OutcomeUnknown, Some(DETAIL_UNRECONCILED)),
            "{i}"
        );
        assert_eq!(sessions[&ids[i]].chat.current_request_id(), None, "{i}");
        assert!(!bridge.host_work_reconciling(&rids[i]), "{i}");
    }
    assert_eq!(
        sessions[&ids[another]].chat.current_turn_id(),
        Some("turn-2")
    );
    let r = receipt(interrupted);
    assert_eq!(
        (r.state, r.detail.as_deref()),
        (ReceiptState::Completed, Some(DETAIL_TURN_INTERRUPTED))
    );
    assert_eq!(r.result.expect("its turn").turn_id, "turn-1");
    for id in &ids {
        let _ = sessions.get_mut(id).unwrap().stop();
    }
}

/// Task 16a's review (M1): an adopted worker whose chat never arrives
/// holds the reconciliation `RECONCILE_MS` after the start's recovery at
/// most (60 s, as §H's confirmation window): then `outcome_unknown`,
/// `outcome could not be established`, no longer reconciling; a chat that
/// arrives later changes nothing.
#[tokio::test]
async fn an_adopted_chat_that_never_arrives_settles_at_the_deadline() {
    use crate::session_protocol::host::{DETAIL_UNRECONCILED, RECONCILE_MS};
    use crate::session_protocol::wire::ReceiptState;
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let mut app = idle_app();
    let session = broker_session(dir.path()).await;
    let ids = vec![session.id.clone()];
    let mut sessions = std::collections::BTreeMap::from([(session.id.clone(), session)]);
    // Moved only by the test: no margin against real time (PR 5 review I3).
    let clock = Clock::manual();
    let (mut bridge, rids, mut snapshots) = restarted(
        dir.path(),
        &mut app,
        &mut sessions,
        &ids,
        clock.clone(),
        |_, _| {},
    )
    .await;
    let rid = &rids[0];
    assert!(bridge.host_work_reconciling(rid));
    // A millisecond short of the bound, then the bound.
    clock.skip(RECONCILE_MS - 1);
    pass_with(&mut bridge, &mut app, &mut sessions);
    assert!(bridge.host_work_reconciling(rid));
    assert_eq!(
        bridge.host().receipt(rid).unwrap().state,
        ReceiptState::Executing
    );
    clock.skip(1);
    pass_with(&mut bridge, &mut app, &mut sessions);
    assert!(!bridge.host_work_reconciling(rid));
    let r = bridge.host().receipt(rid).unwrap();
    assert_eq!(
        (r.state, r.detail.as_deref()),
        (ReceiptState::OutcomeUnknown, Some(DETAIL_UNRECONCILED))
    );
    // Late: nothing rebinds it.
    snapshot_arrives(sessions.get_mut(&ids[0]).unwrap(), snapshots.remove(0));
    pass_with(&mut bridge, &mut app, &mut sessions);
    assert_eq!(sessions[&ids[0]].chat.current_request_id(), None);
    assert_eq!(
        bridge.host().receipt(rid).unwrap().state,
        ReceiptState::OutcomeUnknown
    );
    let _ = sessions.get_mut(&ids[0]).unwrap().stop();
}

// ── The drive hook (`ATEM_TEST_HOST_WORK_DRIVE`): host-work's side of the
//    delegated fixtures, played through the bridge ──

/// A chat started on `session` (ready for a prompt), as the worker's
/// would be after the agent's SessionStart.
#[cfg(debug_assertions)]
fn chat_ready(session: &mut crate::runtime::broker::BrokerSession) {
    use crate::chat::adapter::AgentEvent;
    use crate::chat::session::ChatSession;
    let mut chat = ChatSession::new(session.process_gen.clone(), 0);
    let _ = chat.on_event(
        AgentEvent::SessionStarted {
            session_id: "fake-session".into(),
            log_path: PathBuf::new(),
            source: "startup".into(),
            same_log: false,
        },
        1,
        0,
    );
    session.chat = chat;
    session.chat_v1 = true;
    session.chat_offered = true;
}

/// The drive hook's commands, as the bridge performs them (the file layer
/// is `test_hooks::parse_drive`'s): the verdict the start check gives, a
/// submit through the normal dispatch (pasted, so the chat's acceptance
/// journals the turn), a duplicate, a withdrawal, and the interrupt with
/// host authority through the bridge entry, whose write's outcome comes as
/// a report line. The hook is debug-only: release builds compile it out.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_drive_hook_plays_host_works_side_through_the_bridge() {
    use crate::chat::adapter::{AgentEvent, LogItem};
    use crate::runtime::test_hooks::{DriveAction, DriveAttempt, DriveCommand};
    use crate::session_protocol::host::DETAIL_WITHDRAWN_BY_HOST;
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let session = broker_session(dir.path()).await;
    let mut app = idle_app();
    let mut bridge =
        super::HostBridge::open(&dir.path().join("journal"), None, Clock::default()).unwrap();
    bridge.features.delegated = true;
    pass(&mut bridge, &mut app);
    bridge.install_drive_check();
    let id = session.id.clone();
    let sid = id.to_string();
    let mut sessions = std::collections::BTreeMap::from([(id.clone(), session)]);
    let mut cx = super::Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    worker_caught_up(&mut cx, &id).await;
    bridge.register(&id, &mut cx);
    chat_ready(cx.sessions.get_mut(&id).unwrap());
    let attempt = |rid: &str| DriveAttempt {
        session_id: sid.clone(),
        request_id: rid.into(),
        task_id: uuid::Uuid::new_v4().to_string(),
        sender: "member:dev-phone".into(),
        text: "run the tests".into(),
    };
    let drive = |bridge: &mut super::HostBridge, cx: &mut super::Cx<'_>, file: &str, action| {
        bridge.drive(
            DriveCommand {
                file: file.into(),
                action,
            },
            cx,
        )
    };
    let (r1, r2, r3) = (
        uuid::Uuid::new_v4().to_string(),
        uuid::Uuid::new_v4().to_string(),
        uuid::Uuid::new_v4().to_string(),
    );

    // Withdraw: the start check refuses, before any effect.
    assert_eq!(
        drive(
            &mut bridge,
            &mut cx,
            "verdict.json",
            DriveAction::Verdict(false)
        ),
        json!({"file": "verdict.json", "verdict": "withdraw"})
    );
    assert_eq!(
        drive(
            &mut bridge,
            &mut cx,
            "submit-1.json",
            DriveAction::Submit(attempt(&r1))
        ),
        json!({"file": "submit-1.json", "state": "rejected", "detail": DETAIL_WITHDRAWN_BY_HOST})
    );
    assert!(bridge.prompts.is_empty(), "nothing pasted");
    // Go: it runs through the normal dispatch.
    drive(
        &mut bridge,
        &mut cx,
        "verdict.json",
        DriveAction::Verdict(true),
    );
    assert_eq!(
        drive(
            &mut bridge,
            &mut cx,
            "submit-2.json",
            DriveAction::Submit(attempt(&r2))
        ),
        json!({"file": "submit-2.json", "state": "executing"})
    );
    assert_eq!(bridge.prompts.get(&r2), Some(&sid), "pasted");
    // Its own duplicate: the recorded receipt.
    assert_eq!(
        drive(
            &mut bridge,
            &mut cx,
            "submit-3.json",
            DriveAction::Submit(attempt(&r2))
        )["state"],
        "executing"
    );
    assert_eq!(
        drive(
            &mut bridge,
            &mut cx,
            "withdraw-1.json",
            DriveAction::Withdraw(attempt(&r3))
        ),
        json!({"file": "withdraw-1.json", "withdrawal": "listed"})
    );
    assert_eq!(
        drive(
            &mut bridge,
            &mut cx,
            "withdraw-2.json",
            DriveAction::Withdraw(attempt(&r2))
        ),
        json!({"file": "withdraw-2.json", "withdrawal": "started"})
    );
    // No turn shown yet: the chat's half refuses.
    let interrupt = |revoke_only| DriveAction::Interrupt {
        session_id: sid.clone(),
        request_id: r2.clone(),
        revoke_only,
    };
    assert_eq!(
        drive(&mut bridge, &mut cx, "interrupt-1.json", interrupt(false)),
        json!({"file": "interrupt-1.json", "interrupt": "not_current_turn"})
    );
    // The agent takes the prompt: its turn is journaled.
    let session = cx.sessions.get_mut(&id).unwrap();
    let mut outs = session.chat.on_event(
        AgentEvent::PromptSubmitted {
            text: "run the tests".into(),
            turn_id: None,
            at_ms: None,
        },
        5,
        0,
    );
    outs.extend(session.chat.on_log(
        LogItem::UserMessage {
            id: "user-1".into(),
            turn_id: "turn-1".into(),
            text: "run the tests".into(),
            created_at_ms: i64::MAX / 2,
        },
        5,
        0,
    ));
    bridge.chat_outs(&sid, outs, &mut cx);
    assert_eq!(
        bridge.host().recorded_turn(&r2).map(|t| t.turn_id.as_str()),
        Some("turn-1")
    );
    assert_eq!(
        drive(&mut bridge, &mut cx, "interrupt-2.json", interrupt(false)),
        json!({"file": "interrupt-2.json", "interrupt": "written"})
    );
    assert_eq!(
        drive(&mut bridge, &mut cx, "interrupt-3.json", interrupt(true)),
        json!({"file": "interrupt-3.json", "interrupt": "revoked"})
    );
    // The write's outcome, once the worker answered it (the paste's answer
    // may come in an earlier batch: PR 5 review M4).
    tokio::time::timeout(WAIT, async {
        while pending_interrupt(&bridge, &sid, &r2).is_some() {
            let session = cx.sessions.get_mut(&id).unwrap();
            session.pump();
            for result in session.take_results() {
                bridge.write_result(&sid, result, &mut cx);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        bridge.drive_reports(),
        [json!({"report": r2, "outcome": "ok"})]
    );
    assert!(bridge.drive_reports().is_empty(), "once");
    // Its own copy (Task 16b review m7): host-work's intents still get it.
    assert_eq!(
        bridge.host_interrupt_reports(),
        [(r2.clone(), super::InterruptReport::Ok)]
    );
    let unknown = drive(
        &mut bridge,
        &mut cx,
        "submit-9.json",
        DriveAction::Unreadable("expected value".into()),
    );
    assert_eq!(
        unknown,
        json!({"file": "submit-9.json", "error": "expected value"})
    );
    let _ = cx.sessions.get_mut(&id).unwrap().stop();
}

/// PR 5 review M10: the reconciliation reads only a live session of the
/// prompt's own process. The same session id adopted under another
/// `process_gen` (the agent process the prompt ran in is gone) is
/// `outcome_unknown`, `agent exited`, whatever its chat shows.
#[tokio::test]
async fn a_reconciled_turn_of_another_process_is_agent_exited() {
    use crate::session_protocol::host::DETAIL_AGENT_EXITED;
    use crate::session_protocol::wire::ReceiptState;
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let mut app = idle_app();
    let session = broker_session(dir.path()).await;
    let ids = vec![session.id.clone()];
    let mut sessions = std::collections::BTreeMap::from([(session.id.clone(), session)]);
    let (mut bridge, rids, snapshots) = restarted(
        dir.path(),
        &mut app,
        &mut sessions,
        &ids,
        Clock::manual(),
        |_, session| session.process_gen = uuid::Uuid::new_v4().to_string(),
    )
    .await;
    // Its chat even shows the journaled turn running.
    for (i, snapshot) in snapshots.into_iter().enumerate() {
        snapshot_arrives(sessions.get_mut(&ids[i]).unwrap(), snapshot);
    }
    pass_with(&mut bridge, &mut app, &mut sessions);
    let r = bridge.host().receipt(&rids[0]).unwrap();
    assert_eq!(
        (r.state, r.detail.as_deref()),
        (ReceiptState::OutcomeUnknown, Some(DETAIL_AGENT_EXITED))
    );
    assert!(!bridge.host_work_reconciling(&rids[0]));
    assert_eq!(sessions[&ids[0]].chat.current_request_id(), None);
    let _ = sessions.get_mut(&ids[0]).unwrap().stop();
}

// ── The host encryption key (host senders; delegated host-work II.4.1) ──

/// The host encryption key's file at `pairing`: its generation and bytes.
fn host_enc_key(pairing: &crate::paths::PairingPaths) -> Option<(u64, Vec<u8>)> {
    let bytes = std::fs::read(&pairing.host_enc_key).ok()?;
    let file: Value = serde_json::from_slice(&bytes).unwrap();
    Some((file["host_trust_gen"].as_u64().unwrap(), bytes))
}

/// A runtime start with the host encryption key's machinery on
/// (`host.native_mail`, which `host.delegated` brings, as `[delegated]`
/// alone does: designs/offline-tasks.md §3.1; or `host.senders`) on a
/// pinned host that has no key (paired before it existed) makes one for
/// its trust generation, and the next start keeps it. A re-pin read while
/// it runs (`atem pair verify`: the next generation) gets a new key. With
/// the hook off, as on main, or `host.delegated` without native mail
/// (`-host.native_mail`), none is made; with no pinned list, none either;
/// `host.senders` alone makes one too.
#[test]
fn the_host_enc_key_is_made_at_start_with_host_senders_or_native_mail_on_a_pinned_host() {
    use crate::runtime::test_hooks::HostFeatures;
    use crate::session_protocol::membership::r9log::{TestLog, secret};
    use crate::session_protocol::membership::{HostPin, MembershipHost};
    let _profile = crate::test_profile::temp();
    let senders = HostFeatures::parse("host.delegated,host.senders").unwrap();
    let delegated = HostFeatures::parse("host.delegated").unwrap();
    let no_native_mail = HostFeatures::parse("host.delegated,-host.native_mail").unwrap();
    let senders_only =
        HostFeatures::parse("host.delegated,host.senders,-host.native_mail").unwrap();
    let dir = short_dir();
    let sources = crate::profile::Sources::in_dir(&dir.path().join("profile"));
    let pairing = sources.paths.pairing.clone();
    let journal = dir.path().join("journal");
    let open = |features| {
        super::HostBridge::open_with_features(&journal, Some(&sources), Clock::default(), features)
            .unwrap()
    };

    // No pinned list: none.
    drop(open(senders));
    assert_eq!(host_enc_key(&pairing), None);
    assert!(!pairing.host_enc_generated.exists());

    let mut log = TestLog::genesis(ACCOUNT, &secret("bridge astation"));
    log.add_host(DEVICE, TRUST_GEN, &secret("bridge host"));
    let pin = |log: &TestLog, generation: u64, seed: &str| {
        let pin = HostPin {
            host_id: DEVICE.into(),
            host_trust_gen: generation,
        };
        MembershipHost::pin(&pairing, &journal, &pin, &log.log, &secret(seed)).unwrap();
    };
    pin(&log, TRUST_GEN, "bridge host");
    // The hook off, or `host.delegated` without native mail: none, as on
    // main.
    for features in [HostFeatures::default(), no_native_mail] {
        drop(open(features));
        assert_eq!(host_enc_key(&pairing), None, "{features:?}");
        assert!(!pairing.host_enc_generated.exists());
    }
    // `host.delegated` alone (native mail, as `[delegated]` alone): made
    // at start for the host's generation, kept at the next start (with
    // `host.senders` too).
    drop(open(delegated));
    let (generation, made) = host_enc_key(&pairing).expect("made at start");
    assert_eq!(generation, TRUST_GEN);
    assert!(pairing.host_enc_generated.exists());
    let mut bridge = open(senders);
    assert_eq!(
        host_enc_key(&pairing),
        Some((TRUST_GEN, made.clone())),
        "kept"
    );

    // `atem pair verify` while it runs: the new pin (which took the old key
    // away) is read at the next pass, and its generation gets a new key.
    log.add_host(DEVICE, TRUST_GEN + 1, &secret("bridge host 2"));
    pin(&log, TRUST_GEN + 1, "bridge host 2");
    assert_eq!(host_enc_key(&pairing), None);
    let mut app = idle_app();
    bridge.check_list();
    pass(&mut bridge, &mut app);
    let (generation, remade) = host_enc_key(&pairing).expect("made for the new pin");
    assert_eq!(generation, TRUST_GEN + 1);
    assert_ne!(remade, made);
    drop(bridge);

    // `host.senders` alone (`-host.native_mail`): a key file lost since is
    // made again at start.
    std::fs::remove_file(&pairing.host_enc_key).unwrap();
    drop(open(senders_only));
    let (generation, again) = host_enc_key(&pairing).expect("made again at start");
    assert_eq!(generation, TRUST_GEN + 1);
    assert_ne!(again, remade);
}
