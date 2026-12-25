//! Astation operations in the broker, in process: a real `serve` (workers in
//! this process, fake agents) whose App links to a fake Astation WebSocket
//! peer, and a client that runs `astation_op` like the CLI does. The profile
//! and the cred agent are temp ones (`OpEnv`).
use crate::app::App;
use crate::memory::cred_agent::{CredAgentApi, test_agent};
use crate::memory::statements::{DeviceVerified, FakeAstation, SignedWire};
use crate::memory::verification::transcript_for;
use crate::paths::CredPaths;
use crate::runtime::broker::{InProcess, Launcher};
use crate::runtime::client::RuntimeClient;
use crate::runtime::ops::{BUSY, OpEnv};
use crate::runtime::protocol::{
    AnswerValue, AskKind, ClientMsg, LaunchEnv, OpKind, OpOptions, PrintLevel, RuntimeMsg,
    SessionSummary,
};
use crate::runtime::server::{Options, serve};
use crate::runtime::test_r9::{ChannelPeer, Link, Next, client_ms, mac_identity, pin_list};
use crate::session_protocol::membership::r9log::TestLog;
use crate::session_protocol::wire::Op as SessionOp;
use crate::websocket_client::{AstationClient, AstationMessage};
use atem_client::connect::Event;
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message as WsMessage;

const ASTATION: &str = "astation-1";
const ATEM_ID: &str = "atem-op-test";
/// The longest a "wait until" helper waits. A passing run never gets near it;
/// a slow runner (the Intel macOS CI one takes ~340 s for ~45 s of tests) needs
/// the slack, and a hung test still ends.
const WAIT: Duration = Duration::from_secs(60);
/// Sent to the peer task: close the WebSocket.
const CLOSE: &str = "\u{0}close";
/// Sent to the peer task: close the WebSocket with 1013, as the Station
/// closes a just-verified host's socket so it reconnects and proves its
/// route under the new device list.
const CLOSE_AGAIN: &str = "\u{0}close-1013";

fn short_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atem-op")
        .tempdir_in("/tmp")
        .unwrap()
}

/// `body` on a current-thread runtime with a `LocalSet` (the App stays on one task).
fn local<F: std::future::Future>(body: F) -> F::Output {
    // Never the user's profile (src/test_profile.rs).
    let profile = tempfile::tempdir().unwrap();
    let _profile = crate::test_profile::use_dir(profile.path());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    tokio::task::LocalSet::new().block_on(&runtime, body)
}

/// Echoes its input (the PTY echo is off; `cat` writes it back).
fn echo_agent(dir: &Path) -> PathBuf {
    let path = dir.join("echo-agent");
    std::fs::write(
        &path,
        "#!/bin/sh\nstty -echo\nprintf 'READY\\r\\n'\nexec cat\n",
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// A pairing with `ASTATION` (binding and saved session), not verified.
fn paired(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    crate::pairing::tests::write_bound(dir, ASTATION, 3, "binding-1", ("session-1", "token-1"));
}

/// The pairing record of the profile at `dir`.
fn record(dir: &Path) -> crate::records::PairingRecord {
    crate::records::PairingRecord::load(&crate::paths::ProfilePaths::in_dir(dir).pairing)
        .unwrap()
        .unwrap()
}

/// The Astation end of a link.
struct Peer {
    to_atem: mpsc::UnboundedSender<String>,
    from_atem: mpsc::UnboundedReceiver<Value>,
    seen: Vec<Value>,
    closed: bool,
}

impl Peer {
    /// A WebSocket listener for one connection; its URL.
    async fn listen() -> (String, Self) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (to_atem, mut outgoing) = mpsc::unbounded_channel::<String>();
        let (incoming, from_atem) = mpsc::unbounded_channel::<Value>();
        tokio::task::spawn_local(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            loop {
                tokio::select! {
                    message = outgoing.recv() => {
                        let Some(text) = message else { break };
                        if text == CLOSE {
                            let _ = socket.close(None).await;
                            break;
                        }
                        if text == CLOSE_AGAIN {
                            use tokio_tungstenite::tungstenite::protocol::CloseFrame;
                            use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
                            let _ = socket
                                .close(Some(CloseFrame {
                                    code: CloseCode::Again,
                                    reason: "reconnect/reprove".into(),
                                }))
                                .await;
                            break;
                        }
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
        let peer = Self {
            to_atem,
            from_atem,
            seen: Vec::new(),
            closed: false,
        };
        (format!("ws://{address}/ws"), peer)
    }

    fn send(&self, message: &AstationMessage) {
        self.to_atem
            .send(serde_json::to_string(message).unwrap())
            .unwrap();
    }

    fn send_json(&self, message: Value) {
        self.to_atem.send(message.to_string()).unwrap();
    }

    fn close(&self) {
        let _ = self.to_atem.send(CLOSE.into());
    }

    /// Closes the WebSocket with 1013 ("try again later").
    fn close_again(&self) {
        let _ = self.to_atem.send(CLOSE_AGAIN.into());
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
                self.seen.push(message);
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out; Atem sent: {:#?}", self.seen))
    }

    /// The next message (from now) of wire type `kind`.
    async fn next(&mut self, kind: &str) -> Value {
        let from = self.seen.len();
        let at = self.wait_from(from, |v| v["type"] == kind).await;
        self.seen[at].clone()
    }

    /// Everything received within `time`; whether the link closed.
    async fn drain(&mut self, time: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + time;
        loop {
            match tokio::time::timeout_at(deadline, self.from_atem.recv()).await {
                Ok(Some(message)) => self.seen.push(message),
                Ok(None) => {
                    self.closed = true;
                    return true;
                }
                Err(_) => return self.closed,
            }
        }
    }

    /// A session-v1 request; its id.
    fn request(&self, op: &str, fields: Value) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let mut data = json!({"v": 1, "op": op, "id": id});
        for (k, v) in fields.as_object().unwrap() {
            data[k] = v.clone();
        }
        self.send_json(json!({"type": "session", "data": data}));
        id
    }

    async fn reply(&mut self, id: &str) -> Value {
        let at = self
            .wait_from(0, |v| v["type"] == "session" && v["data"]["re"] == id)
            .await;
        self.seen[at]["data"].clone()
    }

    /// session-v1 hello; the welcome (or the error).
    async fn hello(&mut self) -> Value {
        let id = self.request("hello", json!({"revision": 8}));
        self.reply(&id).await
    }
}

/// Astation's viewer on a pinned profile: the Mac's r9 channel on the
/// peer's link, listing the sessions and viewing one's terminal (the
/// session-v1 attachment that stays across an operation).
struct Viewer {
    channels: ChannelPeer,
    attached: atem_client::connect::Attached,
    handle: &'static str,
    view: vt100::Parser,
}

impl Viewer {
    /// Opens the Mac's channel `handle` on `peer`'s link.
    async fn open(peer: &mut Peer, log: &TestLog, host_id: &str, handle: &'static str) -> Self {
        let mut channels = ChannelPeer::default();
        let mut link = Link::new(&peer.to_atem, &mut peer.from_atem, &mut peer.seen);
        let attached = channels
            .open(&mut link, handle, log, host_id, mac_identity())
            .await
            .unwrap_or_else(|e| panic!("refused: {e:?}"));
        Self {
            channels,
            attached,
            handle,
            view: vt100::Parser::new(24, 80, 0),
        }
    }

    /// Lists the sessions until `sid` is in the registry.
    async fn list_until(&mut self, peer: &mut Peer, sid: &str) {
        let mut link = Link::new(&peer.to_atem, &mut peer.from_atem, &mut peer.seen);
        let (_, frame) = self.attached.list(client_ms()).unwrap();
        self.channels.send_sealed(&link, self.handle, &frame);
        tokio::time::timeout(WAIT, async {
            loop {
                match self
                    .channels
                    .next(&mut link, self.handle, &mut self.attached, WAIT)
                    .await
                {
                    Next::Events(events) => {
                        if events.iter().any(|e| {
                            matches!(e, Event::Session(m)
                                if matches!(&m.op, SessionOp::Sessions { sessions, .. }
                                    if sessions.iter().any(|d| d.session_id == sid)))
                        }) {
                            return;
                        }
                    }
                    other => panic!("no sessions: {other:?}"),
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the session never listed"));
    }

    fn binding(&self, sid: &str, process_gen: &str) -> Value {
        let w = self.attached.welcome();
        json!({
            "target": {"account_id": w.account_id,
                       "atem_device_id": w.atem_device_id,
                       "host_trust_gen": w.host_trust_gen,
                       "session_id": sid, "process_gen": process_gen},
            "attachment_gen": w.attachment_gen,
        })
    }

    /// Subscribes to `sid`'s terminal and waits until its screen shows `text`.
    async fn subscribe_until(&mut self, peer: &mut Peer, sid: &str, process_gen: &str, text: &str) {
        let message = json!({"type": "terminal", "data": {
            "v": 1, "op": "subscribe", "terminal_id": sid, "generation": process_gen,
            "binding": self.binding(sid, process_gen)}});
        let link = Link::new(&peer.to_atem, &mut peer.from_atem, &mut peer.seen);
        self.channels
            .send(&link, self.handle, &mut self.attached, &message);
        drop(link);
        self.frames_until(peer, sid, text).await;
    }

    /// Applies `sid`'s frames (acknowledging each) until the viewer's
    /// screen shows `text`.
    async fn frames_until(&mut self, peer: &mut Peer, sid: &str, text: &str) {
        tokio::time::timeout(WAIT, async {
            let mut link = Link::new(&peer.to_atem, &mut peer.from_atem, &mut peer.seen);
            while !self.view.screen().contents().contains(text) {
                let events = match self
                    .channels
                    .next(&mut link, self.handle, &mut self.attached, WAIT)
                    .await
                {
                    Next::Events(events) => events,
                    other => panic!("no frame: {other:?}"),
                };
                for event in events {
                    let Event::Family(family) = event else {
                        continue;
                    };
                    let Some(frame) = family.data else { continue };
                    if frame["op"] != "frame" || frame["terminal_id"] != sid {
                        continue;
                    }
                    if frame["reset"] == true {
                        self.view = vt100::Parser::new(
                            frame["rows"].as_u64().unwrap() as u16,
                            frame["cols"].as_u64().unwrap() as u16,
                            0,
                        );
                    }
                    let bytes = STANDARD.decode(frame["bytes"].as_str().unwrap()).unwrap();
                    self.view.process(&bytes);
                    let offset = frame["offset"].as_u64().unwrap() + bytes.len() as u64;
                    let process_gen = frame["generation"].as_str().unwrap_or_default();
                    let ack = json!({"type": "terminal", "data": {
                        "v": 1, "op": "ack", "terminal_id": sid, "generation": process_gen,
                        "binding": self.binding(sid, process_gen),
                        "stream_id": frame["stream_id"], "offset": offset}});
                    self.channels
                        .send(&link, self.handle, &mut self.attached, &ack);
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{text:?} never appeared"));
    }
}

/// Astation's side of a device verification.
struct Verifier {
    fake: FakeAstation,
    commitment: [u8; 32],
    device_id: String,
    nonce_s: [u8; 32],
    account: String,
    /// r9: the account's device list (the Mac genesis, signed by `fake`).
    log: std::cell::RefCell<crate::session_protocol::membership::r9log::TestLog>,
    /// `verifyCommit.host_trust_gen` (§R9.2).
    advertised: u64,
    /// host-work-v1 §11.5: Astation appends the host's `host_enc_key`
    /// right after its `add_host`; false: the `add_host` only (the key
    /// entry's append failed).
    key_entry: bool,
    /// The public half of the host encryption key the last reveal carried.
    revealed: std::cell::Cell<Option<[u8; 32]>>,
    /// K rotation v2: the account has a key, [`KID`] (a `k_backup`
    /// listing it before this host's `add_host`), and `certificate_with`
    /// carries its `on` state, signed by the Mac; else no key and no state.
    encryption_on: bool,
    /// With `encryption_on`, `certificate_with` also carries the Mac's
    /// grant of this `K` to the revealed device key.
    grant: Option<[u8; 32]>,
}

/// The account key the verifications' accounts have (`Verifier::encryption_on`).
const KID: &str = "0a1b2c3d";

/// The host trust generation of the profile at `dir`.
fn trust_gen(dir: &Path) -> u64 {
    crate::pairing::load(&crate::profile::Sources::in_dir(dir))
        .unwrap()
        .binding
        .unwrap()
        .host_trust_gen
}

impl Verifier {
    /// Waits for `verifyCommit`, answers with `verifyKeys`.
    async fn keys(peer: &mut Peer, account: &str) -> Self {
        Self::keys_naming(peer, account, account).await
    }

    /// [`Verifier::keys`], its `verifyKeys` naming `keys_account` (the
    /// genesis, list and certificate stay `account`'s).
    async fn keys_naming(peer: &mut Peer, account: &str, keys_account: &str) -> Self {
        let fake = FakeAstation::new();
        let log = crate::session_protocol::membership::r9log::TestLog::genesis(
            account,
            &fake.sign_secret_bytes(),
        );
        Self::answer_commit_naming(peer, fake, log, account, keys_account).await
    }

    /// A re-verify with the same Astation: waits for the next
    /// `verifyCommit` and answers it with the same keys and the account's
    /// device list as it stands (this ceremony's `add_host` grows it).
    async fn again(self, peer: &mut Peer) -> Self {
        let account = self.account.clone();
        Self::answer_commit(peer, self.fake, self.log.into_inner(), &account).await
    }

    async fn answer_commit(
        peer: &mut Peer,
        fake: FakeAstation,
        log: crate::session_protocol::membership::r9log::TestLog,
        account: &str,
    ) -> Self {
        Self::answer_commit_naming(peer, fake, log, account, account).await
    }

    async fn answer_commit_naming(
        peer: &mut Peer,
        fake: FakeAstation,
        log: crate::session_protocol::membership::r9log::TestLog,
        account: &str,
        keys_account: &str,
    ) -> Self {
        let commit = peer.next("verifyCommit").await;
        let commitment: [u8; 32] = STANDARD
            .decode(commit["data"]["commitment"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        // r9: the advertised generation, as Astation must read it.
        let advertised =
            atem_client::ceremony::verify_commit_host_trust_gen(commit.to_string().as_bytes())
                .expect("verifyCommit carries host_trust_gen");
        let nonce_s = [7u8; 32];
        peer.send(&AstationMessage::VerifyKeys {
            sign_pub: STANDARD.encode(fake.sign_pub()),
            enc_pub: STANDARD.encode(fake.enc_pub()),
            recovery_sign_pub: STANDARD.encode([6u8; 32]),
            nonce: STANDARD.encode(nonce_s),
            genesis_hash: Some(log.genesis_hash().to_hex()),
            account_id: Some(json!(keys_account)),
        });
        Self {
            fake,
            commitment,
            device_id: commit["data"]["device_id"].as_str().unwrap().to_string(),
            nonce_s,
            account: account.to_string(),
            log: std::cell::RefCell::new(log),
            advertised,
            key_entry: true,
            revealed: Default::default(),
            encryption_on: false,
            grant: None,
        }
    }

    /// The signed `deviceVerified` for `reveal` (its list as it stands).
    fn certificate_for(&self, reveal: &Value) -> AstationMessage {
        let key = |name: &str| -> [u8; 32] {
            STANDARD
                .decode(reveal["data"][name].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        };
        let certificate = DeviceVerified {
            account: self.account.clone(),
            sign_gen: 1,
            device_id: self.device_id.clone(),
            device_pub: key("device_pub"),
            device_sign_pub: key("device_sign_pub"),
            unlock_auth_pub: key("unlock_auth_pub"),
            transcript: transcript_for(&self.commitment, &key("nonce"), &self.nonce_s),
            epoch: 1,
        };
        AstationMessage::DeviceVerified {
            device_verified: self.fake.sign(&certificate.encode()),
            account_state: None,
            grants: Vec::new(),
            membership: Some(json!({"entries": self.log.borrow().wire()})),
        }
    }

    /// The Mac's v2 grant of `key` under [`KID`] to the device key `reveal`
    /// carried, as `deviceVerified` carries it.
    fn key_grant(&self, reveal: &Value, key: [u8; 32]) -> Value {
        let device_pub: [u8; 32] = STANDARD
            .decode(reveal["data"]["device_pub"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        crate::memory::fake_astation::grant_as(
            &self.fake,
            &self.account,
            &self.device_id,
            device_pub,
            KID,
            key,
        )
    }

    /// Astation's checks of the reveal's `host_enc_key` (host-work-v1
    /// §11.5): its public half and `enc_sig`.
    fn revealed_key(&self, reveal: &Value) -> ([u8; 32], [u8; 64]) {
        crate::session_protocol::membership::r9log::reveal_host_enc_key(
            &reveal["data"],
            &self.account,
            &self.log.borrow().genesis_hash(),
            &self.device_id,
            self.advertised,
        )
        .unwrap_or_else(|e| panic!("Astation refuses the reveal: {e}"))
    }

    /// Waits for `verifyReveal`; the signed `deviceVerified` for it, with
    /// the device list ending at this host's `add_host` (trust generation
    /// `host_trust_gen`, the revealed host channel key), or at the
    /// `host_enc_key` of the revealed key right after it (`key_entry`).
    async fn certificate(&self, peer: &mut Peer, host_trust_gen: u64) -> AstationMessage {
        let reveal = peer.next("verifyReveal").await;
        self.certificate_with(&reveal, host_trust_gen)
    }

    /// [`Verifier::certificate`] for the `verifyReveal` already read.
    fn certificate_with(&self, reveal: &Value, host_trust_gen: u64) -> AstationMessage {
        let host_pub: [u8; 32] = atem_client::encoding::b64u_decode(
            reveal["data"]["host_channel_pub"].as_str().unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        // Astation copies the advertised generation into the add_host.
        assert_eq!(self.advertised, host_trust_gen, "the binding's generation");
        let (enc_pub, enc_sig) = self.revealed_key(reveal);
        self.revealed.set(Some(enc_pub));
        // The account's key, listed before this host joins.
        if self.encryption_on
            && atem_client::account_key::current_kid(&self.log.borrow().log) != Some(KID)
        {
            self.log.borrow_mut().k_backup(&[KID]);
        }
        self.log
            .borrow_mut()
            .add_host_pub(&self.device_id, self.advertised, &host_pub);
        // Under the same confirmation, the host's key right after it.
        if self.key_entry {
            self.log.borrow_mut().host_enc_key_entry(
                &self.device_id,
                self.advertised,
                &enc_pub,
                &enc_sig,
            );
        }
        let key = |name: &str| -> [u8; 32] {
            STANDARD
                .decode(reveal["data"][name].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        };
        let certificate = DeviceVerified {
            account: self.account.clone(),
            sign_gen: 1,
            device_id: self.device_id.clone(),
            device_pub: key("device_pub"),
            device_sign_pub: key("device_sign_pub"),
            unlock_auth_pub: key("unlock_auth_pub"),
            transcript: transcript_for(&self.commitment, &key("nonce"), &self.nonce_s),
            epoch: 1,
        };
        let (account_state, grants) = if self.encryption_on {
            let state = crate::memory::fake_astation::state_as(
                &self.fake,
                &self.account,
                atem_client::account_key::KeyMode::On,
                KID,
            );
            let grants = self.grant.map(|key| self.key_grant(reveal, key));
            (Some(state), grants.into_iter().collect())
        } else {
            (None, Vec::new())
        };
        AstationMessage::DeviceVerified {
            device_verified: self.fake.sign(&certificate.encode()),
            account_state,
            grants,
            membership: Some(json!({"entries": self.log.borrow().wire()})),
        }
    }
}

/// A broker linked (or not) to a fake Astation, its profile in `profile`.
struct Runtime {
    dir: Rc<tempfile::TempDir>,
    profile: PathBuf,
    socket: PathBuf,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    server: tokio::task::JoinHandle<anyhow::Result<()>>,
    /// The profile and cred agent stand in for the user's on this thread.
    _scopes: (crate::test_profile::Scope, crate::test_profile::Scope),
}

impl Runtime {
    /// The App linked to `peer_url` (already authenticated with `ASTATION`)
    /// when given; else unlinked. `agent`: the cred agent of the profile.
    async fn start(
        dir: Rc<tempfile::TempDir>,
        peer_url: Option<&str>,
        agent: Arc<dyn CredAgentApi>,
    ) -> Self {
        Self::start_with(dir, peer_url, agent, |_| {}).await
    }

    /// [`Runtime::start`], with `configure` applied to the App before it is
    /// served.
    async fn start_with(
        dir: Rc<tempfile::TempDir>,
        peer_url: Option<&str>,
        agent: Arc<dyn CredAgentApi>,
        configure: impl FnOnce(&mut App),
    ) -> Self {
        Self::start_full(dir, peer_url, agent, configure, |env| env).await
    }

    /// [`Runtime::start_with`], with `ops` applied to its operations' env.
    async fn start_full(
        dir: Rc<tempfile::TempDir>,
        peer_url: Option<&str>,
        agent: Arc<dyn CredAgentApi>,
        configure: impl FnOnce(&mut App),
        ops: impl FnOnce(OpEnv) -> OpEnv,
    ) -> Self {
        let root = dir.path();
        let profile = root.join("profile");
        std::fs::create_dir_all(&profile).unwrap();
        let scopes = (
            crate::test_profile::use_dir(&profile),
            crate::test_profile::use_agent(agent.clone()),
        );
        let mut app = App::new();
        // Never the user's profile, never a real Astation.
        app.last_session_refresh = Some(Instant::now());
        app.astation_reconnect = false;
        app.astation_client =
            AstationClient::new_with_test_state(ATEM_ID, &profile).with_agent(agent.clone());
        if let Some(url) = peer_url {
            app.astation_client.connect_raw(url).await.unwrap();
            app.astation_client.pin_astation_for_test(ASTATION);
            app.astation_connected = true;
            app.astation_link_gen = 1;
        }
        configure(&mut app);
        let socket = root.join("rt.sock");
        let unix = tokio::net::UnixListener::bind(&socket).unwrap();
        let options = Options {
            idle: Duration::from_secs(600),
            uid: unsafe { libc::getuid() },
            launcher: Launcher::InProcess(InProcess {
                state: root.join("state"),
                socket_dir: root.join("ws"),
                chat_root: root.join("run"),
            }),
            profile: Some(crate::profile::Sources::in_dir(&profile)),
            clock: Default::default(),
            // A link that's gone is reported well within the test's wait.
            ops: ops(
                OpEnv::for_profile(crate::profile::Sources::in_dir(&profile), agent)
                    .with_link_wait(Duration::from_secs(3)),
            ),
        };
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::task::spawn_local(serve(app, unix, options, async {
            let _ = stopped.await;
        }));
        Self {
            dir,
            profile,
            socket,
            stop: Some(stop),
            server,
            _scopes: scopes,
        }
    }

    fn keys(&self) -> CredPaths {
        CredPaths::in_dir(&self.profile)
    }

    async fn client(&self) -> RuntimeClient {
        RuntimeClient::connect_at(&self.socket).await.unwrap()
    }

    async fn shutdown(mut self) {
        let _ = self.stop.take().unwrap().send(());
        tokio::time::timeout(WAIT, &mut self.server)
            .await
            .expect("the server stops")
            .unwrap()
            .unwrap();
    }

    /// An echo agent session, attached by `client`, showing READY.
    async fn attached_session(&self, client: &mut RuntimeClient) -> SessionSummary {
        let agent = echo_agent(self.dir.path());
        client
            .send(&ClientMsg::Launch {
                provider: "codex".into(),
                args: vec![],
                cwd: self.dir.path().to_path_buf(),
                env: LaunchEnv(vec![
                    ("PATH".into(), "/usr/bin:/bin".into()),
                    ("CODEX_CLI_BIN".into(), agent.display().to_string()),
                ]),
                rows: 24,
                cols: 80,
                project: None,
            })
            .await
            .unwrap();
        let session = expect(client, |m| match m {
            RuntimeMsg::Launched { session } => Some(session),
            RuntimeMsg::Error { text, .. } => panic!("launch failed: {text}"),
            _ => None,
        })
        .await;
        client
            .send(&ClientMsg::Attach {
                session_id: session.id.clone(),
                rows: 24,
                cols: 80,
            })
            .await
            .unwrap();
        // The attach's restore, then the output after it: an agent that
        // printed READY before the attach shows it in the restore, and
        // prints nothing more.
        shows(client, "READY").await;
        session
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

/// Waits until the attached session's screen shows `text`: in the
/// attach's restore or in the output after it.
async fn shows(client: &mut RuntimeClient, text: &str) {
    let mut seen = String::new();
    expect(client, |m| {
        let bytes = match m {
            RuntimeMsg::Output { bytes, .. } => bytes,
            RuntimeMsg::Attached { restore, .. } => restore,
            _ => return None,
        };
        seen.push_str(&String::from_utf8_lossy(&STANDARD.decode(bytes).unwrap()));
        seen.contains(text).then_some(())
    })
    .await
}

/// A client running one operation, as the CLI does.
struct Op {
    client: RuntimeClient,
    request_id: String,
    printed: Vec<String>,
    /// `done`'s `custody_gen` (unlock custody's wait, the custody plan's
    /// row 12).
    custody_gen: Option<u64>,
}

impl Op {
    async fn start(mut client: RuntimeClient, kind: OpKind, options: OpOptions) -> Self {
        let request_id = uuid::Uuid::new_v4().to_string();
        client
            .send(&ClientMsg::AstationOp {
                request_id: request_id.clone(),
                kind,
                options,
            })
            .await
            .unwrap();
        Self {
            client,
            request_id,
            printed: Vec::new(),
            custody_gen: None,
        }
    }

    /// The next `ask` (its question id), keeping prints.
    async fn ask(&mut self) -> (u64, AskKind, String) {
        let id = self.request_id.clone();
        let printed = &mut self.printed;
        expect(&mut self.client, |m| match m {
            RuntimeMsg::Print {
                request_id, text, ..
            } if request_id == id => {
                printed.push(text);
                None
            }
            RuntimeMsg::Ask {
                request_id,
                question_id,
                kind,
                text,
            } if request_id == id => Some((question_id, kind, text)),
            RuntimeMsg::Done { error, .. } => panic!("done before a question: {error:?}"),
            _ => None,
        })
        .await
    }

    async fn answer(&mut self, question_id: u64, value: AnswerValue) {
        self.client
            .send(&ClientMsg::Answer {
                request_id: self.request_id.clone(),
                question_id,
                value,
            })
            .await
            .unwrap();
    }

    /// Prints until one contains `text`.
    async fn printed(&mut self, text: &str) {
        let id = self.request_id.clone();
        let printed = &mut self.printed;
        expect(&mut self.client, |m| match m {
            RuntimeMsg::Print {
                request_id,
                text: line,
                ..
            } if request_id == id => {
                let found = line.contains(text);
                printed.push(line);
                found.then_some(())
            }
            RuntimeMsg::Done { error, .. } => panic!("done before {text:?}: {error:?}"),
            _ => None,
        })
        .await
    }

    /// `done`: Ok, or its error.
    async fn done(&mut self) -> Result<(), String> {
        let id = self.request_id.clone();
        let printed = &mut self.printed;
        let custody = &mut self.custody_gen;
        expect(&mut self.client, |m| match m {
            RuntimeMsg::Print {
                request_id, text, ..
            } if request_id == id => {
                printed.push(text);
                None
            }
            RuntimeMsg::Done {
                request_id,
                ok,
                error,
                custody_gen,
            } if request_id == id => {
                *custody = custody_gen;
                Some(if ok {
                    Ok(())
                } else {
                    Err(error.unwrap_or_default())
                })
            }
            _ => None,
        })
        .await
    }
}

/// Verification of the profile with `ASTATION` as `account`.
fn verified_as(keys: &CredPaths, account: &str) -> bool {
    crate::memory::trust::TrustStore::load_from(&keys.trust)
        .ok()
        .and_then(|trust| trust.verified(ASTATION).map(|e| e.data_account == account))
        .unwrap_or(false)
}

/// A pending pin (a verification under way) is on disk.
fn pending(keys: &CredPaths) -> bool {
    std::fs::read_to_string(&keys.trust)
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .is_some_and(|trust| trust["pending"].as_object().is_some_and(|p| !p.is_empty()))
}

/// Up to the safety-code question: Astation's keys sent, the reveal and its
/// certificate ready.
async fn verify_until_the_question(
    rt: &Runtime,
    peer: &mut Peer,
    account: &str,
) -> (Op, u64, AstationMessage, Verifier) {
    let op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
    let verifier = Verifier::keys(peer, account).await;
    let certificate = verifier.certificate(peer, trust_gen(&rt.profile)).await;
    let mut op = op;
    let (question, kind, text) = op.ask().await;
    assert_eq!(kind, AskKind::YesNo);
    assert_eq!(text, crate::pair_verify::CODES_QUESTION);
    assert!(
        op.printed
            .iter()
            .any(|line| line.starts_with("Safety code:")),
        "{:?}",
        op.printed
    );
    (op, question, certificate, verifier)
}

#[test]
fn verifying_a_pairing_runs_on_the_runtimes_link_and_sessions_stay_attached() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let mut frontend = rt.client().await;
        let session = rt.attached_session(&mut frontend).await;
        // No list yet: the link's r8 hello is refused, naming the missing pin.
        let refused = peer.hello().await;
        assert_eq!(refused["code"], "unsupported_version", "{refused}");
        assert_eq!(
            refused["detail"],
            crate::runtime::host_bridge::R8_REFUSED_NO_PIN,
            "{refused}"
        );

        let (mut op, question, certificate, verifier) =
            verify_until_the_question(&rt, &mut peer, "acct-op").await;
        op.answer(question, AnswerValue::Yes).await;
        op.printed("Waiting for your Astation device").await;
        peer.send(&certificate);
        op.done().await.unwrap();
        assert!(
            op.printed.iter().any(|l| l.contains("Device verified")),
            "{:?}",
            op.printed
        );
        assert!(verified_as(&rt.keys(), "acct-op"));
        // r9: the ceremony pinned the account's device list and this host's
        // channel key.
        let pairing = crate::paths::ProfilePaths::in_dir(&rt.profile).pairing;
        assert!(pairing.membership.exists(), "the device list is pinned");
        assert!(
            pairing.host_channel_key.exists(),
            "with the host channel key"
        );

        // The same link (never reconnected) carries r9 now: the device
        // list pinned while the runtime ran is picked up, an r8 hello is
        // refused (no compatibility) and the Mac, the list's genesis member,
        // is admitted through the channel envelope on that link.
        assert!(
            !peer.drain(Duration::from_millis(200)).await,
            "the link closed"
        );
        let refused = peer.hello().await;
        assert_eq!(refused["op"], "error", "{refused}");
        assert_eq!(refused["code"], "unsupported_version");
        assert_eq!(refused["revision"], 9);
        let mac = atem_client::connect::Identity::native(
            crate::session_protocol::membership::r9log::MAC,
            crate::session_protocol::membership::r9log::auth(
                crate::session_protocol::membership::r9log::MAC,
            ),
        );
        let log = verifier.log.into_inner();
        let mut channels = ChannelPeer::default();
        let mut link = Link::new(&peer.to_atem, &mut peer.from_atem, &mut peer.seen);
        let mut attached = channels
            .open(&mut link, "mac-1", &log, ATEM_ID, mac)
            .await
            .unwrap_or_else(|e| panic!("refused: {e:?}"));
        let w = attached.welcome().clone();
        assert_eq!(w.account_id, "acct-op");
        assert_eq!(w.atem_device_id, ATEM_ID);
        assert_eq!(w.principal, "member:dev-mac");
        assert_eq!(w.head, log.log.head());
        let (_, frame) = attached.list(client_ms()).unwrap();
        channels.send_sealed(&link, "mac-1", &frame);
        let Next::Events(events) = channels.next(&mut link, "mac-1", &mut attached, WAIT).await
        else {
            panic!("no record");
        };
        assert!(
            events
                .iter()
                .any(|e| matches!(e, atem_client::connect::Event::Session(m)
                if matches!(&m.op, crate::session_protocol::wire::Op::Sessions { sessions, .. }
                    if sessions.iter().any(|d| d.session_id == session.id.as_str())))),
            "{events:?}"
        );
        frontend
            .send(&ClientMsg::input(&session.id, b"AFTER\r"))
            .await
            .unwrap();
        shows(&mut frontend, "AFTER").await;
        rt.shutdown().await;
    });
}

/// The runtime decides what `atem pair` does by the profile's state when
/// the operation runs (`status::pair_start`), whatever the command read
/// before it: it verifies a pairing that isn't verified, prints a verified
/// one's status, and refuses a revoked one.
#[test]
fn atem_pair_follows_the_profiles_state_when_the_operation_runs() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        // Paired, not verified: `verifyCommit` on the pairing's own link.
        let (mut op, question, certificate, _) =
            verify_until_the_question(&rt, &mut peer, "acct-op").await;
        assert!(peer.seen.iter().any(|m| m["type"] == "verifyCommit"));
        op.answer(question, AnswerValue::Yes).await;
        peer.send(&certificate);
        op.done().await.unwrap();
        // Verified with its list pinned: the status, and nothing sent.
        let from = peer.seen.len();
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        op.done().await.unwrap();
        let last = op.printed.last().unwrap();
        assert!(last.ends_with(crate::status::ALREADY_PAIRED), "{last}");
        // Revoked: refused, and nothing sent.
        let mut trust: Value =
            serde_json::from_str(&std::fs::read_to_string(&keys.trust).unwrap()).unwrap();
        trust["revoked"] = json!({"astation_id": ASTATION, "at": 1_700_000_000u64});
        std::fs::write(&keys.trust, trust.to_string()).unwrap();
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        let error = op.done().await.unwrap_err();
        assert_eq!(error, crate::status::revoked_message(ASTATION));
        peer.drain(Duration::from_millis(200)).await;
        assert!(
            !peer.seen[from..]
                .iter()
                .any(|m| m["type"] == "verifyCommit"),
            "{:?}",
            &peer.seen[from..]
        );
        rt.shutdown().await;
    });
}

#[test]
fn a_cli_gone_mid_verification_aborts_it_and_a_late_certificate_is_dropped() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let (mut op, question, certificate, _) =
            verify_until_the_question(&rt, &mut peer, "acct-op").await;
        op.answer(question, AnswerValue::Yes).await;
        op.printed("Waiting for your Astation device").await;
        // Ctrl-C: the CLI's connection closes.
        drop(op);
        let abort = peer.next("verifyAbort").await;
        assert_eq!(abort["data"]["reason"], "atem was interrupted");
        assert!(!pending(&rt.keys()), "the pending pin stays dropped");
        // Astation's certificate arrives after the abort: never applied.
        peer.send(&certificate);
        peer.drain(Duration::from_millis(500)).await;
        assert!(!verified_as(&rt.keys(), "acct-op"));
        // The operation ended: another one runs.
        let mut next = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        next.printed("Verifying this device").await;
        rt.shutdown().await;
    });
}

#[test]
fn a_lost_link_fails_the_verification_without_replay() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let mut frontend = rt.client().await;
        let session = rt.attached_session(&mut frontend).await;
        let (mut op, question, _certificate, _) =
            verify_until_the_question(&rt, &mut peer, "acct-op").await;
        op.answer(question, AnswerValue::Yes).await;
        op.printed("Waiting for your Astation device").await;
        peer.close();
        let error = op.done().await.unwrap_err();
        assert_eq!(error, crate::pair_verify::PAIRED_NOT_VERIFIED);
        assert!(
            op.printed.iter().any(|l| l.contains("connection closed")),
            "{:?}",
            op.printed
        );
        assert!(!pending(&rt.keys()));
        assert!(!verified_as(&rt.keys(), "acct-op"));
        // The session and its local frontend carry on.
        frontend
            .send(&ClientMsg::input(&session.id, b"STILL\r"))
            .await
            .unwrap();
        shows(&mut frontend, "STILL").await;
        // Nothing is replayed: a new verification needs the link, which is gone.
        let mut again = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        let error = again.done().await.unwrap_err();
        assert!(error.contains("isn't connected to Astation"), "{error}");
        rt.shutdown().await;
    });
}

/// Astation PR #81: on a re-verify the Station delivers `deviceVerified`,
/// flushes it and closes the socket with 1013, so the host reconnects and
/// proves its route under the new device list. The certificate came before
/// the close: it is applied and the verification succeeds; nothing is
/// aborted. Also behind 40 other messages (more than the App's pump takes
/// in one pass).
#[test]
fn a_certificate_then_a_1013_close_still_verifies() {
    for ahead in [0, 40] {
        a_certificate_then_a_1013_close_verifies(ahead);
    }
}

fn a_certificate_then_a_1013_close_verifies(ahead: usize) {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let (mut op, question, certificate, _) =
            verify_until_the_question(&rt, &mut peer, "acct-op").await;
        op.answer(question, AnswerValue::Yes).await;
        op.printed("Waiting for your Astation device").await;
        for n in 0..ahead {
            peer.send(&AstationMessage::Heartbeat {
                timestamp: n.to_string(),
            });
        }
        peer.send(&certificate);
        peer.close_again();
        op.done()
            .await
            .unwrap_or_else(|error| panic!("{ahead} ahead: {error}"));
        assert!(
            op.printed.iter().any(|l| l.contains("Device verified")),
            "{:?}",
            op.printed
        );
        assert!(verified_as(&rt.keys(), "acct-op"));
        let pairing = crate::paths::ProfilePaths::in_dir(&rt.profile).pairing;
        assert!(pairing.membership.exists(), "the device list is pinned");
        assert!(
            pairing.host_channel_key.exists(),
            "with the host channel key"
        );
        assert!(!pending(&rt.keys()), "no pending pin");
        assert!(peer.drain(Duration::from_millis(200)).await, "closed");
        assert!(
            !peer.seen.iter().any(|m| m["type"] == "verifyAbort"),
            "{:#?}",
            peer.seen
        );
        rt.shutdown().await;
    });
}

/// The App's pump hands on every message the reader decoded before the
/// socket closed, in order, before it calls the link down: a certificate
/// behind 40 others (more than one pass takes) still reaches its
/// operation; each pass takes at most 32, the rest waits for the next.
#[test]
fn the_pump_routes_a_certificate_queued_behind_a_backlog() {
    local(async {
        let profile = crate::config::AtemConfig::config_dir();
        paired(&profile);
        let (mut app, peer) = linked_app(&profile, relay()).await;
        let mut op = op_on_link(&mut app);
        for n in 0..40 {
            peer.send(&AstationMessage::Heartbeat {
                timestamp: n.to_string(),
            });
        }
        let signer = FakeAstation::new();
        peer.send(&AstationMessage::DeviceVerified {
            device_verified: signer.sign(b"x"),
            account_state: None,
            grants: Vec::new(),
            membership: None,
        });
        peer.close_again();
        // The reader has queued all 41 and read the close.
        tokio::time::timeout(WAIT, async {
            while !app.astation_client.transport_ended() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the socket closed");
        pass(&mut app).await;
        assert!(app.astation_connected, "9 messages are still queued");
        assert!(op.try_recv().is_err(), "the certificate is the 41st");
        pass(&mut app).await;
        assert!(
            matches!(op.try_recv(), Ok(AstationMessage::DeviceVerified { .. })),
            "the certificate reached the operation"
        );
        assert!(!app.astation_connected, "then the link is down");
        assert!(app.astation_reconnect_at.is_some(), "the normal reconnect");
    });
}

/// The profile's verification with `ASTATION` forgotten (its device list
/// and host channel key stay), so `atem pair` runs the ceremony
/// again, as Astation's re-verify of a route-proved host does.
fn unverify(keys: &CredPaths) {
    let mut trust: Value =
        serde_json::from_str(&std::fs::read_to_string(&keys.trust).unwrap()).unwrap();
    trust["astations"]
        .as_object_mut()
        .unwrap()
        .remove(ASTATION)
        .expect("verified");
    std::fs::write(&keys.trust, trust.to_string()).unwrap();
}

/// What the fake relay saw, in order.
#[derive(Debug)]
enum RelayEvent {
    /// Connection `n` (from 1) opened.
    Connected(usize),
    /// Connection `n`'s `host_route` answer, with its challenge.
    Proof(usize, atem_client::host_route::HostChallenge, String),
    /// Connection `n` closed.
    Closed(usize),
}

/// The fake relay's next event.
async fn relay_event(relay: &mut mpsc::UnboundedReceiver<RelayEvent>) -> RelayEvent {
    tokio::time::timeout(WAIT, relay.recv())
        .await
        .expect("a relay event")
        .unwrap()
}

/// A fake relay at the URL returned: every connection gets a
/// `host_challenge` for `ASTATION`'s room at once (§R9.7b). Each
/// `host_route` answer is checked against `log` (once set) and answered
/// `host_route_ok` or `host_route_refused`, as the relay does, so a proved
/// link is held routed. Everything it sees is reported.
async fn challenging_relay(
    log: Rc<std::cell::RefCell<Option<atem_client::membership::Membership>>>,
) -> (String, mpsc::UnboundedReceiver<RelayEvent>) {
    use atem_client::host_route::{HostChallenge, RelayReply, verify_host_route_message};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::task::spawn_local(async move {
        let mut n = 0;
        while let Ok((stream, _)) = listener.accept().await {
            n += 1;
            let (tx, log) = (tx.clone(), log.clone());
            tokio::task::spawn_local(async move {
                let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let _ = tx.send(RelayEvent::Connected(n));
                let challenge = HostChallenge::new(ASTATION);
                let text = challenge.to_json().to_string();
                if socket.send(WsMessage::Text(text)).await.is_ok() {
                    while let Some(Ok(message)) = socket.next().await {
                        let WsMessage::Text(text) = message else {
                            continue;
                        };
                        if !serde_json::from_str::<Value>(&text)
                            .is_ok_and(|v| v["op"] == "host_route")
                        {
                            continue;
                        }
                        let reply = log.borrow().as_ref().map(|log| {
                            let verdict = verify_host_route_message(
                                log,
                                text.as_bytes(),
                                &challenge.nonce,
                                ASTATION,
                                ATEM_ID,
                            );
                            match verdict {
                                Ok(route) => RelayReply::ok(&route),
                                Err(refusal) => RelayReply::refused(&refusal),
                            }
                            .to_json()
                            .to_string()
                        });
                        let _ = tx.send(RelayEvent::Proof(n, challenge.clone(), text));
                        if let Some(reply) = reply
                            && socket.send(WsMessage::Text(reply)).await.is_err()
                        {
                            break;
                        }
                    }
                }
                let _ = tx.send(RelayEvent::Closed(n));
            });
        }
    });
    (format!("http://{address}"), rx)
}

/// Astation PR #81: a re-verify of a host whose list is pinned, on a relay
/// link; the Station delivers `deviceVerified`, then closes the socket with
/// 1013, and the host reconnects. The new link answers the relay's
/// challenge with the new `host_channel_key` at the new head (the list the
/// verification pinned), never the old ones: the reconnect waits for the
/// operation to end and for the host's next pass to read the new list.
#[test]
fn the_reconnect_after_a_reverify_proves_its_route_with_the_new_key() {
    local(async {
        let dir = Rc::new(short_dir());
        let profile = dir.path().join("profile");
        paired(&profile);
        let keys = CredPaths::in_dir(&profile);
        let agent: Arc<dyn CredAgentApi> = Arc::new(test_agent(&keys));
        // A first verification pins the list with this host's first key.
        let (url, mut peer) = Peer::listen().await;
        let rt = Runtime::start(dir.clone(), Some(&url), agent.clone()).await;
        let (mut op, question, certificate, verifier) =
            verify_until_the_question(&rt, &mut peer, "acct-op").await;
        op.answer(question, AnswerValue::Yes).await;
        op.printed("Waiting for your Astation device").await;
        peer.send(&certificate);
        op.done().await.unwrap();
        let old_head = verifier.log.borrow().log.head();
        rt.shutdown().await;
        let _ = std::fs::remove_file(dir.path().join("rt.sock"));
        unverify(&keys);
        // No local Astation; the relay challenges every connection at once
        // and routes a host whose proof its log verifies.
        let relay_log = Rc::new(std::cell::RefCell::new(None));
        let (relay_url, mut seen) = challenging_relay(relay_log.clone()).await;
        std::fs::write(
            profile.join("config.toml"),
            format!(
                "astation_ws = \"ws://127.0.0.1:1/ws\"\nastation_relay_url = \"{relay_url}\"\natem_id = \"{ATEM_ID}\"\n"
            ),
        )
        .unwrap();
        // The runtime on a relay link that reconnects as in production.
        let (url, mut peer) = Peer::listen().await;
        let rt = Runtime::start_with(dir, Some(&url), agent, |app| {
            app.astation_reconnect = true;
            app.astation_client.set_via_for_test(relay());
        })
        .await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        let verifier = verifier.again(&mut peer).await;
        let certificate = verifier
            .certificate(&mut peer, trust_gen(&rt.profile))
            .await;
        // The relay holds the grown list (Astation published the add_host).
        let new_head = verifier.log.borrow().log.head();
        *relay_log.borrow_mut() = Some(verifier.log.into_inner().log);
        let (question, _, _) = op.ask().await;
        op.answer(question, AnswerValue::Yes).await;
        op.printed("Waiting for your Astation device").await;
        peer.send(&certificate);
        peer.close_again();
        op.done().await.unwrap();
        let first = relay_event(&mut seen).await;
        assert!(matches!(first, RelayEvent::Connected(1)), "{first:?}");
        let RelayEvent::Proof(1, challenge, answer) = relay_event(&mut seen).await else {
            panic!("the reconnect answered the relay's challenge");
        };
        let route = atem_client::host_route::verify_host_route_message(
            relay_log.borrow().as_ref().unwrap(),
            answer.as_bytes(),
            &challenge.nonce,
            ASTATION,
            ATEM_ID,
        )
        .unwrap_or_else(|refusal| panic!("refused: {}", refusal.code()));
        assert_eq!(route.head, new_head, "at the new head");
        assert_ne!(route.head, old_head);
        // One reconnect: the routed link stays (a second reconnect would
        // close it, or open another connection, within a pass or two).
        match tokio::time::timeout(Duration::from_secs(2), seen.recv()).await {
            Err(_) => {}
            Ok(Some(RelayEvent::Closed(n))) => panic!("one reconnect: connection {n} closed"),
            Ok(event) => panic!("one reconnect: {event:?}"),
        }
        let mut status = rt.client().await;
        status.send(&ClientMsg::Status).await.unwrap();
        let status = expect(&mut status, |m| match m {
            RuntimeMsg::Status { status } => Some(status),
            _ => None,
        })
        .await;
        assert!(status.routed, "held routed on its proof");
        rt.shutdown().await;
    });
}

#[test]
fn a_second_operation_is_refused_while_one_runs() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let (mut op, question, _, _) = verify_until_the_question(&rt, &mut peer, "acct-op").await;
        for kind in [OpKind::CredUnlock, OpKind::Pair] {
            let mut second = Op::start(rt.client().await, kind, OpOptions::default()).await;
            assert_eq!(second.done().await.unwrap_err(), BUSY);
        }
        // The first one is unaffected: a refusal of the code ends it.
        op.answer(question, AnswerValue::No).await;
        let error = op.done().await.unwrap_err();
        assert_eq!(error, crate::pair_verify::PAIRED_NOT_VERIFIED);
        let abort = peer.next("verifyAbort").await;
        assert_eq!(abort["data"]["reason"], "codes didn't match on atem");
        rt.shutdown().await;
    });
}

#[test]
fn a_reply_without_an_operation_is_dropped() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let verifier = FakeAstation::new();
        peer.send(&AstationMessage::DeviceVerified {
            device_verified: verifier.sign(b"x"),
            account_state: None,
            grants: Vec::new(),
            membership: None,
        });
        peer.send(&AstationMessage::UnlockDenied {
            reason: "no".into(),
            revoked: true,
            code: None,
            held: None,
            unlock_id: None,
        });
        // Handled in order: once the hello after them is answered, they were.
        let mut peer = peer;
        peer.hello().await;
        assert!(!rt.keys().trust.exists(), "nothing was applied");
        rt.shutdown().await;
    });
}

/// `atem cred unlock` on the runtime's link: the paired Astation, a
/// custodian at the committed head, releases the key with its
/// `atem-unlock-grant-v2`; no rotation or escrow follows on the link (the
/// runtime's driver rotates to the custodians); the sessions stay attached.
#[test]
fn cred_unlock_runs_on_the_runtimes_link_while_sessions_stay_attached() {
    use crate::memory::fake_astation::sealed_device;
    local(async {
        let dir = Rc::new(short_dir());
        let profile = dir.path().join("profile");
        paired(&profile);
        let (keys, server, _) = sealed_device(&profile, "0a1b2c3d");
        let agent: Arc<dyn CredAgentApi> = Arc::new(test_agent(&keys));
        // Verified, with its device list pinned (the paired Astation its
        // custodian): Astation views the session through the Mac's r9
        // channel.
        let log = crate::runtime::test_r9::pin_list_by(
            &crate::paths::ProfilePaths::in_dir(&profile),
            crate::memory::fake_astation::ACCOUNT,
            crate::memory::fake_astation::DEVICE_ID,
            trust_gen(&profile),
            &server.astation.sign_secret_bytes(),
            |_| {},
        );
        let (url, mut peer) = Peer::listen().await;
        let rt = Runtime::start(dir, Some(&url), agent.clone()).await;
        let mut frontend = rt.client().await;
        let session = rt.attached_session(&mut frontend).await;
        let mut viewer = Viewer::open(
            &mut peer,
            &log,
            crate::memory::fake_astation::DEVICE_ID,
            "mac-1",
        )
        .await;
        viewer.list_until(&mut peer, &session.id).await;
        viewer
            .subscribe_until(&mut peer, &session.id, &session.generation, "READY")
            .await;

        let mut op = Op::start(rt.client().await, OpKind::CredUnlock, OpOptions::default()).await;
        let request = peer.next("unlockRequest").await;
        // Unlock custody: every request names its unlock.
        assert!(request["data"]["unlock_id"].is_string(), "{request}");
        let grant = server.grant_unlock(&signed_request(&request)).unwrap();
        peer.send(&AstationMessage::UnlockGrant {
            grant: grant.grant,
            encapped_key: grant.encapped_key,
            ciphertext: grant.ciphertext,
        });
        op.done().await.unwrap();
        assert!(
            op.printed.iter().any(|l| l.contains("Unlocked")),
            "{:?}",
            op.printed
        );
        let status = agent.status().unwrap();
        assert!(status.unlocked && status.custodian_held);
        assert_eq!(status.storage_kid.as_deref(), Some("0a1b2c3d"));
        assert!(
            !peer.seen.iter().any(|m| m["type"]
                .as_str()
                .is_some_and(|t| t.starts_with("storageKey"))),
            "no v1 rotation or escrow"
        );

        // The viewer and the local frontend are still attached.
        frontend
            .send(&ClientMsg::input(&session.id, b"UNLOCKED\r"))
            .await
            .unwrap();
        shows(&mut frontend, "UNLOCKED").await;
        viewer
            .frames_until(&mut peer, &session.id, "UNLOCKED")
            .await;
        rt.shutdown().await;
    });
}

/// Unlock custody (plan row 10): a verified device whose committed list
/// makes the paired Astation a custodian (dev-mac), its cred agent locked;
/// the runtime.
struct Custody {
    rt: Runtime,
    peer: Peer,
    agent: Arc<dyn CredAgentApi>,
    device: crate::memory::device_keys::DeviceKeys,
    /// The paired Astation's signing key, and the current file's key.
    astation: FakeAstation,
    key: [u8; 32],
}

impl Custody {
    async fn start() -> Custody {
        Self::start_prepared(|_, _, _, _| {}).await
    }

    /// [`Custody::start`], with `prepare` run on the profile's key files,
    /// its agent, the custodian's keys and the device's keys before the
    /// runtime starts.
    async fn start_prepared(
        prepare: impl FnOnce(
            &CredPaths,
            &Arc<dyn CredAgentApi>,
            &crate::memory::fake_astation::FakeKeyServer,
            &crate::memory::device_keys::DeviceKeys,
        ),
    ) -> Custody {
        use crate::memory::fake_astation::{ACCOUNT, DEVICE_ID, sealed_device};
        let dir = Rc::new(short_dir());
        let profile = dir.path().join("profile");
        paired(&profile);
        let (keys, server, device) = sealed_device(&profile, "0a1b2c3d");
        let agent: Arc<dyn CredAgentApi> = Arc::new(test_agent(&keys));
        prepare(&keys, &agent, &server, &device);
        crate::runtime::test_r9::pin_list_by(
            &crate::paths::ProfilePaths::in_dir(&profile),
            ACCOUNT,
            DEVICE_ID,
            trust_gen(&profile),
            &server.astation.sign_secret_bytes(),
            |_| {},
        );
        let (url, peer) = Peer::listen().await;
        let rt = Runtime::start_full(dir, Some(&url), agent.clone(), |_| {}, |env| env).await;
        Custody {
            rt,
            peer,
            agent,
            device,
            key: server.storage_keys["0a1b2c3d"],
            astation: server.astation,
        }
    }

    /// The paired Astation as the custodian dev-mac, holding `kid`'s `key`.
    fn custodian(&self, kid: &str, key: [u8; 32]) -> crate::memory::fake_astation::FakeCustodian {
        crate::memory::fake_astation::FakeCustodian::new(
            "dev-mac",
            self.astation.clone(),
            self.device.unlock_auth_pub(),
        )
        .holding(kid, key, 1)
    }
}

/// The cutover (the custody plan's row 13): `atem cred unlock` on a host
/// paired before custody (keys and pins, no custody state) fails with the
/// text to pair again, before anything else: its keys locked or unlocked,
/// its recorded home verified or not (never the reset text, review M8);
/// nothing goes on the link.
#[test]
fn cred_unlock_on_a_host_paired_before_custody_says_to_pair_again() {
    use crate::memory::trust::TrustStore;
    for (unlocked, stale_home) in [(false, false), (true, false), (false, true)] {
        local(async move {
            let mut c = Custody::start_prepared(|keys, agent, server, device| {
                TrustStore::update(&keys.trust, |trust| {
                    trust.clear_custody_for_test();
                    Ok(())
                })
                .unwrap();
                if stale_home {
                    let mut raw: Value =
                        serde_json::from_slice(&std::fs::read(&keys.trust).unwrap()).unwrap();
                    raw["home_astation"] = json!("astation-gone");
                    crate::paths::write_test_file(&keys.trust, raw.to_string());
                }
                if unlocked {
                    agent
                        .load_unlocked(
                            crate::memory::fake_astation::DEVICE_ID,
                            device,
                            "0a1b2c3d",
                            &server.storage_keys["0a1b2c3d"],
                        )
                        .unwrap();
                }
                assert!(crate::memory::custody::paired_before_custody(keys));
            })
            .await;
            let mut op = Op::start(
                c.rt.client().await,
                OpKind::CredUnlock,
                OpOptions::default(),
            )
            .await;
            let error = op.done().await.unwrap_err();
            assert_eq!(
                error,
                crate::memory::custody::BEFORE_CUSTODY_TEXT,
                "unlocked {unlocked}, stale home {stale_home}"
            );
            c.peer.drain(Duration::from_millis(200)).await;
            assert!(
                !c.peer.seen.iter().any(|m| m["type"] == "unlockRequest"),
                "{:?}",
                c.peer.seen
            );
            c.rt.shutdown().await;
        });
    }
}

/// The request the peer received, as a custodian reads it.
fn signed_request(request: &Value) -> SignedWire {
    SignedWire {
        statement: request["data"]["request"].as_str().unwrap().into(),
        signature: request["data"]["signature"].as_str().unwrap().into(),
    }
}

/// Unlock custody: the runtime's `atem cred unlock` asks the
/// paired Astation as a custodian (`unlockRequest` with `unlock_id`) and
/// unlocks with its `atem-unlock-grant-v2`; no v1 rotation follows (the
/// rotation to the custodians is the runtime's driver's).
#[test]
fn cred_unlock_takes_a_custodians_v2_grant() {
    local(async {
        let mut c = Custody::start().await;
        let custodian = c.custodian("0a1b2c3d", c.key);
        let mut op = Op::start(
            c.rt.client().await,
            OpKind::CredUnlock,
            OpOptions::default(),
        )
        .await;
        let request = c.peer.next("unlockRequest").await;
        let unlock_id = request["data"]["unlock_id"].as_str().unwrap();
        assert_eq!(
            uuid::Uuid::parse_str(unlock_id).unwrap().get_version_num(),
            4
        );
        c.peer
            .send(&custodian.answer(&signed_request(&request)).message());
        op.done().await.unwrap();
        assert!(
            op.printed
                .iter()
                .any(|l| l.contains("Unlocked (storage key 0a1b2c3d, released by dev-mac)")),
            "{:?}",
            op.printed
        );
        let status = c.agent.status().unwrap();
        assert!(status.unlocked && status.custodian_held);
        assert_eq!(
            status.storage_kid.as_deref(),
            Some("0a1b2c3d"),
            "not rotated"
        );
        c.peer.drain(Duration::from_millis(300)).await;
        assert!(
            !c.peer.seen.iter().any(|m| m["type"] == "storageKeyRotate"),
            "no v1 rotation"
        );
        c.rt.shutdown().await;
    });
}

/// The owner's "Deny and revoke" on the link ends the unlock and is
/// recorded as today (plan ruling O16).
#[test]
fn cred_unlock_ends_at_the_owners_denial() {
    local(async {
        let mut c = Custody::start().await;
        let mut op = Op::start(
            c.rt.client().await,
            OpKind::CredUnlock,
            OpOptions::default(),
        )
        .await;
        c.peer.next("unlockRequest").await;
        c.peer.send(&AstationMessage::UnlockDenied {
            reason: "no".into(),
            revoked: true,
            code: Some("owner_denied".into()),
            held: None,
            unlock_id: None,
        });
        let error = op.done().await.unwrap_err();
        assert!(
            error.contains("denied the unlock: no; this device was revoked"),
            "{error}"
        );
        let trust = crate::memory::trust::TrustStore::load_from(&c.rt.keys().trust).unwrap();
        assert_eq!(trust.revoked().unwrap().astation_id, ASTATION);
        assert!(!c.agent.status().unwrap().unlocked);
        c.rt.shutdown().await;
    });
}

/// A custodian whose newest copy is of the kid `.prev` carries answers
/// `storage_kid_not_current` (recorded, shown); the unlock asks again once
/// for that kid with a new `unlock_id`, and that grant unlocks.
#[test]
fn cred_unlock_retries_for_a_held_kid() {
    use crate::memory::storage_key::SealedDeviceKeys;
    local(async {
        let mut c = Custody::start().await;
        let keys = c.rt.keys();
        SealedDeviceKeys::seal(
            &c.device,
            crate::memory::fake_astation::DEVICE_ID,
            "4e5f6a7b",
            &[0x44; 32],
        )
        .unwrap()
        .save_to(&keys.device_keys_prev)
        .unwrap();
        let custodian = c.custodian("4e5f6a7b", [0x44; 32]);
        let mut op = Op::start(
            c.rt.client().await,
            OpKind::CredUnlock,
            OpOptions::default(),
        )
        .await;
        let first = c.peer.next("unlockRequest").await;
        c.peer
            .send(&custodian.answer(&signed_request(&first)).message());
        let second = c.peer.next("unlockRequest").await;
        assert_ne!(first["data"]["unlock_id"], second["data"]["unlock_id"]);
        c.peer
            .send(&custodian.answer(&signed_request(&second)).message());
        op.done().await.unwrap();
        assert!(
            op.printed
                .iter()
                .any(|l| l.contains("can't release the key: storage_kid_not_current")),
            "{:?}",
            op.printed
        );
        assert!(
            op.printed
                .iter()
                .any(|l| l.contains("Unlocked (storage key 4e5f6a7b, released by dev-mac)")),
            "{:?}",
            op.printed
        );
        assert!(c.agent.status().unwrap().unlocked);
        c.rt.shutdown().await;
    });
}

#[test]
fn first_pairing_pairs_makes_the_connection_the_link_and_verifies_on_it() {
    first_pairing(None);
}

/// The pairing bootstrap's receive path: what the link's reader makes of
/// raw frames (the contract's 4096-byte bound including, exact shapes, no
/// unknown or duplicate fields, UUID ids, v1), before `atem pair` sees them.
#[test]
fn pairing_frames_are_read_strictly_on_the_receive_path() {
    local(async {
        let dir = short_dir();
        let profile = dir.path().join("profile");
        paired(&profile);
        let (url, peer) = Peer::listen().await;
        let mut client = link_to(&profile, &url, relay()).await;
        const ID: &str = "1dc7bd24-391c-4d16-8b6e-1121e75a2af8";
        let intro = format!(
            r#"{{"type":"pairing","data":{{"v":1,"op":"introduction","id":"{ID}","astation_id":"{ASTATION}"}}}}"#
        );
        let padded = |len: usize| format!("{intro}{}", " ".repeat(len - intro.len()));
        let cases: Vec<(String, bool)> = vec![
            (intro.clone(), true),
            (intro.clone(), true), // a retransmitted reply reads the same
            (padded(4096), true),
            (padded(4097), false),
            (intro.replace(r#""v":1"#, r#""v":2"#), false),
            (intro.replace(ID, "not-a-uuid"), false),
            (
                intro.replace(r#"}}"#, r#","code":"pairing_cancelled"}}"#),
                false,
            ),
            (intro.replace(r#"}}"#, r#","extra":1}}"#), false),
            (
                intro.replace(
                    r#""astation_id""#,
                    r#""astation_id":"astation-x","astation_id""#,
                ),
                false,
            ),
            (
                format!(
                    r#"{{"type":"pairing","data":{{"v":1,"op":"error","id":"{ID}","code":"not_signed_in"}}}}"#
                ),
                true,
            ),
        ];
        for (frame, valid) in &cases {
            peer.to_atem.send(frame.clone()).unwrap();
            let message = tokio::time::timeout(WAIT, client.recv_message_async())
                .await
                .expect("a message")
                .expect("the link is open");
            match message {
                AstationMessage::Pairing { .. } => assert!(valid, "accepted: {frame}"),
                AstationMessage::PairingInvalid { .. } => assert!(!valid, "refused: {frame}"),
                other => panic!("{other:?} for {frame}"),
            }
        }
    });
}

/// A record without a binding (left by v0.7.2's background reconnect) is
/// not a pairing: `atem pair` proceeds and replaces it.
#[test]
fn pair_replaces_a_record_without_a_binding() {
    first_pairing(Some(ASTATION));
    first_pairing(Some("astation-other"));
}

/// Astation's side of a first local pairing up to the granted session: the
/// authenticated loopback challenge, the pairing code `atem pair` shows, and
/// the grant. The verification follows on the same connection.
async fn grant_a_local_pairing(peer: &mut Peer, op: &mut Op) {
    // Astation challenges; atem answers with a pairing code shown by the CLI.
    peer.send(&AstationMessage::StatusUpdate {
        status: "auth_required".into(),
        data: [
            ("astation_id", ASTATION),
            ("challenge", &"a".repeat(64)),
            ("transport", "lan"),
            ("protocol", "2"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
    });
    let auth = peer.next("statusUpdate").await;
    let code = auth["data"]["data"]["pairing_code"]
        .as_str()
        .unwrap()
        .to_string();
    op.printed(&code).await;
    peer.send(&AstationMessage::StatusUpdate {
        status: "auth".into(),
        data: [
            ("status", "granted"),
            ("session_id", "session-new"),
            ("token", "token-new"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
    });
}

fn first_pairing(leftover: Option<&str>) {
    local(async {
        let dir = Rc::new(short_dir());
        let profile = dir.path().join("profile");
        std::fs::create_dir_all(&profile).unwrap();
        if let Some(astation_id) = leftover {
            crate::pairing::tests::set_session(&profile, astation_id, "leftover", "leftover-token");
        }
        let (url, mut peer) = Peer::listen().await;
        // Local first: the fake is the local Astation; the relay is unreachable.
        std::fs::write(
            profile.join("config.toml"),
            format!(
                "astation_ws = \"{url}\"\nastation_relay_url = \"http://127.0.0.1:1\"\natem_id = \"{ATEM_ID}\"\n"
            ),
        )
        .unwrap();
        let keys = CredPaths::in_dir(&profile);
        let rt = Runtime::start(dir, None, Arc::new(test_agent(&keys))).await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;

        grant_a_local_pairing(&mut peer, &mut op).await;
        // Local pairing: the authenticated loopback challenge named
        // Astation, so no bootstrap hello and no credentials (the
        // token-free design); the verification below establishes trust.
        // Verification on the same connection, now the runtime's link.
        let verifier = Verifier::keys(&mut peer, "acct-new").await;
        let generation = trust_gen(&rt.profile);
        let certificate = verifier.certificate(&mut peer, generation).await;
        let (question, _, _) = op.ask().await;
        op.answer(question, AnswerValue::Yes).await;
        op.printed("Waiting for your Astation device").await;
        peer.send(&certificate);
        op.done().await.unwrap();
        // Custody in every build: the CLI waits for the first rotation.
        assert_eq!(op.custody_gen, Some(generation), "{:?}", op.printed);
        assert!(op.printed.iter().any(|l| l == "Paired with Astation."));
        assert!(
            !peer.seen.iter().any(|m| m["type"] == "pairing"),
            "no bootstrap on a local link"
        );
        // No credentials line: the messages that would name SSO, never the
        // bare letters, which a base32 safety code can spell.
        assert!(
            !op.printed
                .iter()
                .any(|l| l.contains("SSO credentials") || l.contains("(SSO"))
        );

        let src = crate::profile::Sources::in_dir(&rt.profile);
        let binding = crate::pairing::load(&src).unwrap().binding.unwrap();
        assert_eq!(binding.astation_id, ASTATION);
        // No Login fabricated: pairing never signs the owner in (#234 item 3).
        assert!(
            !crate::paths::ProfilePaths::in_dir(&rt.profile)
                .login
                .exists()
        );
        assert_eq!(record(&rt.profile).astation_id, ASTATION);
        assert_eq!(
            record(&rt.profile).session.unwrap().session_id,
            "session-new",
            "the pairing saved the granted session"
        );
        assert!(verified_as(&rt.keys(), "acct-new"));
        // The pairing pinned a device list: the host is paired now, so the
        // local link is dropped once the operation ended (relay only, the
        // owner's decision of 2026-12-20).
        assert!(peer.drain(WAIT).await, "the local link is dropped");
        rt.shutdown().await;
    });
}

/// How long `atem pair` waits between installing its link and the
/// ceremony in the tests that widen that window: several broker passes.
const INSTALL_SETTLE: Duration = Duration::from_millis(400);

/// A profile with no pairing whose local Astation is the fake `Peer` (the
/// relay unreachable); its key paths.
async fn unpaired_local_profile() -> (Rc<tempfile::TempDir>, Peer, CredPaths) {
    let dir = Rc::new(short_dir());
    let profile = dir.path().join("profile");
    std::fs::create_dir_all(&profile).unwrap();
    let (url, peer) = Peer::listen().await;
    std::fs::write(
        profile.join("config.toml"),
        format!(
            "astation_ws = \"{url}\"\nastation_relay_url = \"http://127.0.0.1:1\"\natem_id = \"{ATEM_ID}\"\n"
        ),
    )
    .unwrap();
    let keys = CredPaths::in_dir(&profile);
    (dir, peer, keys)
}

/// `atem pair` on a host that counts as paired from the start
/// (`App::paired_host`), so a broker pass drops a local link no
/// operation runs on. The pairing's link is the operation's from its
/// install (`OpCall::Install` hands it the link in the same step), so
/// passes between the install and the ceremony (widened here) keep it, and
/// the ceremony ends; the link is dropped only once the operation ended.
/// Before, a pass between the install and the operation's `Link` dropped
/// it and the verification never began (#292's CI failure).
#[test]
fn a_first_pairing_keeps_its_local_link_on_a_paired_host() {
    local(async {
        let (dir, mut peer, keys) = unpaired_local_profile().await;
        let rt = Runtime::start_full(
            dir,
            None,
            Arc::new(test_agent(&keys)),
            |app| app.paired_host = true,
            |env| env.with_install_settle(INSTALL_SETTLE),
        )
        .await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        grant_a_local_pairing(&mut peer, &mut op).await;
        let verifier = Verifier::keys(&mut peer, "acct-new").await;
        let generation = trust_gen(&rt.profile);
        let certificate = verifier.certificate(&mut peer, generation).await;
        let (question, _, _) = op.ask().await;
        op.answer(question, AnswerValue::Yes).await;
        op.printed("Waiting for your Astation device").await;
        peer.send(&certificate);
        op.done().await.unwrap();
        assert_eq!(op.custody_gen, Some(generation), "{:?}", op.printed);
        assert!(verified_as(&rt.keys(), "acct-new"));
        // Relay only from here on.
        assert!(peer.drain(WAIT).await, "the local link is dropped");
        rt.shutdown().await;
    });
}

/// Whether `agent` holds the account key `kid` (its `KeyStatus`).
fn holds(agent: &dyn CredAgentApi, kid: &str) -> bool {
    agent
        .key_status()
        .unwrap()
        .status
        .held
        .iter()
        .any(|k| k == kid)
}

/// K rotation v2: the account's key comes with the pairing. A certificate
/// whose `on` state has the Mac's grant beside it installs `K` in the
/// pin's step, and nothing more is asked for: no `keyRequest`, no line
/// saying the host lacks the key.
#[test]
fn a_pairing_installs_the_grant_its_certificate_carries() {
    local(async {
        let (dir, mut peer, keys) = unpaired_local_profile().await;
        let agent: Arc<dyn CredAgentApi> = Arc::new(test_agent(&keys));
        let rt = Runtime::start(dir, None, agent.clone()).await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        grant_a_local_pairing(&mut peer, &mut op).await;
        let mut verifier = Verifier::keys(&mut peer, "acct-new").await;
        verifier.encryption_on = true;
        verifier.grant = Some([9u8; 32]);
        let generation = trust_gen(&rt.profile);
        let certificate = verifier.certificate(&mut peer, generation).await;
        let (question, _, _) = op.ask().await;
        op.answer(question, AnswerValue::Yes).await;
        op.printed("Waiting for your Astation device").await;
        peer.send(&certificate);
        op.done().await.unwrap();
        assert!(holds(agent.as_ref(), KID), "{:?}", op.printed);
        let status = agent.key_status().unwrap().status;
        assert_eq!(status.current_kid.as_deref(), Some(KID));
        assert_eq!(status.need, None);
        assert!(
            !op.printed.iter().any(|l| l.contains("account key")),
            "{:?}",
            op.printed
        );
        peer.drain(Duration::from_millis(200)).await;
        assert!(!peer.seen.iter().any(|m| m["type"] == "keyRequest"));
        rt.shutdown().await;
    });
}

/// K rotation v2: a certificate whose `on` state has no grant beside it
/// pairs the host, which says it lacks the key and that it asks the
/// managers (the runtime's `key_needed` hint, once the list serves); it
/// sends no `keyRequest` and waits for nothing.
#[test]
fn a_pairing_without_the_key_says_the_host_asks_the_managers() {
    local(async {
        let (dir, mut peer, keys) = unpaired_local_profile().await;
        let agent: Arc<dyn CredAgentApi> = Arc::new(test_agent(&keys));
        let rt = Runtime::start(dir, None, agent.clone()).await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        grant_a_local_pairing(&mut peer, &mut op).await;
        let mut verifier = Verifier::keys(&mut peer, "acct-new").await;
        verifier.encryption_on = true;
        let generation = trust_gen(&rt.profile);
        let certificate = verifier.certificate(&mut peer, generation).await;
        let (question, _, _) = op.ask().await;
        op.answer(question, AnswerValue::Yes).await;
        op.printed("Waiting for your Astation device").await;
        let started = Instant::now();
        peer.send(&certificate);
        op.done().await.unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "no wait for a grant: {:?}",
            started.elapsed()
        );
        assert!(
            op.printed.iter().any(|l| l
                == "This host doesn't hold the account key 0a1b2c3d yet; it asks the managers, and one that is online sends it."),
            "{:?}",
            op.printed
        );
        assert!(verified_as(&rt.keys(), "acct-new"));
        assert!(!holds(agent.as_ref(), KID));
        let status = agent.key_status().unwrap().status;
        assert_eq!(status.need, Some(atem_client::account_key::KeyNeed::Grant));
        peer.drain(Duration::from_millis(200)).await;
        assert!(!peer.seen.iter().any(|m| m["type"] == "keyRequest"));
        rt.shutdown().await;
    });
}

/// Unlock custody (the custody plan's row 12): `atem pair` on a
/// profile whose earlier pairing left sealed keys (held by that
/// pairing's custodians, the agent locked) verifies fresh device keys, never the
/// old ones; at the pin the old key files are retired (`.retired-<stamp>`)
/// and the agent holds the new keys, unlocked. No `storageKeyRotate` goes:
/// `done` names the pairing's generation for the CLI's wait for the
/// runtime's first custody rotation.
#[test]
fn atem_pair_draws_fresh_keys_and_escrows_nothing() {
    local(async {
        use crate::memory::fake_astation::sealed_device;
        let dir = Rc::new(short_dir());
        let profile = dir.path().join("profile");
        std::fs::create_dir_all(&profile).unwrap();
        let (keys, _, old) = sealed_device(&profile, "0a1b2c3d");
        let old_sealed = std::fs::read(&keys.device_keys_sealed).unwrap();
        let (url, mut peer) = Peer::listen().await;
        std::fs::write(
            profile.join("config.toml"),
            format!(
                "astation_ws = \"{url}\"\nastation_relay_url = \"http://127.0.0.1:1\"\natem_id = \"{ATEM_ID}\"\n"
            ),
        )
        .unwrap();
        let agent: Arc<dyn CredAgentApi> = Arc::new(test_agent(&keys));
        assert!(!agent.status().unwrap().unlocked, "the old keys, locked");
        // A broker pass between the install and the ceremony (#292's CI
        // failure on a slow runner): the stale list makes the host paired.
        let rt = Runtime::start_full(
            dir,
            None,
            agent.clone(),
            |_| {},
            |env| env.with_install_settle(INSTALL_SETTLE),
        )
        .await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        grant_a_local_pairing(&mut peer, &mut op).await;
        let verifier = Verifier::keys(&mut peer, "acct-new").await;
        let generation = trust_gen(&rt.profile);
        let reveal = peer.next("verifyReveal").await;
        assert_ne!(
            reveal["data"]["device_sign_pub"],
            STANDARD.encode(old.device_sign_pub()),
            "fresh keys, not the sealed ones"
        );
        let certificate = verifier.certificate_with(&reveal, generation);
        let (question, _, _) = op.ask().await;
        op.answer(question, AnswerValue::Yes).await;
        op.printed("Waiting for your Astation device").await;
        peer.send(&certificate);
        op.done().await.unwrap();
        assert_eq!(op.custody_gen, Some(generation), "{:?}", op.printed);
        assert!(
            op.printed
                .iter()
                .any(|l| l == crate::runtime::ops::CUSTODY_FIRST_ROTATION),
            "{:?}",
            op.printed
        );
        assert!(
            op.printed
                .iter()
                .any(|l| l.contains("old keys were retired") && l.contains(".retired-")),
            "{:?}",
            op.printed
        );
        peer.drain(Duration::from_millis(300)).await;
        assert!(
            !peer.seen.iter().any(|m| m["type"] == "storageKeyRotate"),
            "no escrow"
        );
        // The old sealed file, set aside byte for byte; the agent holds the
        // revealed keys, unlocked, with the plain file kept (custody
        // pending until the first rotation).
        let aside: Vec<_> = std::fs::read_dir(&keys.dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("device_keys.sealed.retired-"))
            .collect();
        assert_eq!(aside.len(), 1, "{aside:?}");
        assert_eq!(std::fs::read(keys.dir.join(&aside[0])).unwrap(), old_sealed);
        let status = agent.status().unwrap();
        assert!(status.unlocked && !status.custodian_held, "{status:?}");
        assert_eq!(
            STANDARD.encode(agent.public_keys().unwrap().1),
            reveal["data"]["device_sign_pub"].as_str().unwrap()
        );
        assert!(keys.device_keys.exists(), "the plain file stays");
        assert!(verified_as(&rt.keys(), "acct-new"));
        rt.shutdown().await;
    });
}

/// The cutover (the custody plan's row 13): a host paired before custody
/// (verified pins and sealed keys, no custody state, no floor; `atem
/// unpair` ran, as its `Custody:` line says) pairs again with `atem pair`:
/// fresh device keys, the old files retired, the pairing's custody state
/// started at the pin, so it is a host paired before custody no more, and
/// custody is pending until the runtime's first rotation.
#[test]
fn a_host_paired_before_custody_pairs_again_with_fresh_keys() {
    local(async {
        use crate::memory::custody::paired_before_custody;
        use crate::memory::fake_astation::sealed_device;
        use crate::memory::trust::TrustStore;
        let dir = Rc::new(short_dir());
        let profile = dir.path().join("profile");
        std::fs::create_dir_all(&profile).unwrap();
        let (keys, _, old) = sealed_device(&profile, "0a1b2c3d");
        // Paired before custody: no custody state; `atem unpair` removed
        // the pairing and its device list.
        TrustStore::update(&keys.trust, |trust| {
            trust.clear_custody_for_test();
            Ok(())
        })
        .unwrap();
        std::fs::remove_file(
            crate::paths::ProfilePaths::in_dir(&profile)
                .pairing
                .membership,
        )
        .unwrap();
        assert!(paired_before_custody(&keys));
        let (url, mut peer) = Peer::listen().await;
        std::fs::write(
            profile.join("config.toml"),
            format!(
                "astation_ws = \"{url}\"\nastation_relay_url = \"http://127.0.0.1:1\"\natem_id = \"{ATEM_ID}\"\n"
            ),
        )
        .unwrap();
        let agent: Arc<dyn CredAgentApi> = Arc::new(test_agent(&keys));
        let before = agent.custody_status().unwrap();
        assert!(before.before_custody, "{before:?}");
        let rt = Runtime::start_full(dir, None, agent.clone(), |_| {}, |env| env).await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        grant_a_local_pairing(&mut peer, &mut op).await;
        let verifier = Verifier::keys(&mut peer, "acct-new").await;
        let generation = trust_gen(&rt.profile);
        let reveal = peer.next("verifyReveal").await;
        assert_ne!(
            reveal["data"]["device_sign_pub"],
            STANDARD.encode(old.device_sign_pub()),
            "fresh keys"
        );
        let certificate = verifier.certificate_with(&reveal, generation);
        let (question, _, _) = op.ask().await;
        op.answer(question, AnswerValue::Yes).await;
        peer.send(&certificate);
        op.done().await.unwrap();
        assert_eq!(op.custody_gen, Some(generation), "{:?}", op.printed);
        assert!(!named(&keys.dir, "device_keys.sealed.retired-").is_empty());
        assert!(!paired_before_custody(&keys), "custody's state started");
        assert!(
            TrustStore::load_from(&keys.trust)
                .unwrap()
                .custody()
                .is_some()
        );
        let after = agent.custody_status().unwrap();
        assert!(!after.before_custody && after.pending, "{after:?}");
        assert_eq!(
            STANDARD.encode(agent.public_keys().unwrap().1),
            reveal["data"]["device_sign_pub"].as_str().unwrap()
        );
        rt.shutdown().await;
    });
}

/// A profile whose earlier pairing with `ASTATION` left its keys: sealed,
/// pinned by `ASTATION` in cred/state.json (`atem unpair` keeps it), a plain
/// file of them too, and the agent unlocked with them (it sealed the plain
/// file at its start); no pairing record and no device list. The local
/// Astation the peer. The old keys.
async fn custody_re_pair_profile() -> (
    Runtime,
    Peer,
    Arc<dyn CredAgentApi>,
    CredPaths,
    crate::memory::device_keys::DeviceKeys,
) {
    use crate::memory::fake_astation::{DEVICE_ID, sealed_device};
    let dir = Rc::new(short_dir());
    let profile = dir.path().join("profile");
    std::fs::create_dir_all(&profile).unwrap();
    let (keys, server, old) = sealed_device(&profile, "0a1b2c3d");
    // `atem unpair` removed the device list.
    std::fs::remove_file(
        crate::paths::ProfilePaths::in_dir(&profile)
            .pairing
            .membership,
    )
    .unwrap();
    let (url, peer) = Peer::listen().await;
    std::fs::write(
        profile.join("config.toml"),
        format!(
            "astation_ws = \"{url}\"\nastation_relay_url = \"http://127.0.0.1:1\"\natem_id = \"{ATEM_ID}\"\n"
        ),
    )
    .unwrap();
    let agent: Arc<dyn CredAgentApi> = Arc::new(test_agent(&keys));
    agent
        .load_unlocked(
            DEVICE_ID,
            &old,
            "0a1b2c3d",
            &server.storage_keys["0a1b2c3d"],
        )
        .unwrap();
    old.save_to(&keys.device_keys).unwrap();
    assert_eq!(agent.public_keys().unwrap().1, old.device_sign_pub());
    let rt = Runtime::start_full(dir, None, agent.clone(), |_| {}, |env| env).await;
    (rt, peer, agent, keys, old)
}

/// The names in `dir` starting with `prefix`.
fn named(dir: &Path, prefix: &str) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(prefix))
        .collect()
}

/// The review's C1: an `atem pair` with the same
/// Astation that the user cancels at the codes leaves cred/state.json's old
/// verification (as `atem unpair` does), so the `atem pair` that
/// follows is a rerun; it still draws fresh keys (no legacy rerun note or
/// question), retiring the old files at the pin, and the agent ends with
/// the new keys. The cancelled ceremony touched nothing: the old files,
/// their pin and the agent's unlocked old keys stay until then. Under
/// encryption `on` `K` is asked for again with the new device key.
#[test]
fn a_cancelled_re_pair_then_pair_draws_fresh_keys() {
    local(async {
        let (rt, mut peer, agent, keys, old) = custody_re_pair_profile().await;
        let old_sealed = std::fs::read(&keys.device_keys_sealed).unwrap();
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        grant_a_local_pairing(&mut peer, &mut op).await;
        let _cancelled = Verifier::keys(&mut peer, "acct-new").await;
        let reveal = peer.next("verifyReveal").await;
        assert_ne!(
            reveal["data"]["device_sign_pub"],
            STANDARD.encode(old.device_sign_pub())
        );
        let (question, _, _) = op.ask().await;
        op.answer(question, AnswerValue::No).await;
        assert!(op.done().await.is_err(), "cancelled");
        assert_eq!(op.custody_gen, None);
        // Nothing moved: the old files, their pin, the agent's old keys.
        assert_eq!(std::fs::read(&keys.device_keys_sealed).unwrap(), old_sealed);
        assert!(named(&keys.dir, "device_keys.sealed.retired-").is_empty());
        assert_eq!(agent.public_keys().unwrap().1, old.device_sign_pub());
        assert!(verified_as(&keys, crate::memory::fake_astation::ACCOUNT));

        // The retry: a rerun by pair_start's reading, fresh keys all the same.
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        let mut verifier = Verifier::keys(&mut peer, "acct-new").await;
        verifier.encryption_on = true;
        let generation = trust_gen(&rt.profile);
        let reveal = peer.next("verifyReveal").await;
        let fresh_sign = reveal["data"]["device_sign_pub"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(
            fresh_sign,
            STANDARD.encode(old.device_sign_pub()),
            "fresh keys"
        );
        // `K` granted again, to the new device key, beside the
        // certificate (K rotation v2: no `keyRequest`).
        verifier.grant = Some([9u8; 32]);
        let certificate = verifier.certificate_with(&reveal, generation);
        let (question, _, text) = op.ask().await;
        assert_eq!(
            text,
            crate::pair_verify::CODES_QUESTION,
            "no legacy rerun question"
        );
        op.answer(question, AnswerValue::Yes).await;
        peer.send(&certificate);
        op.done().await.unwrap();
        assert_eq!(op.custody_gen, Some(generation));
        assert!(
            !op.printed
                .iter()
                .any(|l| l.contains("verified before device lists were pinned")),
            "{:?}",
            op.printed
        );
        assert!(holds(agent.as_ref(), KID), "{:?}", op.printed);
        // The old files retired at the pin, the old plain keys deleted; the
        // agent holds the new keys.
        let aside = named(&keys.dir, "device_keys.sealed.retired-");
        assert_eq!(aside.len(), 1, "{aside:?}");
        assert_eq!(std::fs::read(keys.dir.join(&aside[0])).unwrap(), old_sealed);
        assert!(named(&keys.dir, "device_keys.retired-").is_empty());
        assert_eq!(STANDARD.encode(agent.public_keys().unwrap().1), fresh_sign);
        assert!(agent.status().unwrap().unlocked);
        assert!(verified_as(&keys, "acct-new"));
        peer.drain(Duration::from_millis(200)).await;
        assert!(!peer.seen.iter().any(|m| m["type"] == "storageKeyRotate"));
        assert!(!peer.seen.iter().any(|m| m["type"] == "keyRequest"));
        rt.shutdown().await;
    });
}

/// The first verification of an existing pairing behind the custody
/// gate, on a device whose key files no Astation pins (a reset's
/// leftovers): fresh keys, the old files retired at the pin, no escrow,
/// `done` naming the pinned generation.
#[test]
fn verifying_an_existing_pairing_draws_fresh_keys() {
    local(async {
        use crate::memory::fake_astation::sealed_device;
        let dir = Rc::new(short_dir());
        let profile = dir.path().join("profile");
        paired(&profile);
        let (keys, _, old) = sealed_device(&profile, "0a1b2c3d");
        std::fs::remove_file(&keys.trust).unwrap();
        let old_sealed = std::fs::read(&keys.device_keys_sealed).unwrap();
        let (url, mut peer) = Peer::listen().await;
        let agent: Arc<dyn CredAgentApi> = Arc::new(test_agent(&keys));
        let rt = Runtime::start_full(dir, Some(&url), agent.clone(), |_| {}, |env| env).await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        let verifier = Verifier::keys(&mut peer, "acct-op").await;
        let generation = trust_gen(&rt.profile);
        let reveal = peer.next("verifyReveal").await;
        assert_ne!(
            reveal["data"]["device_sign_pub"],
            STANDARD.encode(old.device_sign_pub())
        );
        let certificate = verifier.certificate_with(&reveal, generation);
        let (question, _, _) = op.ask().await;
        op.answer(question, AnswerValue::Yes).await;
        peer.send(&certificate);
        op.done().await.unwrap();
        assert_eq!(op.custody_gen, Some(generation));
        let aside = named(&keys.dir, "device_keys.sealed.retired-");
        assert_eq!(aside.len(), 1, "{aside:?}");
        assert_eq!(std::fs::read(keys.dir.join(&aside[0])).unwrap(), old_sealed);
        assert_eq!(
            STANDARD.encode(agent.public_keys().unwrap().1),
            reveal["data"]["device_sign_pub"].as_str().unwrap()
        );
        peer.drain(Duration::from_millis(200)).await;
        assert!(!peer.seen.iter().any(|m| m["type"] == "storageKeyRotate"));
        rt.shutdown().await;
    });
}

/// The review's I1 at the pin: a crash right after
/// the new generation's list is pinned, before the keys are swapped,
/// leaves no pin of the old keys (they went, with the agent's hold on
/// them, before the pin): the list is pinned, `custody_begin` would find
/// this device unverified, the agent is locked, and a restarted agent
/// leaves the old plain keys alone. The ceremony's verification is the
/// next `atem pair`'s to redo.
#[test]
fn a_crash_after_the_pin_leaves_no_old_key_pinned() {
    local(async {
        let (rt, mut peer, agent, keys, old) = custody_re_pair_profile().await;
        crate::memory::verification::crash_at(&keys, "after_pin");
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        grant_a_local_pairing(&mut peer, &mut op).await;
        let verifier = Verifier::keys(&mut peer, "acct-new").await;
        let generation = trust_gen(&rt.profile);
        let certificate = verifier.certificate(&mut peer, generation).await;
        let (question, _, _) = op.ask().await;
        op.answer(question, AnswerValue::Yes).await;
        peer.send(&certificate);
        assert!(op.done().await.is_err(), "the crash ends it");
        let pairing = crate::paths::ProfilePaths::in_dir(&rt.profile).pairing;
        assert!(pairing.membership.exists(), "the new list is pinned");
        let trust = crate::memory::trust::TrustStore::load_from(&keys.trust).unwrap();
        assert_eq!(
            trust.verified_entries().count(),
            0,
            "no pin of the old keys"
        );
        assert!(!agent.status().unwrap().unlocked, "the old keys dropped");
        let restarted = test_agent(&keys);
        assert!(
            !restarted.status().unwrap().unlocked,
            "the old plain keys have no pin to be taken under"
        );
        assert!(keys.device_keys.exists(), "the old files stay");
        assert_eq!(
            crate::memory::device_keys::DeviceKeys::load_from(&keys.device_keys)
                .unwrap()
                .unwrap()
                .device_sign_pub(),
            old.device_sign_pub()
        );
        rt.shutdown().await;
    });
}

/// The re-review's M9: a verification whose
/// `verifyCommit` Astation doesn't answer is a failure (nothing pinned, no
/// wait for a custody rotation), as a rerun's is: never "this device stays
/// verified with its existing keys".
#[test]
fn an_unanswered_verification_fails() {
    local(async {
        let dir = Rc::new(short_dir());
        let profile = dir.path().join("profile");
        paired(&profile);
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&profile);
        let rt = Runtime::start_full(
            dir,
            Some(&url),
            Arc::new(test_agent(&keys)),
            |_| {},
            |env| env.with_first_reply_wait(Duration::from_millis(300)),
        )
        .await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        peer.next("verifyCommit").await;
        let error = op.done().await.unwrap_err();
        assert_eq!(
            error,
            crate::pair_verify::PAIRED_NOT_VERIFIED,
            "{:?}",
            op.printed
        );
        assert!(
            op.printed
                .iter()
                .any(|l| l.contains("didn't answer the verification")),
            "{:?}",
            op.printed
        );
        assert!(
            !op.printed.iter().any(|l| l.contains("stays verified")),
            "{:?}",
            op.printed
        );
        assert_eq!(op.custody_gen, None);
        let pairing = crate::paths::ProfilePaths::in_dir(&rt.profile).pairing;
        assert!(!pairing.membership.exists(), "nothing pinned");
        rt.shutdown().await;
    });
}

/// Where the first printed line containing `needle` is.
fn line_with(printed: &[String], needle: &str) -> usize {
    printed
        .iter()
        .position(|line| line.contains(needle))
        .unwrap_or_else(|| panic!("no line with {needle:?}: {printed:#?}"))
}

/// What Astation says when it stops the verification (the real run that
/// motivated the wording: Astation wasn't signed in).
const SIGN_IN_FIRST: &str = "Sign in to Agora.Build in Settings > Account to continue.";

/// A v1 `encryptionMode` (retired by K rotation v2) as an older Astation
/// would send it.
const RETIRED_MODE: &str = r#"{"type":"encryptionMode","data":{"account_state":null}}"#;

/// The output of a verification Astation stopped, on `atem pair`'s two
/// paths alike: the reason as the last printed line, after
/// `after`, then the error that says the device is paired but not verified.
/// Nothing lands between the reason and the error, no line says the
/// pairing failed, and none mentions the retired encryption message sent
/// during the ceremony.
fn assert_stopped_verification_output(printed: &[String], error: &str, after: &str) {
    assert_eq!(error, crate::pair_verify::PAIRED_NOT_VERIFIED);
    assert!(error.starts_with("Paired, but"), "{error}");
    assert!(
        error.contains("run 'atem pair' again"),
        "the next step is in the error: {error}"
    );
    let reason = line_with(printed, "Astation stopped device verification");
    assert!(printed[reason].contains(SIGN_IN_FIRST), "{printed:#?}");
    assert_eq!(
        reason,
        printed.len() - 1,
        "the reason is the last line: {printed:#?}"
    );
    assert!(line_with(printed, after) < reason, "{printed:#?}");
    for line in printed {
        assert!(!line.to_lowercase().contains("encryption mode"), "{line}");
        assert!(!line.contains("device verification failed"), "{line}");
        assert!(
            !line.contains("Pairing is saved"),
            "said once, in the error: {line}"
        );
    }
}

/// `atem pair` whose verification Astation stops: paired, not verified.
#[test]
fn a_stopped_verification_ends_atem_pair_with_one_clear_message() {
    local(async {
        let dir = Rc::new(short_dir());
        let profile = dir.path().join("profile");
        std::fs::create_dir_all(&profile).unwrap();
        let (url, mut peer) = Peer::listen().await;
        std::fs::write(
            profile.join("config.toml"),
            format!(
                "astation_ws = \"{url}\"\nastation_relay_url = \"http://127.0.0.1:1\"\natem_id = \"{ATEM_ID}\"\n"
            ),
        )
        .unwrap();
        let keys = CredPaths::in_dir(&profile);
        let rt = Runtime::start(dir, None, Arc::new(test_agent(&keys))).await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        grant_a_local_pairing(&mut peer, &mut op).await;
        peer.next("verifyCommit").await;
        // A retired encryption message during the ceremony (K rotation v2):
        // dropped, nothing said about it.
        let _ = peer.to_atem.send(RETIRED_MODE.to_string());
        peer.send(&AstationMessage::VerifyAbort {
            reason: SIGN_IN_FIRST.into(),
        });
        let error = op.done().await.unwrap_err();
        assert_stopped_verification_output(&op.printed, &error, "Paired with Astation.");
        // The pairing stays saved; the device isn't verified.
        let src = crate::profile::Sources::in_dir(&rt.profile);
        assert_eq!(
            crate::pairing::load(&src)
                .unwrap()
                .binding
                .unwrap()
                .astation_id,
            ASTATION
        );
        assert!(!verified_as(&rt.keys(), "acct-new"));
        rt.shutdown().await;
    });
}

/// `atem pair` on an existing pairing ends with the same message.
#[test]
fn a_stopped_verification_of_an_existing_pairing_ends_with_the_same_message() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        peer.next("verifyCommit").await;
        let _ = peer.to_atem.send(RETIRED_MODE.to_string());
        peer.send(&AstationMessage::VerifyAbort {
            reason: SIGN_IN_FIRST.into(),
        });
        let error = op.done().await.unwrap_err();
        assert_stopped_verification_output(&op.printed, &error, "Verifying this device");
        assert!(!verified_as(&rt.keys(), "acct-op"));
        rt.shutdown().await;
    });
}

#[test]
fn unpair_then_reload_drops_the_link_and_its_attachment() {
    use crate::memory::fake_astation::sealed_device;
    local(async {
        let dir = Rc::new(short_dir());
        let profile = dir.path().join("profile");
        paired(&profile);
        let (keys, _, _) = sealed_device(&profile, "0a1b2c3d");
        let log = pin_list(
            &crate::paths::ProfilePaths::in_dir(&profile),
            crate::memory::fake_astation::ACCOUNT,
            crate::memory::fake_astation::DEVICE_ID,
            trust_gen(&profile),
        );
        let (url, mut peer) = Peer::listen().await;
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let mut frontend = rt.client().await;
        let session = rt.attached_session(&mut frontend).await;
        let mut viewer = Viewer::open(
            &mut peer,
            &log,
            crate::memory::fake_astation::DEVICE_ID,
            "mac-1",
        )
        .await;
        viewer.list_until(&mut peer, &session.id).await;
        // A reload without a change keeps the link.
        let mut client = rt.client().await;
        client.send(&ClientMsg::Reload).await.unwrap();
        expect(&mut client, |m| {
            matches!(m, RuntimeMsg::Notice { ref text } if text == "Reloaded").then_some(())
        })
        .await;
        assert!(!peer.drain(Duration::from_millis(300)).await);
        // `atem unpair` commits a new trust generation, then reloads.
        crate::pairing::unpair(&crate::profile::Sources::in_dir(&rt.profile)).unwrap();
        client.send(&ClientMsg::Reload).await.unwrap();
        expect(&mut client, |m| {
            matches!(m, RuntimeMsg::Notice { ref text } if text == "Reloaded").then_some(())
        })
        .await;
        assert!(peer.drain(WAIT).await, "the link was dropped");
        // The session and its local frontend stay.
        frontend
            .send(&ClientMsg::input(&session.id, b"KEPT\r"))
            .await
            .unwrap();
        shows(&mut frontend, "KEPT").await;
        rt.shutdown().await;
    });
}

#[test]
fn session_errors_get_the_advice() {
    use crate::runtime::ops::session_advice;
    use crate::websocket_client::{SessionError, SessionProblem};
    let refused = anyhow::Error::new(SessionError::new(
        SessionProblem::Refused,
        false,
        "Authentication denied: no".into(),
    ));
    assert_eq!(
        format!("{:#}", session_advice(refused)),
        format!("Authentication denied: no. {}", crate::status::SESSION_GONE)
    );
    let advised = anyhow::Error::new(SessionError::new(
        SessionProblem::PairingRequired,
        true,
        format!("Pairing required. {}", crate::status::SESSION_GONE),
    ));
    assert_eq!(
        format!("{:#}", session_advice(advised)),
        format!("Pairing required. {}", crate::status::SESSION_GONE)
    );
    let network = anyhow::anyhow!("Pairing required? WebSocket connection timed out after 5s");
    assert_eq!(
        format!("{:#}", session_advice(network)),
        "Pairing required? WebSocket connection timed out after 5s"
    );
}

/// The CLI side renders prints, answers questions and returns `done`.
#[test]
fn the_cli_side_renders_answers_and_ends_with_done() {
    use crate::runtime::op_client::{CliUi, run_with};
    struct Script {
        printed: Vec<(PrintLevel, String)>,
        asked: Vec<String>,
    }
    impl CliUi for Script {
        fn print(&mut self, level: PrintLevel, text: &str) {
            self.printed.push((level, text.to_string()));
        }
        async fn ask(&mut self, _: AskKind, text: &str) -> AnswerValue {
            self.asked.push(text.to_string());
            AnswerValue::NoTerminal("no tty".into())
        }
    }
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let client = rt.client().await;
        let mut script = Script {
            printed: Vec::new(),
            asked: Vec::new(),
        };
        let run = run_with(client, OpKind::Pair, OpOptions::default(), &mut script);
        let astation = async {
            let _verifier = Verifier::keys(&mut peer, "acct-op").await;
            peer.next("verifyReveal").await;
            peer.next("verifyAbort").await
        };
        let (result, abort) = tokio::join!(run, astation);
        assert_eq!(
            result.unwrap_err().to_string(),
            crate::pair_verify::PAIRED_NOT_VERIFIED
        );
        assert_eq!(abort["data"]["reason"], "no terminal to compare the code");
        assert_eq!(script.asked, [crate::pair_verify::CODES_QUESTION]);
        // The reason is one warning line; the next step is in the error that
        // ends the command, not repeated beside it.
        let warnings: Vec<_> = script
            .printed
            .iter()
            .filter(|(level, _)| *level == PrintLevel::Warn)
            .map(|(_, text)| text.as_str())
            .collect();
        assert_eq!(warnings.len(), 1, "{:?}", script.printed);
        assert!(
            warnings[0].contains("needs a terminal to compare the safety code"),
            "{warnings:?}"
        );
        assert!(
            !script
                .printed
                .iter()
                .any(|(_, text)| text.contains("Pairing is saved")),
            "{:?}",
            script.printed
        );
        rt.shutdown().await;
    });
}

#[test]
fn routing_is_by_operation_and_link() {
    let profile = tempfile::tempdir().unwrap();
    let _profile = crate::test_profile::use_dir(profile.path());
    let mut app = App::new();
    app.astation_link_gen = 4;
    let verify_abort = || AstationMessage::VerifyAbort { reason: "r".into() };
    // No operation: operation replies are dropped, the rest goes on.
    assert!(app.route_to_op(verify_abort()).is_none());
    let (tx, mut rx) = mpsc::channel(4);
    app.op_route = Some(crate::app::op_route::OpRoute { link_gen: 4, tx });
    assert!(app.route_to_op(verify_abort()).is_none());
    assert!(
        app.route_to_op(AstationMessage::Heartbeat {
            timestamp: "1".into()
        })
        .is_some()
    );
    assert!(matches!(
        rx.try_recv(),
        Ok(AstationMessage::VerifyAbort { .. })
    ));
    assert!(rx.try_recv().is_err(), "the heartbeat went on");
    // Another link's replies never reach it.
    app.astation_link_gen = 5;
    assert!(app.route_to_op(verify_abort()).is_none());
    assert!(rx.try_recv().is_err());
}

const FIRST_KID: &str = "0123abcd";
const SECOND_KID: &str = "89abcdef";

/// A device of an account whose relay data is sealed under the first key
/// (`on` FIRST_KID), now rotating to SECOND_KID (`enabling`, its K held,
/// unlocked, its storage key held by a custodian), paired with `ASTATION`,
/// its relay data in a stub relay (`plain`: the seeded rows left in plain
/// text instead, as an account from before encryption has them).
async fn migrating_device(
    profile: &Path,
    plain: bool,
) -> (
    crate::memory::fake_astation::UnlockedDevice,
    Arc<std::sync::Mutex<crate::memory::e2e_tests::RelayState>>,
) {
    use crate::memory::crypto::EncryptionMode;
    use crate::memory::e2e_tests::{RelayState, stub_relay};
    paired(profile);
    let mut device = crate::memory::fake_astation::UnlockedDevice::new(profile);
    device.set_key(EncryptionMode::On, FIRST_KID, [7; 32]);
    let state = if plain {
        RelayState::seeded()
    } else {
        let (paths, agent) = (device.paths.clone(), device.agent.clone());
        let carried = crate::test_profile::carry();
        tokio::task::spawn_blocking(move || {
            let _scope = carried.enter();
            let context = crate::memory::crypto::EncryptionContext::for_astation_live(
                ASTATION, &paths, agent,
            )
            .unwrap();
            RelayState::sealed_with(&context)
        })
        .await
        .unwrap()
    };
    let relay = Arc::new(std::sync::Mutex::new(state));
    let base = stub_relay(relay.clone()).await;
    std::fs::write(
        profile.join("config.toml"),
        format!("astation_relay_url = \"{base}\"\ninstance_id = \"atem-1\"\n"),
    )
    .unwrap();
    device.set_key(EncryptionMode::Enabling, SECOND_KID, [8; 32]);
    (device, relay)
}

/// The runtime's migrator for `device` in `profile`, run off the test's
/// thread as the keys pass runs it (the relay stub serves on this one).
async fn run_migrator(
    profile: &Path,
    device: &crate::memory::fake_astation::UnlockedDevice,
) -> Result<Option<atem_client::account_key::MigrationReport>, String> {
    use crate::memory::migration::Migrated;
    Ok(match run_migrator_with(profile, device, None).await? {
        Migrated::Nothing => None,
        Migrated::Reported { report, .. } => Some(report),
        Migrated::Unchanged => panic!("a whole pass is never skipped"),
    })
}

/// [`run_migrator`], asked to skip unless what the pass names rows with
/// changed since `unchanged`.
async fn run_migrator_with(
    profile: &Path,
    device: &crate::memory::fake_astation::UnlockedDevice,
    unchanged: Option<crate::memory::migration::PassInputs>,
) -> Result<crate::memory::migration::Migrated, String> {
    use crate::runtime::keys::Migrator;
    let agent: Arc<dyn CredAgentApi> = device.agent.clone();
    let migrator = crate::runtime::keys::RelayMigrator {
        src: crate::profile::Sources::in_dir(profile),
        source: Arc::new(crate::runtime::custody::jobs::Given(agent, None)),
    };
    let carried = crate::test_profile::carry();
    tokio::task::spawn_blocking(move || {
        let _scope = carried.enter();
        migrator.migrate(unchanged.as_ref())
    })
    .await
    .unwrap()
}

/// K rotation v2: the runtime migrates (its keys pass runs the migrator
/// when a migration is due), not `atem cred unlock` or the link. Under the
/// counting `enabling` state of the key the host holds, every protected
/// field the relay keeps under an older key moves under the new one and
/// reads back, and the cred agent keeps its report, which `key_info` serves;
/// once `on` counts there is nothing left to migrate.
#[test]
fn the_runtimes_migrator_moves_the_relay_data_and_the_agent_keeps_the_report() {
    local(async {
        use crate::memory::crypto::EncryptionMode;
        let dir = short_dir();
        let profile = dir.path().join("profile");
        let (mut device, relay) = migrating_device(&profile, false).await;
        let report = run_migrator(&profile, &device)
            .await
            .unwrap()
            .expect("a report");
        assert_eq!(report.kid, SECOND_KID);
        crate::memory::e2e_tests::assert_all_encrypted_with(&relay.lock().unwrap(), SECOND_KID);
        let status = device.agent.key_status().unwrap();
        assert_eq!(status.migration, Some(report));
        assert_eq!(
            status.status.need,
            Some(atem_client::account_key::KeyNeed::On)
        );
        device.state(EncryptionMode::On, Some(SECOND_KID));
        assert_eq!(run_migrator(&profile, &device).await.unwrap(), None);
    });
}

/// The runtime's migrator on a host that never used the account's project
/// (its project_names.json forgotten, as on a freshly paired host): the
/// pass doesn't fail; it migrates the vault and leaves the fact and both
/// skill versions under that project as they are, and the agent keeps a
/// report that says so (`remaining`, which `key_info` serves). Once the
/// host learns the name, the next pass migrates them and reports 0.
#[test]
fn the_runtimes_migrator_leaves_rows_of_unknown_projects_and_reports_them() {
    local(async {
        let dir = short_dir();
        let profile = dir.path().join("profile");
        let (device, relay) = migrating_device(&profile, false).await;
        let (paths, agent) = (device.paths.clone(), device.agent.clone());
        let carried = crate::test_profile::carry();
        let context = tokio::task::spawn_blocking(move || {
            let _scope = carried.enter();
            crate::memory::crypto::EncryptionContext::for_astation_live(ASTATION, &paths, agent)
                .unwrap()
        })
        .await
        .unwrap();
        crate::memory::project_names::forget_account_at(
            &device.paths.project_names,
            &context.data_account,
        )
        .unwrap();
        let before = relay.lock().unwrap().clone();
        use crate::memory::migration::Migrated;
        let Migrated::Reported { report, inputs } =
            run_migrator_with(&profile, &device, None).await.unwrap()
        else {
            panic!("a report, not a failed pass")
        };
        assert_eq!(
            (report.kid.as_str(), report.remaining),
            (SECOND_KID, 3),
            "one fact, two skill versions"
        );
        {
            let relay = relay.lock().unwrap();
            assert_eq!(
                relay.memories[0].content, before.memories[0].content,
                "left as it was"
            );
            assert_eq!(relay.skills[0].files, before.skills[0].files);
            assert!(
                relay
                    .vault_summary
                    .starts_with(&format!("e1.{SECOND_KID}.")),
                "the vault migrates whole"
            );
        }
        let key_status = device.agent.key_status().unwrap();
        assert_eq!(key_status.migration, Some(report.clone()));
        assert_eq!(
            key_status.status.need, None,
            "no on asked while rows are left"
        );
        // Nothing it names rows with changed: no pass (nothing rewritten).
        let seq = relay.lock().unwrap().next_seq;
        assert_eq!(
            run_migrator_with(&profile, &device, Some(inputs.clone()))
                .await
                .unwrap(),
            Migrated::Unchanged
        );
        assert_eq!(relay.lock().unwrap().next_seq, seq);
        // project_names.json changed (a name of another project): a pass,
        // which still can't name these rows.
        let wire = |context: crate::memory::crypto::EncryptionContext, project: &'static str| {
            let carried = crate::test_profile::carry();
            tokio::task::spawn_blocking(move || {
                let _scope = carried.enter();
                context.wire_project(project).unwrap();
            })
        };
        wire(context.clone(), "github.com/agora/unrelated")
            .await
            .unwrap();
        let Migrated::Reported { report, inputs } =
            run_migrator_with(&profile, &device, Some(inputs))
                .await
                .unwrap()
        else {
            panic!("a pass")
        };
        assert_eq!(report.remaining, 3);
        assert_eq!(
            run_migrator_with(&profile, &device, Some(inputs.clone()))
                .await
                .unwrap(),
            Migrated::Unchanged
        );
        // The directory gained the name: a pass, which migrates them.
        let (sealer, seal) = (context.clone(), crate::test_profile::carry());
        let sealed = tokio::task::spawn_blocking(move || {
            let _scope = seal.enter();
            [
                sealer
                    .seal(
                        "v-9",
                        "summary",
                        crate::memory::project_directory::NAME.as_bytes(),
                    )
                    .unwrap(),
                sealer
                    .seal("v-9", "content", b"github.com/agora/atem")
                    .unwrap(),
            ]
        })
        .await
        .unwrap();
        relay.lock().unwrap().vaults.insert(
            "v-9".into(),
            (
                sealed[0].clone(),
                vec![crate::memory::e2e_tests::vault_entry(90, 1, 1, &sealed[1])],
            ),
        );
        let Migrated::Reported { report, .. } = run_migrator_with(&profile, &device, Some(inputs))
            .await
            .unwrap()
        else {
            panic!("a pass")
        };
        assert_eq!(report.remaining, 0);
        crate::memory::e2e_tests::assert_all_encrypted_with(&relay.lock().unwrap(), SECOND_KID);
        assert_eq!(
            device.agent.key_status().unwrap().status.need,
            Some(atem_client::account_key::KeyNeed::On)
        );
        assert_eq!(device.agent.key_status().unwrap().migration, Some(report));
    });
}

/// The runtime's pass publishes this host's names to the project-name
/// directory (review of #312, I2): a host whose owner and agents run no
/// memory command still adds what it knows, sealed under the current kid.
#[test]
fn the_runtimes_pass_publishes_this_hosts_names() {
    local(async {
        let dir = short_dir();
        let profile = dir.path().join("profile");
        let (device, relay) = migrating_device(&profile, false).await;
        assert!(relay.lock().unwrap().vaults.is_empty());
        let report = run_migrator(&profile, &device)
            .await
            .unwrap()
            .expect("a report");
        assert_eq!(report.remaining, 0);
        let (id, summary, entries) = {
            let relay = relay.lock().unwrap();
            assert_eq!(relay.vaults.len(), 1, "one directory");
            let (id, (summary, entries)) = relay.vaults.iter().next().unwrap();
            (id.clone(), summary.clone(), entries.clone())
        };
        let under = format!("e1.{SECOND_KID}.");
        assert!(summary.starts_with(&under), "{summary}");
        assert_eq!(entries.len(), 1);
        let entry = entries[0]["content"].as_str().unwrap().to_string();
        assert!(entry.starts_with(&under));
        let (paths, agent) = (device.paths.clone(), device.agent.clone());
        let carried = crate::test_profile::carry();
        let opened = tokio::task::spawn_blocking(move || {
            let _scope = carried.enter();
            let context = crate::memory::crypto::EncryptionContext::for_astation_live(
                ASTATION, &paths, agent,
            )
            .unwrap();
            context
                .open_many(&[
                    (id.as_str(), "summary", summary.as_str()),
                    (id.as_str(), "content", entry.as_str()),
                ])
                .unwrap()
        })
        .await
        .unwrap();
        assert_eq!(
            opened,
            [b"atem.projects".to_vec(), b"github.com/agora/atem".to_vec()]
        );
        // Another pass adds nothing: it holds the name.
        run_migrator(&profile, &device)
            .await
            .unwrap()
            .expect("a report");
        assert_eq!(
            relay
                .lock()
                .unwrap()
                .vaults
                .values()
                .next()
                .unwrap()
                .1
                .len(),
            1
        );
    });
}

/// The runtime's migrator reads the project-name directory first: a host
/// that never used the account's project (its project_names.json
/// forgotten) names it from the directory another host wrote, and migrates
/// every row (nothing left).
#[test]
fn the_runtimes_migrator_names_projects_from_the_directory() {
    local(async {
        use crate::memory::project_directory::NAME;
        let dir = short_dir();
        let profile = dir.path().join("profile");
        let (device, relay) = migrating_device(&profile, false).await;
        let (paths, agent) = (device.paths.clone(), device.agent.clone());
        let carried = crate::test_profile::carry();
        let (account, sealed) = tokio::task::spawn_blocking(move || {
            let _scope = carried.enter();
            let context = crate::memory::crypto::EncryptionContext::for_astation_live(
                ASTATION, &paths, agent,
            )
            .unwrap();
            let sealed = [
                context.seal("v-1", "summary", NAME.as_bytes()).unwrap(),
                context
                    .seal("v-1", "content", b"github.com/agora/atem")
                    .unwrap(),
            ];
            (context.data_account.clone(), sealed)
        })
        .await
        .unwrap();
        crate::memory::project_names::forget_account_at(&device.paths.project_names, &account)
            .unwrap();
        // Another host's directory, as the relay keeps it.
        relay.lock().unwrap().vaults.insert(
            "v-1".into(),
            (
                sealed[0].clone(),
                vec![crate::memory::e2e_tests::vault_entry(90, 1, 1, &sealed[1])],
            ),
        );
        let report = run_migrator(&profile, &device)
            .await
            .unwrap()
            .expect("a report");
        assert_eq!(report.remaining, 0, "named from the directory");
        let relay = relay.lock().unwrap();
        assert!(
            relay.memories[0]
                .content
                .starts_with(&format!("e1.{SECOND_KID}."))
        );
        assert!(
            relay
                .skills
                .iter()
                .all(|skill| skill.project.starts_with(&format!("h1.{SECOND_KID}.")))
        );
    });
}

/// A migration leaves what is already under the counting kid as it is
/// (re-review 2 of PR B, I-1 (a)), so a pass tried again rewrites nothing
/// on the relay (no fresh `seq` for every host to pull).
#[test]
fn a_migration_tried_again_rewrites_nothing_on_the_relay() {
    local(async {
        let dir = short_dir();
        let profile = dir.path().join("profile");
        let (device, relay) = migrating_device(&profile, false).await;
        let snapshot = |relay: &crate::memory::e2e_tests::RelayState| {
            (
                relay.next_seq,
                relay
                    .memories
                    .iter()
                    .map(|m| m.content.clone())
                    .collect::<Vec<_>>(),
                relay
                    .skills
                    .iter()
                    .map(|s| (s.project.clone(), s.files.clone()))
                    .collect::<Vec<_>>(),
                relay.vault_summary.clone(),
                relay.vault_entries.clone(),
            )
        };
        assert!(run_migrator(&profile, &device).await.unwrap().is_some());
        let moved = snapshot(&relay.lock().unwrap());
        // The report is kept: a pass now finds nothing due; one run anyway
        // (another host's, a restart's) rewrites nothing.
        let carried = crate::test_profile::carry();
        let (src, agent) = (
            crate::profile::Sources::in_dir(&profile),
            device.agent.clone() as Arc<dyn CredAgentApi>,
        );
        for _ in 0..2 {
            let (src, agent) = (src.clone(), agent.clone());
            let carried = carried.clone();
            let ran = tokio::task::spawn_blocking(move || {
                let _scope = carried.enter();
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(crate::memory::crypto::migrate_account_in(
                        ASTATION, &src, agent, None,
                    ))
            })
            .await
            .unwrap()
            .unwrap();
            assert!(
                matches!(ran, Some(crate::memory::crypto::Pass::Done { left: 0, .. })),
                "every row migrated: {ran:?}"
            );
            assert_eq!(
                snapshot(&relay.lock().unwrap()),
                moved,
                "nothing posted, nothing rewritten"
            );
        }
    });
}

/// A device migrating to the account's first key (`enabling FIRST_KID`, no
/// key before it), its relay holding the account's rows from before
/// encryption, in plain text.
async fn first_key_device(
    profile: &Path,
) -> (
    crate::memory::fake_astation::UnlockedDevice,
    Arc<std::sync::Mutex<crate::memory::e2e_tests::RelayState>>,
) {
    use crate::memory::crypto::EncryptionMode;
    use crate::memory::e2e_tests::{RelayState, stub_relay};
    paired(profile);
    let mut device = crate::memory::fake_astation::UnlockedDevice::new(profile);
    device.set_key(EncryptionMode::Enabling, FIRST_KID, [7; 32]);
    let relay = Arc::new(std::sync::Mutex::new(RelayState::seeded()));
    let base = stub_relay(relay.clone()).await;
    std::fs::write(
        profile.join("config.toml"),
        format!("astation_relay_url = \"{base}\"\ninstance_id = \"atem-1\"\n"),
    )
    .unwrap();
    (device, relay)
}

/// Encryption is the only mode (#130), and a row under a kid no `k_backup`
/// lists is no better (owner decision 2026-12-21): a host never reads,
/// applies or seals either, under the account's first key and during a
/// rotation. The relay keeps an account's rows from before encryption
/// (plain), and a fact is planted under an unlisted kid: the migration
/// skips them (never sealed, left as they are on the relay) and still
/// reports; a pull skips them (never applied) and its cursor passes them.
#[test]
fn a_plain_row_is_never_sealed_or_applied() {
    local(async {
        use crate::memory::store::Store;
        for case in ["first key", "rotation"] {
            let dir = short_dir();
            let profile = dir.path().join("profile");
            let (device, relay) = match case {
                "first key" => first_key_device(&profile).await,
                _ => migrating_device(&profile, true).await,
            };
            {
                let mut relay = relay.lock().unwrap();
                let seq = relay.next_seq;
                relay.next_seq += 1;
                relay.memories.push(crate::memory::model::Memory {
                    id: "mem-planted".into(),
                    content: "e1.deadbeef.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                        .into(),
                    content_hash: format!("h1.deadbeef.{}", "00".repeat(32)),
                    confidence: "high".into(),
                    seq,
                    ..Default::default()
                });
            }
            let report = run_migrator(&profile, &device).await.unwrap();
            assert!(report.is_some(), "{case}: plain rows don't hold the report");
            let last_seq = {
                let relay = relay.lock().unwrap();
                assert_eq!(
                    relay.memories[0].content, "relay starts as plaintext",
                    "{case}"
                );
                assert!(
                    relay.memories[1].content.starts_with("e1.deadbeef."),
                    "{case}: an unlisted kid's row is left as it is"
                );
                assert!(
                    relay
                        .skills
                        .iter()
                        .all(|skill| !skill.project.starts_with("h1.")),
                    "{case}"
                );
                assert_eq!(
                    relay.vault_summary, "",
                    "{case}: a plain summary goes empty, never sealed"
                );
                assert!(
                    relay
                        .vault_entries
                        .iter()
                        .all(|entry| !entry["content"].as_str().unwrap().starts_with("e1.")),
                    "{case}: plain entries are left as they are, never sealed"
                );
                relay
                    .memories
                    .iter()
                    .map(|memory| memory.seq)
                    .max()
                    .unwrap()
            };
            // A pull applies none of them, and its cursor passes them.
            let knowledge = crate::memory::api::KnowledgeClient::new(
                crate::auth::pairing_session_in(&crate::profile::Sources::in_dir(&profile))
                    .unwrap()
                    .relay_base,
                "atem-1".into(),
                "session-1".into(),
                ASTATION.into(),
            )
            .with_encryption(device.paths.clone(), device.agent.clone());
            let pulled = knowledge.pull_memories(0).await.unwrap();
            assert!(pulled.is_empty(), "{case}: {pulled:?}");
            let store = Store::open_in_memory().unwrap();
            let ctx = crate::memory::adapters::Ctx {
                home: dir.path().join("home"),
                repo: None,
                atem_id: "atem-1".into(),
                allow_tracked: false,
            };
            std::fs::create_dir_all(ctx.home.join(".claude")).unwrap();
            let outcome = crate::memory::sync::run_sync(
                &store,
                Some(&knowledge),
                &ctx,
                &crate::memory::sync::SyncOptions {
                    harvest: false,
                    directory: false,
                },
            )
            .await
            .unwrap();
            assert!(!outcome.relay_error, "{case}: {:?}", outcome.notes);
            for id in ["mem-seed", "mem-planted"] {
                assert!(
                    store.get_memory(id).unwrap().is_none(),
                    "{case}: {id} never applied"
                );
            }
            assert_eq!(
                store
                    .get_state(&crate::memory::store::memory_cursor_key(ASTATION))
                    .unwrap(),
                last_seq,
                "{case}: the cursor passed them"
            );
        }
    });
}

/// What the relay holds, to tell that a pass rewrote or blanked nothing.
fn relay_snapshot(relay: &crate::memory::e2e_tests::RelayState) -> serde_json::Value {
    json!({
        "memories": relay.memories,
        "skills": relay.skills,
        "summary": relay.vault_summary,
        "entries": relay.vault_entries,
    })
}

/// A kid retired only failing closed is no migration (review of the last
/// round of PR B, I-1): during `enabling` of a new key, with the retired
/// floor unread and then damaged (rebuilt failing closed, the older `K`
/// wiped), the rows under the older listed kid don't open, so the pass
/// fails with its reason, keeps no report, and rewrites or blanks nothing on
/// the relay (no vault summary emptied).
#[test]
fn a_floor_failing_closed_fails_the_migration_and_changes_nothing() {
    local(async {
        for case in ["unread", "damaged"] {
            let dir = short_dir();
            let profile = dir.path().join("profile");
            let (device, relay) = migrating_device(&profile, false).await;
            let before = relay_snapshot(&relay.lock().unwrap());
            match case {
                "unread" => std::fs::create_dir(&device.paths.retired_kids).unwrap(),
                _ => std::fs::write(&device.paths.retired_kids, b"not a floor").unwrap(),
            }
            let error = run_migrator(&profile, &device).await.unwrap_err();
            assert!(!error.is_empty(), "{case}");
            assert_eq!(
                relay_snapshot(&relay.lock().unwrap()),
                before,
                "{case}: {error}"
            );
            let report = device.agent.key_status().unwrap();
            assert!(report.migration.is_none(), "{case}: no report kept");
        }
    });
}

/// A replayed row under a kid an applied `on` retired never stalls a
/// migration: it can never be opened again, so the next `enabling` pass
/// skips it (logged, left as it is on the relay), migrates the rest, and
/// reports. Otherwise a relay replaying old ciphertext could stall every
/// rotation.
#[test]
fn a_replayed_row_under_an_on_retired_kid_is_skipped_and_the_pass_reports() {
    local(async {
        use crate::memory::crypto::{EncryptionContext, EncryptionMode};
        use crate::memory::e2e_tests::{RelayState, stub_relay};
        const ZERO_KID: &str = "00112233";
        let dir = short_dir();
        let profile = dir.path().join("profile");
        paired(&profile);
        let mut device = crate::memory::fake_astation::UnlockedDevice::new(&profile);
        device.set_key(EncryptionMode::Enabling, ZERO_KID, [5; 32]);
        let context = |device: &crate::memory::fake_astation::UnlockedDevice| {
            let (paths, agent) = (device.paths.clone(), device.agent.clone());
            let carried = crate::test_profile::carry();
            tokio::task::spawn_blocking(move || {
                let _scope = carried.enter();
                EncryptionContext::for_astation_live(ASTATION, &paths, agent).unwrap()
            })
        };
        let old = context(&device).await.unwrap();
        let replayed = tokio::task::spawn_blocking(move || {
            let memory = crate::memory::model::Memory {
                id: "mem-replayed".into(),
                content: "an old fact".into(),
                content_hash: crate::memory::model::content_hash("an old fact"),
                confidence: "high".into(),
                ..Default::default()
            };
            (
                old.encrypt_memories(vec![memory]).unwrap().remove(0),
                old.seal("v-test", "content", b"an old entry").unwrap(),
            )
        })
        .await
        .unwrap();
        device.set_key(EncryptionMode::On, FIRST_KID, [7; 32]);
        let current = context(&device).await.unwrap();
        let mut state = tokio::task::spawn_blocking(move || RelayState::sealed_with(&current))
            .await
            .unwrap();
        let (memory, entry) = replayed;
        let seq = state.next_seq;
        state.next_seq += 1;
        state
            .memories
            .push(crate::memory::model::Memory { seq, ..memory });
        let entry_no = state.vault_entries.len() + 1;
        state.vault_entries.push(json!({"seq": seq + 1, "entry_no": entry_no, "version": 1,
            "kind": "content", "writer_id": "seed", "content": entry, "created_at": "2026-11-08T00:00:00Z"}));
        state.next_seq += 1;
        let relay = Arc::new(std::sync::Mutex::new(state));
        let base = stub_relay(relay.clone()).await;
        std::fs::write(
            profile.join("config.toml"),
            format!("astation_relay_url = \"{base}\"\ninstance_id = \"atem-1\"\n"),
        )
        .unwrap();
        device.set_key(EncryptionMode::Enabling, SECOND_KID, [8; 32]);
        let report = run_migrator(&profile, &device).await.unwrap();
        assert!(report.is_some(), "the pass completes and reports");
        let relay = relay.lock().unwrap();
        let (replayed, migrated): (Vec<_>, Vec<_>) = relay
            .memories
            .iter()
            .partition(|memory| memory.id == "mem-replayed");
        assert!(
            replayed[0].content.starts_with(&format!("e1.{ZERO_KID}.")),
            "left as it is"
        );
        assert!(
            migrated
                .iter()
                .all(|memory| memory.content.starts_with(&format!("e1.{SECOND_KID}.")))
        );
        let entries: Vec<&str> = relay
            .vault_entries
            .iter()
            .map(|row| row["content"].as_str().unwrap())
            .collect();
        assert!(
            entries
                .iter()
                .any(|content| content.starts_with(&format!("e1.{ZERO_KID}.")))
        );
        assert!(
            relay
                .vault_summary
                .starts_with(&format!("e1.{SECOND_KID}."))
        );
    });
}

/// A host whose list lags behind a rotation never blanks a newer kid's
/// vault summary (review of the last round of PR B, I-1): a vault sealed
/// under a kid this host's list doesn't name is left out of its rewrite,
/// as it is on the relay, while the rest migrates and reports.
#[test]
fn a_lagging_list_never_blanks_a_newer_kids_vault() {
    local(async {
        let dir = short_dir();
        let profile = dir.path().join("profile");
        let (device, relay) = migrating_device(&profile, false).await;
        let other = short_dir();
        let mut newer = crate::memory::fake_astation::UnlockedDevice::new(other.path());
        newer.set_key(
            crate::memory::crypto::EncryptionMode::On,
            "fedcba98",
            [9; 32],
        );
        let carried = crate::test_profile::carry();
        let (paths, agent) = (newer.paths.clone(), newer.agent.clone());
        let (summary, entry) = tokio::task::spawn_blocking(move || {
            let _scope = carried.enter();
            let context = crate::memory::crypto::EncryptionContext::for_astation_live(
                ASTATION, &paths, agent,
            )
            .unwrap();
            (
                context
                    .seal("v-test", "summary", b"a newer key's vault")
                    .unwrap(),
                context
                    .seal("v-test", "content", b"a newer key's entry")
                    .unwrap(),
            )
        })
        .await
        .unwrap();
        {
            let mut relay = relay.lock().unwrap();
            relay.vault_summary = summary.clone();
            for entry_row in &mut relay.vault_entries {
                entry_row["content"] = json!(entry);
            }
        }
        let report = run_migrator(&profile, &device).await.unwrap();
        assert!(report.is_some());
        let relay = relay.lock().unwrap();
        assert_eq!(relay.vault_summary, summary, "never blanked");
        assert!(
            relay
                .vault_entries
                .iter()
                .all(|row| row["content"] == json!(entry))
        );
        assert!(
            relay
                .memories
                .iter()
                .all(|memory| memory.content.starts_with(&format!("e1.{SECOND_KID}.")))
        );
    });
}

/// `credentialSync` is retired (owner decision 2026-12-12, #234 item 3):
/// one Astation still sent is an unknown message on the link, with no
/// effect (nothing saved, in the link's profile or any other) and no
/// answer.
#[test]
fn an_incoming_credential_sync_has_no_effect() {
    local(async {
        let elsewhere = crate::config::AtemConfig::config_dir();
        let dir = short_dir();
        let profile = dir.path().join("profile");
        paired(&profile);
        let (mut app, mut peer) = linked_app(&profile, relay()).await;
        let before = crate::status::tests::snapshot(&profile);
        peer.send_json(json!({"type": "credentialSync", "data": {
            "access_token": "synced",
            "refresh_token": "r",
            "expires_at": crate::credentials::now_secs() + 3600,
            "login_id": "me",
            "astation_id": ASTATION,
            "save_credentials": true,
        }}));
        // A mark task after it, answered at once: once that answer comes,
        // the credentialSync before it was read.
        peer.send_json(json!({"type": "markTaskAssignment", "data": {"taskId": "t-1"}}));
        tokio::time::timeout(WAIT, async {
            while !peer.seen.iter().any(|m| m["type"] == "markTaskResult") {
                app.process_astation_messages().await;
                peer.drain(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the mark task was answered");
        assert!(app.astation_connected, "the link stays");
        assert_eq!(app.status_message, None);
        assert_eq!(crate::status::tests::snapshot(&profile), before);
        assert!(!crate::paths::ProfilePaths::in_dir(&profile).login.exists());
        let elsewhere = crate::paths::ProfilePaths::in_dir(&elsewhere);
        assert!(!elsewhere.login.exists() && !elsewhere.pairing.record.exists());
        assert!(!peer.drain(Duration::from_millis(200)).await);
        // The mark task's answer only (besides the link's own Station
        // route request): nothing for the credentialSync.
        let answers: Vec<_> = peer
            .seen
            .iter()
            .filter(|m| m["type"] != "stationRoute")
            .collect();
        assert_eq!(answers.len(), 1, "{:?}", peer.seen);
        assert_eq!(answers[0]["type"], "markTaskResult");
    });
}

/// K rotation v2 retired the link's key messages (review 2 of PR B, M6):
/// an older Astation's `encryptionMode`, `keyGrant`, `keyRequest` and
/// `encryptionMigrationComplete`, each sent twice, are dropped by the
/// link's reader, unanswered and with no effect: nothing in the profile
/// changes, the link stays, and only the mark task after them is answered.
#[test]
fn the_links_retired_key_messages_are_dropped_unanswered() {
    local(async {
        let dir = short_dir();
        let profile = dir.path().join("profile");
        paired(&profile);
        let (mut app, mut peer) = linked_app(&profile, relay()).await;
        let before = crate::status::tests::snapshot(&profile);
        for _ in 0..2 {
            peer.send_json(json!({"type": "encryptionMode", "data": {"account_state": {"statement": "AA==", "signature": "AA=="}}}));
            peer.send_json(json!({"type": "keyGrant", "data": {"grant": null}}));
            peer.send_json(json!({"type": "keyRequest", "data": {"public_key": "AA=="}}));
            peer.send_json(json!({"type": "encryptionMigrationComplete", "data": {"mode": "on", "kid": "0123abcd"}}));
        }
        peer.send_json(json!({"type": "markTaskAssignment", "data": {"taskId": "t-1"}}));
        tokio::time::timeout(WAIT, async {
            while !peer.seen.iter().any(|m| m["type"] == "markTaskResult") {
                app.process_astation_messages().await;
                peer.drain(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the mark task was answered");
        assert!(app.astation_connected, "the link stays");
        assert_eq!(app.status_message, None);
        assert_eq!(crate::status::tests::snapshot(&profile), before);
        assert!(!peer.drain(Duration::from_millis(200)).await);
        let answers: Vec<_> = peer
            .seen
            .iter()
            .filter(|m| m["type"] != "stationRoute")
            .collect();
        assert_eq!(answers.len(), 1, "{:?}", peer.seen);
        assert_eq!(answers[0]["type"], "markTaskResult");
    });
}

/// An App on a link to the fake Astation for the bound profile at `profile`,
/// reached `via`.
async fn linked_app(profile: &Path, via: crate::websocket_client::LinkVia) -> (App, Peer) {
    let (url, peer) = Peer::listen().await;
    let mut app = App::new();
    app.last_session_refresh = Some(Instant::now());
    app.astation_reconnect = false;
    app.astation_client = link_to(profile, &url, via).await;
    app.astation_connected = true;
    (app, peer)
}

/// A client authenticated (pinned) with `ASTATION` over `url`.
async fn link_to(
    profile: &Path,
    url: &str,
    via: crate::websocket_client::LinkVia,
) -> AstationClient {
    let mut client = AstationClient::new_with_test_state(ATEM_ID, profile);
    client.connect_raw(url).await.unwrap();
    client.pin_astation_for_test(ASTATION);
    client.set_via_for_test(via);
    client
}

fn relay() -> crate::websocket_client::LinkVia {
    crate::websocket_client::LinkVia::Relay {
        label: "relay".into(),
    }
}

fn local_via() -> crate::websocket_client::LinkVia {
    crate::websocket_client::LinkVia::Local
}

/// While an Astation operation runs on the local link, a paired host's
/// drop waits until it ends; then the link is dropped, once, and the next
/// connect goes through the relay.
#[test]
fn relay_only_waits_for_the_operation_on_the_local_link() {
    local(async {
        // The runtime's own profile: relay-only decisions read it.
        let profile = crate::config::AtemConfig::config_dir();
        paired(&profile);
        let (mut app, mut peer) = linked_app(&profile, local_via()).await;
        let _op = op_on_link(&mut app);
        app.set_paired_host(true);
        app.set_paired_host(true);
        app.process_astation_messages().await;
        assert!(app.astation_connected, "the operation keeps its link");
        assert!(app.relay_only_drop_pending());
        assert!(!peer.drain(Duration::from_millis(200)).await);
        app.close_op_route();
        pass_until_dropped(&mut app, WAIT).await;
        assert_eq!(app.status_message.as_deref(), Some(RELAY_ONLY_RECONNECT));
        assert!(app.astation_reconnect_at.is_some(), "the normal reconnect");
        assert!(peer.drain(WAIT).await, "the local socket closed");
    });
}

/// The status after relay only dropped a local link.
const RELAY_ONLY_RECONNECT: &str = "Astation allows only the relay; reconnecting through it";

/// Runs passes until the Astation link is dropped, within `limit`.
async fn pass_until_dropped(app: &mut App, limit: Duration) {
    let started = Instant::now();
    while app.astation_connected {
        assert!(started.elapsed() < limit, "the link was not dropped");
        pass(app).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(app.relay_only_drop.is_none());
}

/// One pass. No time bound on the pass itself: it reads the profile's
/// files (the pairing record among them, decrypted with the machine key),
/// which took over 1 s on a loaded runner. `WAIT` only turns a pass that
/// awaits something into a failure instead of a hang.
async fn pass(app: &mut App) {
    tokio::time::timeout(WAIT, app.process_astation_messages())
        .await
        .expect("the pass never waits");
}

/// Astation re-checks `app`'s link (`auth_required` on the open socket)
/// and holds its answer: the re-authentication window, in which the link's
/// r9 channels are served (session-v1 R9.7a item 6).
async fn re_check(app: &mut App, peer: &Peer) {
    peer.send_json(
        json!({"type": "statusUpdate", "data": {"status": "auth_required",
        "data": {"astation_id": ASTATION, "challenge": "c".repeat(64),
                 "transport": "relay", "protocol": "2"}}}),
    );
    tokio::time::timeout(WAIT, async {
        while app.astation_reauth.is_none() {
            pass(app).await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the window began");
    assert!(!app.astation_connected && app.r9_channels_up());
}

/// Relay only in the re-authentication window: a paired host's drop of its
/// local link, scheduled before Astation re-checks it or in the window,
/// holds through the window while an operation runs on the link, so no new
/// channel is admitted on it (`relay_only_drop_pending`, which the
/// bridge's `set_refuse_opens` reads); once the operation ends the link is
/// dropped in the window, never at the window's 15 s, and the window ends
/// with the link.
#[test]
fn relay_only_holds_and_drops_across_a_re_check() {
    for during in [false, true] {
        local(async move {
            let profile = crate::config::AtemConfig::config_dir();
            paired(&profile);
            let (mut app, mut peer) = linked_app(&profile, local_via()).await;
            if during {
                re_check(&mut app, &peer).await;
            }
            let _op = op_on_link(&mut app);
            app.set_paired_host(true);
            if !during {
                re_check(&mut app, &peer).await;
            }
            for _ in 0..10 {
                pass(&mut app).await;
                assert!(
                    app.relay_only_drop_pending(),
                    "no channel opens: during {during}"
                );
                assert!(app.astation_reauth.is_some(), "during {during}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            app.close_op_route();
            tokio::time::timeout(WAIT, async {
                while app.relay_only_drop.is_some() {
                    pass(&mut app).await;
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("dropped");
            assert_eq!(app.status_message.as_deref(), Some(RELAY_ONLY_RECONNECT));
            assert!(!app.astation_connected && app.astation_reauth.is_none());
            assert!(!app.r9_channels_up());
            assert!(peer.drain(WAIT).await, "the local socket closed");
        });
    }
}

/// An operation running on `app`'s current link.
fn op_on_link(app: &mut App) -> mpsc::Receiver<AstationMessage> {
    let (tx, rx) = mpsc::channel(4);
    app.op_route = Some(crate::app::op_route::OpRoute {
        link_gen: app.astation_link_gen,
        tx,
    });
    rx
}

/// A `deviceVerified` as the App's pump sees it (its signatures are the
/// operation's to check).
fn any_certificate() -> AstationMessage {
    let signer = FakeAstation::new();
    AstationMessage::DeviceVerified {
        device_verified: signer.sign(b"x"),
        account_state: None,
        grants: Vec::new(),
        membership: None,
    }
}

/// The profile's config.toml names no reachable Astation (local or relay),
/// so a reconnect the App starts goes nowhere.
fn nothing_reachable(profile: &Path) {
    std::fs::write(
        profile.join("config.toml"),
        format!(
            "astation_ws = \"ws://127.0.0.1:1/ws\"\nastation_relay_url = \"http://127.0.0.1:1\"\natem_id = \"{ATEM_ID}\"\n"
        ),
    )
    .unwrap();
}

/// A verification's certificate went to its operation over a relay link:
/// when that link drops (the Station's 1013 close), its reconnect waits
/// until the operation ended and, when it ended ok, until the host's next
/// pass (which reads the list it pinned); a failed operation releases it
/// at once, and so does the hold's bound when the operation doesn't end. A
/// local link, or a drop with no certificate routed (nothing finishing, or
/// an operation that waits for a link), reconnects at once as before.
#[test]
fn a_verifications_relay_reconnect_waits_for_the_operation() {
    for case in ["ok", "failed", "never ends", "local", "no certificate"] {
        local(async {
            let profile = crate::config::AtemConfig::config_dir();
            paired(&profile);
            nothing_reachable(&profile);
            let via = if case == "local" {
                local_via()
            } else {
                relay()
            };
            let (mut app, peer) = linked_app(&profile, via).await;
            app.astation_reconnect = true;
            let mut op = op_on_link(&mut app);
            if case != "no certificate" {
                peer.send(&any_certificate());
            }
            peer.close_again();
            pass_until_dropped(&mut app, WAIT).await;
            if case != "no certificate" {
                assert!(
                    matches!(op.try_recv(), Ok(AstationMessage::DeviceVerified { .. })),
                    "{case}"
                );
            }
            app.close_op_route();
            app.check_astation_reconnect();
            let held = matches!(case, "ok" | "failed" | "never ends");
            assert_eq!(app.astation_connect_rx.is_none(), held, "{case}");
            if !held {
                return;
            }
            match case {
                "ok" => {
                    assert!(app.verification_ended(true), "the list is checked");
                    app.check_astation_reconnect();
                    assert!(app.astation_connect_rx.is_none(), "until the pass");
                    app.verify_hold_pass();
                }
                "failed" => assert!(!app.verification_ended(false), "nothing to check"),
                _ => {
                    let hold = app.verify_hold.as_mut().expect("held");
                    hold.since -= crate::app::op_route::VERIFY_HOLD;
                }
            }
            app.check_astation_reconnect();
            assert!(app.astation_connect_rx.is_some(), "{case}: reconnecting");
            assert!(app.verify_hold.is_none(), "{case}");
        });
    }
}

/// The Station's 1013 close right after a verification's certificate on a
/// relay link (it asks the host to prove its route under the new device
/// list) reconnects at once, even when the link was up less than 10 s; any
/// other short-lived link still backs off 30 s: a 1013 with no certificate,
/// a plain close after one.
#[test]
fn a_reproof_close_skips_the_short_link_backoff() {
    for case in ["1013 after a certificate", "1013 alone", "plain close"] {
        local(async {
            let profile = crate::config::AtemConfig::config_dir();
            paired(&profile);
            let (mut app, peer) = linked_app(&profile, relay()).await;
            app.astation_connected_at = Some(Instant::now());
            let _op = op_on_link(&mut app);
            if case != "1013 alone" {
                peer.send(&any_certificate());
            }
            if case == "plain close" {
                peer.close();
            } else {
                peer.close_again();
            }
            pass_until_dropped(&mut app, WAIT).await;
            let retry = app.astation_reconnect_at.expect("a reconnect");
            let at_once = retry <= Instant::now();
            assert_eq!(at_once, case == "1013 after a certificate", "{case}");
            if !at_once {
                assert!(retry >= Instant::now() + Duration::from_secs(25), "{case}");
            }
        });
    }
}

/// A result never written (the writer holds it), or never even handed to
/// the writer (its channel's queue is behind): the drop still happens, 5 s
/// A paired host's drop is checked again at the close (a host no longer
/// paired by then, an unpair meanwhile, keeps its link) and forgotten when
/// its link is replaced.
#[test]
fn relay_only_drop_is_checked_at_the_close_and_fenced_by_a_new_link() {
    local(async {
        // The runtime's own profile: relay-only decisions read it.
        let profile = crate::config::AtemConfig::config_dir();
        paired(&profile);
        // No longer paired by the close: the close is skipped.
        let (mut app, mut peer) = linked_app(&profile, local_via()).await;
        let _op = op_on_link(&mut app);
        app.set_paired_host(true);
        assert!(app.relay_only_drop.is_some());
        app.paired_host = false;
        app.close_op_route();
        for _ in 0..20 {
            app.process_astation_messages().await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(app.astation_connected, "checked again at the close");
        assert!(app.relay_only_drop.is_none());
        assert!(!peer.drain(Duration::from_millis(100)).await);
        // Fenced: the link is replaced before the operation ends.
        let (mut app, _old) = linked_app(&profile, local_via()).await;
        let _op = op_on_link(&mut app);
        app.set_paired_host(true);
        assert!(app.relay_only_drop.is_some());
        let (url, mut new) = Peer::listen().await;
        app.astation_client = link_to(&profile, &url, local_via()).await;
        app.astation_link_gen += 1;
        app.close_op_route();
        app.process_astation_messages().await;
        assert!(app.relay_only_drop.is_none(), "forgotten with its link");
        assert!(
            app.astation_connected,
            "the old drop never closes the new link"
        );
        assert!(!new.drain(Duration::from_millis(200)).await);
    });
}

/// A link the connect loop hands over (`poll_astation_connect`) like a
/// runtime's, authenticated with `ASTATION` over `url`, reached locally.
/// Its profile is then forgotten: `profile()` fails, as a runtime client's
/// does when config.toml doesn't load; relay-only decisions never need it.
async fn land_local_link(app: &mut App, url: &str) {
    let config = crate::config::AtemConfig::config_dir();
    let mut client = link_to(&config, url, local_via()).await;
    client.forget_profile_for_test();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tx.send(Ok((client, Some("local".to_string()))))
        .ok()
        .unwrap();
    app.astation_connect_rx = Some(rx);
}

/// A local link landing once the host is paired (it became paired after
/// the connect loop read it), or once its pairing record can't be read, is
/// dropped by the next pass.
#[test]
fn a_local_link_landing_under_relay_only_is_dropped() {
    for damaged in [false, true] {
        local(async move {
            let config = crate::config::AtemConfig::config_dir();
            paired(&config);
            let (url, mut peer) = Peer::listen().await;
            let mut app = App::new();
            app.last_session_refresh = Some(Instant::now());
            app.astation_reconnect = false;
            land_local_link(&mut app, &url).await;
            if damaged {
                let paths = crate::paths::ProfilePaths::in_dir(&config).pairing;
                std::fs::write(&paths.record, b"not a sealed record").unwrap();
            } else {
                app.paired_host = true;
            }
            app.poll_astation_connect();
            assert!(app.astation_connected);
            assert!(app.relay_only_drop_pending());
            pass_until_dropped(&mut app, WAIT).await;
            assert_eq!(app.status_message.as_deref(), Some(RELAY_ONLY_RECONNECT));
            assert!(peer.drain(WAIT).await, "the local socket closed");
        });
    }
}

/// A config.toml that doesn't parse is not a damaged pairing record: a
/// local link landing under a readable record on a host that isn't paired
/// stays (no drop, so no reconnect loop).
#[test]
fn a_broken_config_toml_never_drops_a_local_link() {
    local(async {
        let config = crate::config::AtemConfig::config_dir();
        paired(&config);
        let (url, mut peer) = Peer::listen().await;
        let mut app = App::new();
        app.last_session_refresh = Some(Instant::now());
        app.astation_reconnect = false;
        land_local_link(&mut app, &url).await;
        std::fs::write(config.join("config.toml"), "astation_ws = [not toml").unwrap();
        assert!(
            crate::profile::Sources::current().is_err(),
            "the profile can't load"
        );
        app.poll_astation_connect();
        assert!(app.astation_connected);
        assert!(!app.relay_only_drop_pending());
        for _ in 0..10 {
            app.process_astation_messages().await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(app.astation_connected, "kept");
        assert!(app.astation_reconnect_at.is_none(), "no reconnect");
        assert!(!peer.drain(Duration::from_millis(200)).await);
    });
}

/// No Astation operation is handed a local link relay only is about to
/// drop: it waits for the next link.
#[test]
fn no_operation_gets_a_link_relay_only_is_dropping() {
    local(async {
        // The runtime's own profile: relay-only decisions read it.
        let profile = crate::config::AtemConfig::config_dir();
        paired(&profile);
        let (mut app, _peer) = linked_app(&profile, local_via()).await;
        app.set_paired_host(true);
        assert!(app.relay_only_drop_pending());
        assert!(app.open_op_route().is_none());
        assert!(app.op_route.is_none());
        // A relay link (the next one) is handed out.
        let (mut app, _peer) = linked_app(&profile, relay()).await;
        app.set_paired_host(true);
        assert!(!app.relay_only_drop_pending());
        assert!(app.open_op_route().is_some());
    });
}

/// The plaintext policy of earlier builds went with the host policy
/// (session-v1 §R9.8a, removed; no compatibility): an unknown message the
/// reader drops, unanswered, with no effect; the local link stays.
#[test]
fn the_plaintext_transport_policy_has_no_effect() {
    local(async {
        // The runtime's own profile: relay-only decisions read it.
        let profile = crate::config::AtemConfig::config_dir();
        paired(&profile);
        let (mut app, mut peer) = linked_app(&profile, local_via()).await;
        peer.to_atem
            .send(r#"{"type":"transportPolicy","data":{"relay_only":true}}"#.into())
            .unwrap();
        for _ in 0..10 {
            app.process_astation_messages().await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        peer.drain(Duration::from_millis(200)).await;
        assert!(
            !peer.seen.iter().any(|m| m["type"] == "session"),
            "unanswered: {:#?}",
            peer.seen
        );
        let pairing = crate::paths::ProfilePaths::in_dir(&profile).pairing;
        assert!(
            !pairing.dir().join("host_policy.json").exists(),
            "nothing stored"
        );
        assert!(app.astation_connected && app.relay_only_drop.is_none());
    });
}

/// v1's storage-key escrow messages are gone since unlock custody's cutover
/// (the custody plan's row 13; no compatibility, the owner's decision of
/// 2026-12-19): each is an unknown message the reader drops, unanswered;
/// nothing in cred/ changes, and the link stays.
#[test]
fn the_storage_key_messages_have_no_effect() {
    local(async {
        let profile = crate::config::AtemConfig::config_dir();
        paired(&profile);
        let (keys, _, _) = crate::memory::fake_astation::sealed_device(&profile, "0a1b2c3d");
        let files = |dir: &Path| -> Vec<(String, Vec<u8>)> {
            let mut files: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.is_file())
                .map(|p| {
                    let name = p.file_name().unwrap().to_string_lossy().into_owned();
                    (name, std::fs::read(&p).unwrap())
                })
                .collect();
            files.sort();
            files
        };
        let (mut app, mut peer) = linked_app(&profile, local_via()).await;
        let before = files(&keys.dir);
        let signed = json!({"statement": "AA==", "signature": "AA=="});
        let messages = [
            json!({"type": "storageKeyRotate", "data": {"rotate": signed, "encapped_key": "AA==", "ciphertext": "AA=="}}),
            json!({"type": "storageKeyAck", "data": {"ack": signed}}),
            json!({"type": "storageKeyRejected", "data": {"reason": "no", "pending_kid": "0a1b2c3d"}}),
            json!({"type": "storageKeyConfirm", "data": {"confirm": signed}}),
            json!({"type": "storageKeyAbandon", "data": {"abandon": signed}}),
        ];
        for message in &messages {
            peer.to_atem.send(message.to_string()).unwrap();
        }
        for _ in 0..10 {
            app.process_astation_messages().await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        peer.drain(Duration::from_millis(200)).await;
        assert!(
            !peer.seen.iter().any(|m| m["type"] == "session"),
            "unanswered: {:#?}",
            peer.seen
        );
        assert_eq!(files(&keys.dir), before, "nothing in cred/ changed");
        assert!(app.astation_connected);
    });
}

/// The owner's decision of 2026-12-20 (Astation dropped its local Station
/// proxy, #234 7879564098): a paired host (`paired_host`: a device list
/// pinned, device-list files that don't open) connects only through the relay:
/// the connect loop never tries the local `astation_ws`, even with a local
/// Astation answering, also in a new App (a restarted runtime); with the relay
/// unreachable it fails without trying local and retries in 30 s (no spin). A
/// host that isn't paired so tries local first, as for its first pairing.
#[test]
fn a_paired_host_never_connects_locally() {
    for paired_host in [true, false] {
        local(async move {
            let config = crate::config::AtemConfig::config_dir();
            paired(&config);
            let local = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            std::fs::write(
                config.join("config.toml"),
                format!(
                    "astation_ws = \"ws://{}/ws\"\nastation_relay_url = \"http://127.0.0.1:1\"\natem_id = \"{ATEM_ID}\"\n",
                    local.local_addr().unwrap()
                ),
            )
            .unwrap();
            let mut app = App::new();
            app.paired_host = paired_host;
            app.spawn_astation_connect();
            // Long enough for a slow runner's local attempt; a paired host's
            // never comes, so its wait is short.
            let wait = if paired_host {
                Duration::from_secs(1)
            } else {
                WAIT
            };
            let tried = tokio::time::timeout(wait, local.accept()).await.is_ok();
            assert_eq!(tried, !paired_host, "paired {paired_host}");
            if paired_host {
                let started = Instant::now();
                while app.astation_connect_rx.is_some() {
                    assert!(started.elapsed() < WAIT);
                    app.poll_astation_connect();
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                assert!(!app.astation_connected);
                let retry = app.astation_reconnect_at.expect("a retry");
                assert!(retry >= Instant::now() + Duration::from_secs(25), "no spin");
            }
        });
    }
}

/// The same rule on a live link: a local link up when the host becomes
/// paired (the verification of `atem pair` pinned its list) is dropped once
/// no Astation operation runs on it, and the next connect goes through the
/// relay; an unpaired host's local link stays.
#[test]
fn a_live_local_link_is_dropped_once_the_host_is_paired() {
    local(async {
        let profile = crate::config::AtemConfig::config_dir();
        paired(&profile);
        let (mut app, _peer) = linked_app(&profile, local_via()).await;
        app.set_paired_host(false);
        app.check_relay_only_drop();
        assert!(app.astation_connected, "unpaired: kept");
        app.set_paired_host(true);
        app.check_relay_only_drop();
        // Dropped by the check (no operation runs on it).
        let started = Instant::now();
        while app.astation_connected {
            assert!(started.elapsed() < WAIT, "never dropped");
            app.check_relay_only_drop();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            app.status_message.as_deref(),
            Some("Astation allows only the relay; reconnecting through it")
        );
        // A relay link is never dropped for it.
        let (mut app, _peer) = linked_app(&profile, relay()).await;
        app.set_paired_host(true);
        app.check_relay_only_drop();
        tokio::time::sleep(Duration::from_millis(50)).await;
        app.check_relay_only_drop();
        assert!(app.astation_connected, "a relay link stays");
    });
}

/// An unreadable pairing record is not "no pairing": the connect loop
/// tries neither the local `astation_ws` nor the relay (no Astation id),
/// says why (to a waiting operation and in the status) and retries in 30 s;
/// a new App (a restarted runtime) does the same. A missing record tries
/// local (first pairing); a readable record on a paired host (relay only)
/// tries only the relay (the listeners do see attempts).
#[test]
fn the_connect_loop_never_tries_local_with_an_unreadable_record() {
    for case in ["damaged", "missing", "paired_host"] {
        local(async {
            let config = crate::config::AtemConfig::config_dir();
            std::fs::create_dir_all(&config).unwrap();
            let paths = crate::paths::ProfilePaths::in_dir(&config).pairing;
            match case {
                "damaged" => {
                    paired(&config);
                    std::fs::write(&paths.record, b"not a sealed record").unwrap();
                }
                "paired_host" => paired(&config),
                _ => {}
            }
            let local = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            std::fs::write(
                config.join("config.toml"),
                format!(
                    "astation_ws = \"ws://{}/ws\"\nastation_relay_url = \"http://{}\"\natem_id = \"{ATEM_ID}\"\n",
                    local.local_addr().unwrap(),
                    relay.local_addr().unwrap()
                ),
            )
            .unwrap();
            for _restart in 0..2 {
                let mut app = App::new();
                app.paired_host = case == "paired_host";
                app.spawn_astation_connect();
                let tried_local = accepted(&local).await;
                assert_eq!(tried_local, case == "missing", "{case}: local");
                if case != "damaged" {
                    if case == "paired_host" {
                        assert!(accepted(&relay).await, "{case}: the relay is tried");
                    }
                    break;
                }
                let started = Instant::now();
                while app.astation_connect_rx.is_some() {
                    assert!(started.elapsed() < WAIT);
                    app.poll_astation_connect();
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                assert!(!accepted(&relay).await, "no relay attempt either");
                assert!(!app.astation_connected);
                let retry = app.astation_reconnect_at.expect("a retry");
                assert!(retry >= Instant::now() + Duration::from_secs(25), "no spin");
                let error = app
                    .astation_connect_error
                    .clone()
                    .expect("the reason, for an operation");
                assert!(error.starts_with(crate::app::PAIRING_UNREADABLE), "{error}");
                let status = app.status_message.clone().unwrap();
                assert!(status.contains(crate::app::PAIRING_UNREADABLE), "{status}");
                assert_eq!(app.pairing_unreadable.as_deref(), Some(error.as_str()));
                // More retries on the same App: the same error is not new,
                // so it is not logged again.
                for _retry in 0..2 {
                    app.spawn_astation_connect();
                    while app.astation_connect_rx.is_some() {
                        assert!(started.elapsed() < WAIT);
                        app.poll_astation_connect();
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    assert_eq!(app.pairing_unreadable.as_deref(), Some(error.as_str()));
                }
                assert_eq!(
                    app.pairing_unreadable_logged, 1,
                    "logged once in 3 failures"
                );
                assert_eq!(
                    std::fs::read(&paths.record).unwrap(),
                    b"not a sealed record",
                    "left as it was"
                );
            }
        });
    }
}

/// Whether `listener` gets a connection within 500 ms.
async fn accepted(listener: &tokio::net::TcpListener) -> bool {
    tokio::time::timeout(Duration::from_millis(500), listener.accept())
        .await
        .is_ok()
}

/// The unreadable record is logged on the first failure and when the error
/// changes, not at every retry.
#[test]
fn an_unreadable_record_is_logged_once_per_error() {
    local(async {
        let mut app = App::new();
        let first = format!("{} (one)", crate::app::PAIRING_UNREADABLE);
        let second = format!("{} (two)", crate::app::PAIRING_UNREADABLE);
        assert!(app.note_pairing_unreadable(&first));
        assert!(!app.note_pairing_unreadable(&first), "the same error again");
        assert!(app.note_pairing_unreadable(&second), "a new error");
        assert!(!app.note_pairing_unreadable(&second));
    });
}

/// A runtime of another build is never replaced while an Astation
/// operation runs: `restart` is refused and the client keeps it, saying why.
#[test]
fn the_runtime_is_not_replaced_while_an_operation_runs() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir.clone(), Some(&url), Arc::new(test_agent(&keys))).await;
        let (mut op, question, _, _) = verify_until_the_question(&rt, &mut peer, "acct-op").await;
        let mut other = rt.client().await;
        other.send(&ClientMsg::Restart).await.unwrap();
        let refused = expect(&mut other, |m| match m {
            RuntimeMsg::Error { text, op } if op.as_deref() == Some("restart") => Some(text),
            _ => None,
        })
        .await;
        assert!(
            refused.starts_with(crate::runtime::client::BUSY_RESTART),
            "{refused}"
        );
        // The client's replacement keeps it and says why.
        let locator = crate::runtime::client::Locator::in_dir(dir.path());
        let start = || anyhow::bail!("never started while the runtime runs");
        let mut notes = Vec::new();
        let client = crate::runtime::client::replace_other_build(
            rt.client().await,
            &locator,
            "0.0.0+another-build",
            &start,
            Duration::from_secs(5),
            |line| notes.push(line),
        )
        .await
        .unwrap();
        assert_eq!(client.welcome.pid, std::process::id());
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("Astation operation"), "{notes:?}");
        assert!(!locator.replaced.exists(), "no replacement recorded");
        // The operation goes on.
        op.answer(question, AnswerValue::No).await;
        assert_eq!(
            op.done().await.unwrap_err(),
            crate::pair_verify::PAIRED_NOT_VERIFIED
        );
        rt.shutdown().await;
    });
}

/// r9 (no compatibility): an Astation whose `verifyKeys` names no device
/// list can't pair; Atem aborts the verification and pins nothing.
#[test]
fn a_verify_keys_without_a_genesis_is_refused() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        peer.next("verifyCommit").await;
        let fake = FakeAstation::new();
        peer.send(&AstationMessage::VerifyKeys {
            sign_pub: STANDARD.encode(fake.sign_pub()),
            enc_pub: STANDARD.encode(fake.enc_pub()),
            recovery_sign_pub: STANDARD.encode([6u8; 32]),
            nonce: STANDARD.encode([7u8; 32]),
            genesis_hash: None,
            account_id: Some(json!("acct-op")),
        });
        let abort = peer.next("verifyAbort").await;
        assert_eq!(
            abort["data"]["reason"],
            "Atem needs a device list (atem-session r9)"
        );
        assert_eq!(
            op.done().await.unwrap_err(),
            crate::pair_verify::PAIRED_NOT_VERIFIED
        );
        let pairing = crate::paths::ProfilePaths::in_dir(&rt.profile).pairing;
        assert!(!pairing.membership.exists() && !pairing.host_channel_key.exists());
        assert!(!pending(&rt.keys()), "no pending pin");
        rt.shutdown().await;
    });
}

/// host-work-v1 §11.5 (no compatibility): `verifyKeys` names the account
/// (`account_id`), whose device list the host's `enc_sig` binds before the
/// reveal. A `verifyKeys` without one, or with one that isn't an opaque id
/// (R9.1), fails the ceremony: Atem aborts with a short reason before the
/// reveal, records no key and pins nothing.
#[test]
fn a_verify_keys_without_a_valid_account_is_refused() {
    const NEEDED: &str = "Atem needs the account in verifyKeys (account_id)";
    const MALFORMED: &str = "atem refused verifyKeys: account_id isn't an account id";
    for (account, reason) in [
        (None, NEEDED),
        (Some(json!(null)), NEEDED),
        (Some(json!(7)), MALFORMED),
        (Some(json!("")), MALFORMED),
        (Some(json!("acct op")), MALFORMED),
        (Some(json!("a".repeat(129))), MALFORMED),
    ] {
        local(async {
            let dir = Rc::new(short_dir());
            paired(&dir.path().join("profile"));
            let (url, mut peer) = Peer::listen().await;
            let keys = CredPaths::in_dir(&dir.path().join("profile"));
            let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
            let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
            peer.next("verifyCommit").await;
            let fake = FakeAstation::new();
            peer.send(&AstationMessage::VerifyKeys {
                sign_pub: STANDARD.encode(fake.sign_pub()),
                enc_pub: STANDARD.encode(fake.enc_pub()),
                recovery_sign_pub: STANDARD.encode([6u8; 32]),
                nonce: STANDARD.encode([7u8; 32]),
                genesis_hash: Some("ab".repeat(32)),
                account_id: account.clone(),
            });
            let abort = peer.next("verifyAbort").await;
            assert_eq!(abort["data"]["reason"], reason, "{account:?}");
            assert!(
                !peer.seen.iter().any(|m| m["type"] == "verifyReveal"),
                "{account:?}: aborted before the reveal"
            );
            assert_eq!(
                op.done().await.unwrap_err(),
                crate::pair_verify::PAIRED_NOT_VERIFIED
            );
            let pairing = crate::paths::ProfilePaths::in_dir(&rt.profile).pairing;
            assert!(!pairing.membership.exists() && !pairing.host_channel_key.exists());
            assert!(
                !pairing.host_enc_key.exists() && !pairing.host_enc_generated.exists(),
                "{account:?}: no key made or recorded"
            );
            assert!(!pending(&rt.keys()), "no pending pin");
            rt.shutdown().await;
        });
    }
}

/// `pairing/host_enc_generated` (the record of the host encryption keys
/// made), as JSON.
fn enc_record(profile: &Path) -> Option<Value> {
    let path = crate::paths::ProfilePaths::in_dir(profile)
        .pairing
        .host_enc_generated;
    std::fs::read(path)
        .ok()
        .map(|bytes| serde_json::from_slice(&bytes).unwrap())
}

/// R9.9's `enc_kid` of an X25519 public half.
fn kid_of(enc_pub: &[u8; 32]) -> String {
    let key = atem_client::PublicKey::new(atem_client::Alg::X25519, enc_pub).unwrap();
    atem_client::keys::enc_kid(&key).unwrap()
}

/// host-work-v1 §11.5: after `verifyKeys` the host makes a new encryption
/// key for the ceremony's trust generation and records its `enc_kid`
/// durably before it sends the reveal, which carries it as
/// `host_enc_key{host_id, host_trust_gen, enc_key, enc_sig}`: the commit's
/// host and generation, `enc_sig` by the revealed `host_channel_key` for
/// the account and genesis `verifyKeys` named (Astation's checks, as it
/// makes them). No key file before the pin. An aborted ceremony keeps the
/// record (the key's id was handed out) and pins nothing; the next ceremony
/// makes a new key for its own generation.
#[test]
fn the_reveal_carries_a_new_encryption_key_recorded_before_it() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let pairing = crate::paths::ProfilePaths::in_dir(&rt.profile).pairing;
        let mut revealed = Vec::new();
        for attempt in 1..=2 {
            let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
            let verifier = Verifier::keys(&mut peer, "acct-op").await;
            let reveal = peer.next("verifyReveal").await;
            let (enc_pub, _) = verifier.revealed_key(&reveal);
            // On disk as the reveal arrives (the order itself:
            // `the_reveal_waits_for_the_record`).
            let recorded = json!({"v": 2, "host_trust_gen": verifier.advertised,
                "kids": [kid_of(&enc_pub)], "retired": [], "requests": []});
            assert_eq!(enc_record(&rt.profile), Some(recorded.clone()), "{attempt}");
            assert!(
                !pairing.host_enc_key.exists(),
                "the key file only at the pin"
            );
            // The code refused: the ceremony aborts.
            let (question, _, _) = op.ask().await;
            op.answer(question, AnswerValue::No).await;
            let abort = peer.next("verifyAbort").await;
            assert_eq!(abort["data"]["reason"], "codes didn't match on atem");
            assert!(op.done().await.is_err());
            assert!(!pairing.membership.exists(), "nothing pinned");
            assert!(!pairing.host_enc_key.exists(), "no key kept");
            assert_eq!(
                enc_record(&rt.profile),
                Some(recorded),
                "{attempt}: the record stays (the id was handed out)"
            );
            revealed.push((verifier.advertised, enc_pub));
        }
        assert_eq!(revealed[1].0, revealed[0].0 + 1, "the next generation");
        assert_ne!(revealed[1].1, revealed[0].1, "with a new key");
        rt.shutdown().await;
    });
}

/// host-work-v1 §11.5: a verified host keeps the encryption key it
/// revealed as `pairing/host_enc_key` (its trust generation, its id
/// recorded), whether `deviceVerified`'s entries end at the `host_enc_key`
/// Astation appended for it (the pinned list then names it) or at the
/// `add_host` (the append failed: no key entry yet, and `host_enc_key_get`
/// later hands out this same key).
#[test]
fn a_verified_host_keeps_the_key_it_revealed_with_or_without_its_entry() {
    for key_entry in [true, false] {
        local(async {
            let dir = Rc::new(short_dir());
            paired(&dir.path().join("profile"));
            let (url, mut peer) = Peer::listen().await;
            let keys = CredPaths::in_dir(&dir.path().join("profile"));
            let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
            let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
            let mut verifier = Verifier::keys(&mut peer, "acct-op").await;
            verifier.key_entry = key_entry;
            let certificate = verifier
                .certificate(&mut peer, trust_gen(&rt.profile))
                .await;
            let enc_pub = verifier.revealed.get().unwrap();
            let (question, _, _) = op.ask().await;
            op.answer(question, AnswerValue::Yes).await;
            op.printed("Waiting for your Astation device").await;
            peer.send(&certificate);
            op.done().await.unwrap();
            assert!(verified_as(&rt.keys(), "acct-op"), "{key_entry}");
            let pairing = crate::paths::ProfilePaths::in_dir(&rt.profile).pairing;
            assert!(pairing.membership.exists(), "{key_entry}: pinned");
            let file: Value =
                serde_json::from_slice(&std::fs::read(&pairing.host_enc_key).unwrap()).unwrap();
            assert_eq!(file["host_trust_gen"], verifier.advertised, "{key_entry}");
            // The v2 key file with the revealed key as its current key
            // only (no pending or previous key, no stamp).
            assert_eq!(
                file.as_object().unwrap().keys().collect::<Vec<_>>(),
                ["current", "host_trust_gen", "v"],
                "{key_entry}: {file}"
            );
            assert_eq!(
                file["current"]["pub"],
                atem_client::encoding::b64u(&enc_pub),
                "{key_entry}: the revealed key, kept"
            );
            assert_eq!(
                enc_record(&rt.profile),
                Some(json!({"v": 2, "host_trust_gen": verifier.advertised,
                    "kids": [kid_of(&enc_pub)], "retired": [], "requests": []})),
                "{key_entry}"
            );
            let pinned = crate::session_protocol::membership::peek_pin(&pairing).unwrap();
            assert_eq!(pinned.0, "acct-op");
            let listed = verifier
                .log
                .borrow()
                .log
                .host_enc_key(&verifier.device_id)
                .map(|k| *k.current.key.as_32().unwrap());
            assert_eq!(listed, key_entry.then_some(enc_pub), "{key_entry}");
            rt.shutdown().await;
        });
    }
}

/// host-work-v1 §11.5: a `deviceVerified` whose `host_enc_key` entry for
/// this host names another key than the one it revealed fails the
/// verification, and nothing is pinned, kept or trusted. (No Astation can
/// make such an entry valid without this host's `host_channel_key`, so the
/// shared verifier refuses it first, `bad_enc_sig`; the host's own check of
/// a chain-valid entry for another key is
/// `membership::pairing_tests::a_list_ending_anywhere_else_is_refused`.)
#[test]
fn a_key_entry_for_another_key_fails_the_verification() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        let verifier = Verifier::keys(&mut peer, "acct-op").await;
        let reveal = peer.next("verifyReveal").await;
        let (_, enc_sig) = verifier.revealed_key(&reveal);
        let host_pub: [u8; 32] = atem_client::encoding::b64u_decode(
            reveal["data"]["host_channel_pub"].as_str().unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        verifier
            .log
            .borrow_mut()
            .add_host_pub(&verifier.device_id, verifier.advertised, &host_pub);
        // Another key under the reveal's enc_sig: the chain doesn't verify.
        let entry = crate::session_protocol::membership::r9log::secret("another enc key");
        let other: [u8; 32] =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(entry)).to_bytes();
        let action = atem_client::membership::host_enc_key(
            &verifier.device_id,
            verifier.advertised,
            &atem_client::PublicKey::new(atem_client::Alg::X25519, &other).unwrap(),
            &enc_sig,
            false,
            1,
        )
        .unwrap();
        let mut wire = verifier.log.borrow().wire();
        let body = verifier.log.borrow().log.draft(
            crate::session_protocol::membership::r9log::MAC,
            1,
            &action,
        );
        let signed = atem_client::membership::sign_entry(
            &verifier.log.borrow().keys,
            &crate::session_protocol::membership::r9log::auth(
                crate::session_protocol::membership::r9log::MAC,
            ),
            body,
        )
        .unwrap();
        wire.push(signed.object().to_json());
        let certificate = match verifier.certificate_for(&reveal) {
            AstationMessage::DeviceVerified {
                device_verified,
                account_state,
                grants,
                ..
            } => AstationMessage::DeviceVerified {
                device_verified,
                account_state,
                grants,
                membership: Some(json!({ "entries": wire })),
            },
            _ => unreachable!(),
        };
        let (question, _, _) = op.ask().await;
        op.answer(question, AnswerValue::Yes).await;
        op.printed("Waiting for your Astation device").await;
        peer.send(&certificate);
        let abort = peer.next("verifyAbort").await;
        assert!(
            abort["data"]["reason"]
                .as_str()
                .unwrap()
                .contains("bad_enc_sig"),
            "{abort}"
        );
        assert_eq!(
            op.done().await.unwrap_err(),
            crate::pair_verify::PAIRED_NOT_VERIFIED
        );
        let pairing = crate::paths::ProfilePaths::in_dir(&rt.profile).pairing;
        assert!(!pairing.membership.exists() && !pairing.host_channel_key.exists());
        assert!(!pairing.host_enc_key.exists(), "no key kept");
        assert!(!verified_as(&rt.keys(), "acct-op"), "nothing trusted");
        rt.shutdown().await;
    });
}

/// host-work-v1 §11.5, the order: while the record write of the ceremony's
/// key waits (a test gate on the record's path), nothing is revealed and no
/// record is there; once it is written, the reveal goes and names the key
/// the record lists. A reveal sent before (or without) that write would
/// arrive while the gate holds it.
#[test]
fn the_reveal_waits_for_the_record() {
    use crate::session_protocol::r9::host_enc::record_gate;
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let pairing = crate::paths::ProfilePaths::in_dir(&rt.profile).pairing;
        let held = record_gate::hold(&pairing.host_enc_generated);
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        let verifier = Verifier::keys(&mut peer, "acct-op").await;
        // Atem reaches the record write and waits there.
        tokio::time::timeout(WAIT, async {
            while !held.writer_waits() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the record write is reached");
        assert!(
            !peer.drain(Duration::from_millis(500)).await,
            "the link stays"
        );
        assert!(
            !peer.seen.iter().any(|m| m["type"] == "verifyReveal"),
            "nothing revealed while the record waits"
        );
        assert_eq!(enc_record(&rt.profile), None);
        held.release();
        let reveal = peer.next("verifyReveal").await;
        let (enc_pub, _) = verifier.revealed_key(&reveal);
        assert_eq!(
            enc_record(&rt.profile),
            Some(json!({"v": 2, "host_trust_gen": verifier.advertised,
                "kids": [kid_of(&enc_pub)], "retired": [], "requests": []}))
        );
        let (question, _, _) = op.ask().await;
        op.answer(question, AnswerValue::No).await;
        peer.next("verifyAbort").await;
        assert!(op.done().await.is_err());
        rt.shutdown().await;
    });
}

/// host-work-v1 §11.5: a key whose id can't be recorded is never handed
/// out: the ceremony aborts after `verifyKeys` with a short reason, sends
/// no reveal, and pins nothing.
#[test]
fn a_key_whose_id_cant_be_recorded_is_never_revealed() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let pairing = crate::paths::ProfilePaths::in_dir(&dir.path().join("profile")).pairing;
        // A directory where the record goes: its write fails.
        std::fs::create_dir_all(pairing.host_enc_generated.join("in-the-way")).unwrap();
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        let _verifier = Verifier::keys(&mut peer, "acct-op").await;
        let abort = peer.next("verifyAbort").await;
        assert_eq!(
            abort["data"]["reason"],
            crate::pair_verify::ENC_KEY_NOT_RECORDED
        );
        assert!(
            !peer.seen.iter().any(|m| m["type"] == "verifyReveal"),
            "no reveal: the key was never handed out"
        );
        op.printed("Couldn't record this host's new encryption key")
            .await;
        assert_eq!(
            op.done().await.unwrap_err(),
            crate::pair_verify::PAIRED_NOT_VERIFIED
        );
        assert!(!pairing.membership.exists() && !pairing.host_enc_key.exists());
        assert!(!pending(&rt.keys()), "no pending pin");
        rt.shutdown().await;
    });
}

/// host-work-v1 §11.5: Atem refuses a `deviceVerified` whose signed
/// certificate names another account than `verifyKeys` did (the account its
/// `enc_sig` was made for). Here that check alone refuses it: the genesis,
/// the list (ending at the `add_host`) and the certificate are all genuine
/// for the account Astation signs for, and only `verifyKeys.account_id`
/// differs. Nothing is pinned, kept or trusted.
#[test]
fn a_certificate_for_another_account_than_verify_keys_named_is_refused() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        let verifier = Verifier::keys_naming(&mut peer, "acct-op", "acct-other").await;
        let reveal = peer.next("verifyReveal").await;
        // The reveal's enc_sig names the account verifyKeys did.
        crate::session_protocol::membership::r9log::reveal_host_enc_key(
            &reveal["data"],
            "acct-other",
            &verifier.log.borrow().genesis_hash(),
            &verifier.device_id,
            verifier.advertised,
        )
        .expect("vouched for verifyKeys' account");
        let host_pub: [u8; 32] = atem_client::encoding::b64u_decode(
            reveal["data"]["host_channel_pub"].as_str().unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        verifier
            .log
            .borrow_mut()
            .add_host_pub(&verifier.device_id, verifier.advertised, &host_pub);
        let certificate = verifier.certificate_for(&reveal);
        let (question, _, _) = op.ask().await;
        op.answer(question, AnswerValue::Yes).await;
        op.printed("Waiting for your Astation device").await;
        peer.send(&certificate);
        let abort = peer.next("verifyAbort").await;
        assert!(
            abort["data"]["reason"]
                .as_str()
                .unwrap()
                .contains("names another account (acct-op) than its keys did (acct-other)"),
            "{abort}"
        );
        assert_eq!(
            op.done().await.unwrap_err(),
            crate::pair_verify::PAIRED_NOT_VERIFIED
        );
        let pairing = crate::paths::ProfilePaths::in_dir(&rt.profile).pairing;
        assert!(!pairing.membership.exists() && !pairing.host_channel_key.exists());
        assert!(!pairing.host_enc_key.exists(), "no key kept");
        assert!(!verified_as(&rt.keys(), "acct-op"), "nothing trusted");
        assert!(!verified_as(&rt.keys(), "acct-other"), "nothing trusted");
        rt.shutdown().await;
    });
}

/// Every verification of an existing pairing runs in the next host trust
/// generation (durable before `verifyCommit`): a retry after an aborted
/// ceremony reveals a fresh `host_channel_key`, which Astation can only add
/// at a higher generation than an `add_host` it may already have signed.
/// The pairing (Astation, session) is kept and the link stays current.
#[test]
fn each_verification_runs_in_the_next_trust_generation_and_keeps_the_pairing() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let start = trust_gen(&rt.profile);
        let session = record(&rt.profile).session.unwrap().session_id;
        for attempt in 1..=2u64 {
            let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
            let commit = peer.next("verifyCommit").await;
            assert_eq!(
                commit["data"]["host_trust_gen"],
                start + attempt,
                "attempt {attempt}: {commit}"
            );
            assert_eq!(trust_gen(&rt.profile), start + attempt, "durable first");
            // Astation cancels this attempt (as an aborted ceremony).
            peer.send(&AstationMessage::VerifyAbort {
                reason: "cancelled".into(),
            });
            assert!(op.done().await.is_err());
            assert_eq!(record(&rt.profile).astation_id, ASTATION);
            assert_eq!(
                record(&rt.profile).session.unwrap().session_id,
                session,
                "the pairing and its session stay"
            );
        }
        rt.shutdown().await;
    });
}

/// The rebind persists across a runtime restart: after an aborted
/// ceremony the runtime stops; a new runtime's verification goes one
/// generation higher again.
#[test]
fn the_next_generation_survives_a_runtime_restart() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir.clone(), Some(&url), Arc::new(test_agent(&keys))).await;
        let start = trust_gen(&rt.profile);
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        assert_eq!(
            peer.next("verifyCommit").await["data"]["host_trust_gen"],
            start + 1
        );
        peer.send(&AstationMessage::VerifyAbort {
            reason: "cancelled".into(),
        });
        assert!(op.done().await.is_err());
        rt.shutdown().await;
        // The old runtime's socket file (a real restart replaces it too).
        let _ = std::fs::remove_file(dir.path().join("rt.sock"));
        let (url, mut peer) = Peer::listen().await;
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        assert_eq!(
            trust_gen(&rt.profile),
            start + 1,
            "durable across the restart"
        );
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        assert_eq!(
            peer.next("verifyCommit").await["data"]["host_trust_gen"],
            start + 2
        );
        peer.send(&AstationMessage::VerifyAbort {
            reason: "cancelled".into(),
        });
        assert!(op.done().await.is_err());
        rt.shutdown().await;
    });
}

/// A save error during the rebind (before or after the rename) ends the
/// operation before `verifyCommit`: nothing is sent, nothing is lowered.
#[test]
fn a_failed_rebind_sends_no_verify_commit() {
    for after_rename in [false, true] {
        local(async {
            let dir = Rc::new(short_dir());
            paired(&dir.path().join("profile"));
            let (url, mut peer) = Peer::listen().await;
            let keys = CredPaths::in_dir(&dir.path().join("profile"));
            let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
            let start = trust_gen(&rt.profile);
            let record = crate::paths::ProfilePaths::in_dir(&rt.profile)
                .pairing
                .record;
            let (_before, _after);
            if after_rename {
                _after = Some(crate::memory::crypto::fail_after_rename(&record));
            } else {
                _before = Some(crate::memory::crypto::fail_writes_to(&record));
            }
            let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
            assert!(op.done().await.is_err(), "after_rename {after_rename}");
            peer.drain(Duration::from_millis(300)).await;
            assert!(
                !peer.seen.iter().any(|m| m["type"] == "verifyCommit"),
                "after_rename {after_rename}: no verifyCommit"
            );
            assert!(trust_gen(&rt.profile) >= start, "never lower");
            rt.shutdown().await;
        });
    }
}

/// r9: a device list whose `add_host` names another key than the one this
/// ceremony revealed is refused; the verification fails and nothing is
/// pinned or trusted.
#[test]
fn a_device_list_for_another_host_key_fails_the_verification() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        let verifier = Verifier::keys(&mut peer, "acct-op").await;
        let reveal = peer.next("verifyReveal").await;
        assert!(reveal["data"]["host_channel_pub"].is_string());
        verifier.log.borrow_mut().add_host_pub(
            &verifier.device_id,
            trust_gen(&rt.profile),
            &[9; 32],
        );
        let (question, _, _) = op.ask().await;
        op.answer(question, AnswerValue::Yes).await;
        op.printed("Waiting for your Astation device").await;
        let certificate = match verifier.certificate_for(&reveal) {
            AstationMessage::DeviceVerified {
                device_verified,
                account_state,
                grants,
                ..
            } => AstationMessage::DeviceVerified {
                device_verified,
                account_state,
                grants,
                membership: Some(json!({"entries": verifier.log.borrow().wire()})),
            },
            _ => unreachable!(),
        };
        peer.send(&certificate);
        let abort = peer.next("verifyAbort").await;
        assert!(
            abort["data"]["reason"]
                .as_str()
                .unwrap()
                .contains("host key or trust generation"),
            "{abort}"
        );
        assert_eq!(
            op.done().await.unwrap_err(),
            crate::pair_verify::PAIRED_NOT_VERIFIED
        );
        let pairing = crate::paths::ProfilePaths::in_dir(&rt.profile).pairing;
        assert!(!pairing.membership.exists() && !pairing.host_channel_key.exists());
        assert!(!verified_as(&rt.keys(), "acct-op"), "nothing trusted");
        rt.shutdown().await;
    });
}

/// r9 (§R9.2, `r9-vectors-pairing` "another generation"): an `add_host`
/// naming another generation than `verifyCommit` advertised (tampered or
/// mismatched) is refused; nothing is pinned or trusted.
#[test]
fn an_add_host_for_another_generation_fails_the_verification() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        let verifier = Verifier::keys(&mut peer, "acct-op").await;
        assert_eq!(verifier.advertised, trust_gen(&rt.profile));
        let reveal = peer.next("verifyReveal").await;
        let host_pub: [u8; 32] = atem_client::encoding::b64u_decode(
            reveal["data"]["host_channel_pub"].as_str().unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        verifier.log.borrow_mut().add_host_pub(
            &verifier.device_id,
            verifier.advertised + 1,
            &host_pub,
        );
        let (question, _, _) = op.ask().await;
        op.answer(question, AnswerValue::Yes).await;
        op.printed("Waiting for your Astation device").await;
        peer.send(&verifier.certificate_for(&reveal));
        let abort = peer.next("verifyAbort").await;
        assert!(
            abort["data"]["reason"]
                .as_str()
                .unwrap()
                .contains("host key or trust generation"),
            "{abort}"
        );
        assert_eq!(
            op.done().await.unwrap_err(),
            crate::pair_verify::PAIRED_NOT_VERIFIED
        );
        let pairing = crate::paths::ProfilePaths::in_dir(&rt.profile).pairing;
        assert!(!pairing.membership.exists());
        assert!(!verified_as(&rt.keys(), "acct-op"), "nothing trusted");
        rt.shutdown().await;
    });
}

/// Re-review F4: an unreadable `frozen_genesis` is found before the codes
/// are compared and Touch ID is asked: Atem aborts right after
/// `verifyKeys` with a short reason (no local path), shows the remedy
/// locally, and pins nothing.
#[test]
fn an_unreadable_frozen_genesis_aborts_before_touch_id() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let pairing = crate::paths::ProfilePaths::in_dir(&dir.path().join("profile")).pairing;
        crate::paths::write_test_file(&pairing.frozen_genesis, b"{not json");
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        let _verifier = Verifier::keys(&mut peer, "acct-op").await;
        // The next message is the abort: no reveal, no question.
        let abort = peer.next("verifyAbort").await;
        assert!(
            !peer.seen.iter().any(|m| m["type"] == "verifyReveal"),
            "aborted before the reveal (no codes, no Touch ID)"
        );
        let reason = abort["data"]["reason"].as_str().unwrap();
        assert_eq!(reason, crate::runtime::ops::FROZEN_GENESIS_UNREADABLE);
        assert!(
            reason.chars().count() <= 200 && !reason.contains('/'),
            "{reason}"
        );
        op.printed(
            "remove pairing/frozen_genesis and runtime/journal/frozen_genesis in Atem's config \
             directory (~/.config/atem by default)",
        )
        .await;
        assert_eq!(
            op.done().await.unwrap_err(),
            crate::pair_verify::PAIRED_NOT_VERIFIED
        );
        assert!(!pairing.membership.exists() && !pairing.host_channel_key.exists());
        assert!(!pending(&rt.keys()), "no pending pin");
        rt.shutdown().await;
    });
}

// ── A host verified before device lists were pinned (#128) ──

/// The profile's verification with `ASTATION`, as stored.
fn pin_of(keys: &CredPaths) -> crate::memory::trust::AstationTrust {
    crate::memory::trust::TrustStore::load_from(&keys.trust)
        .unwrap()
        .verified(ASTATION)
        .expect("verified")
        .clone()
}

/// The device keys a verification pinned (public halves).
fn device_keys_of(pin: &crate::memory::trust::AstationTrust) -> [String; 3] {
    [
        pin.device_pub.clone(),
        pin.device_sign_pub.clone(),
        pin.unlock_auth_pub.clone(),
    ]
}

/// A host verified with `ASTATION` (as `acct-op`) before device lists were
/// pinned: a first verification, then its device list's files gone (as a
/// pin taken back leaves them), the runtime that ran it stopped. Its cred
/// agent (unlocked; the first escrow refused, so the plain key file stays)
/// and Astation's side, to verify again.
async fn verified_without_a_list(dir: &Rc<tempfile::TempDir>) -> (Arc<dyn CredAgentApi>, Verifier) {
    let profile = dir.path().join("profile");
    paired(&profile);
    let keys = CredPaths::in_dir(&profile);
    let agent: Arc<dyn CredAgentApi> = Arc::new(test_agent(&keys));
    let (url, mut peer) = Peer::listen().await;
    let rt = Runtime::start(dir.clone(), Some(&url), agent.clone()).await;
    let (mut op, question, certificate, verifier) =
        verify_until_the_question(&rt, &mut peer, "acct-op").await;
    op.answer(question, AnswerValue::Yes).await;
    op.printed("Waiting for your Astation device").await;
    peer.send(&certificate);
    op.done().await.unwrap();
    rt.shutdown().await;
    let _ = std::fs::remove_file(dir.path().join("rt.sock"));
    let pairing = crate::paths::ProfilePaths::in_dir(&profile).pairing;
    crate::session_protocol::membership::pairing::unpin_locked(&pairing);
    // This runtime's journal is its state directory's, not the profile's.
    let _ = std::fs::remove_file(dir.path().join("state/journal/membership_applied"));
    assert!(!crate::session_protocol::membership::has_device_list_files(
        &pairing
    ));
    assert!(verified_as(&keys, "acct-op"));
    (agent, verifier)
}

/// A paired profile's offline decision for the profile at `profile`.
fn pair_start_of(profile: &Path) -> crate::status::PairStart {
    crate::status::pair_start(&crate::profile::Sources::in_dir(profile)).unwrap()
}

/// Owner decision 2026-11-08 (#128): a host verified before device lists
/// were pinned has none, and `atem pair` runs the ceremony again in
/// the next host trust generation, pinning the list the certificate
/// carries. Like every verification since unlock custody's cutover (the
/// custody plan's rows 12 and 13) it draws fresh device keys, with no note
/// or question first. The same Astation's pin is updated (a new safety
/// code) over the fresh keys, the pairing and its session stay, and the
/// Mac is admitted through an r9 channel on the same link once the list is
/// pinned.
#[test]
fn a_verified_host_without_a_device_list_verifies_again_and_pins_one() {
    local(async {
        let dir = Rc::new(short_dir());
        let (agent, verifier) = verified_without_a_list(&dir).await;
        let profile = dir.path().join("profile");
        let keys = CredPaths::in_dir(&profile);
        let before = pin_of(&keys);
        let start = trust_gen(&profile);
        let session = record(&profile).session.unwrap().session_id;
        assert_eq!(
            pair_start_of(&profile),
            crate::status::PairStart::Verify {
                astation_id: ASTATION.into(),
            }
        );
        let (url, mut peer) = Peer::listen().await;
        let rt = Runtime::start(dir.clone(), Some(&url), agent).await;
        let mut frontend = rt.client().await;
        let agent_session = rt.attached_session(&mut frontend).await;

        let mut op = Op::start(rt.client().await, OpKind::Pair, OpOptions::default()).await;
        let verifier = verifier.again(&mut peer).await;
        assert_eq!(verifier.advertised, start + 1, "the next trust generation");
        assert_eq!(trust_gen(&profile), start + 1, "durable first");
        let certificate = verifier.certificate(&mut peer, start + 1).await;
        let (question, _, _) = op.ask().await;
        op.answer(question, AnswerValue::Yes).await;
        op.printed("Waiting for your Astation device").await;
        peer.send(&certificate);
        op.done().await.unwrap();
        assert!(
            !op.printed.iter().any(|l| l.contains("before device lists")),
            "no note: {:?}",
            op.printed
        );

        // The list from the certificate is pinned.
        let pairing = crate::paths::ProfilePaths::in_dir(&profile).pairing;
        assert!(pairing.membership.exists() && pairing.host_channel_key.exists());
        let (state, text, _, _) =
            crate::session_protocol::membership::passive_status(&pairing).unwrap();
        assert_eq!(state, "open");
        let head = verifier.log.borrow().log.head().seq;
        assert_eq!(text, format!("pinned at seq {head}"));
        // The same Astation's pin, updated: a new safety code (the one
        // shown) over fresh device keys.
        let after = pin_of(&keys);
        assert_ne!(after.safety_code, before.safety_code, "a new safety code");
        line_with(&op.printed, &format!("Safety code:  {}", after.safety_code));
        let (old, new) = (device_keys_of(&before), device_keys_of(&after));
        for (old, new) in old.iter().zip(&new) {
            assert_ne!(old, new, "fresh keys");
        }
        assert_eq!(after.data_account, "acct-op");
        assert!(!pending(&keys), "no pending pin");
        // The pairing and its session stay, in the next generation.
        assert_eq!(record(&profile).astation_id, ASTATION);
        assert_eq!(record(&profile).session.unwrap().session_id, session);
        assert_eq!(trust_gen(&profile), start + 1);
        // Verified with a list: nothing more to do, nothing to hint.
        assert!(matches!(
            pair_start_of(&profile),
            crate::status::PairStart::AlreadyPaired(_)
        ));
        let src = crate::profile::Sources::in_dir(&profile);
        let notes = crate::status::gather_with(&src, None).notes;
        assert!(
            !notes.iter().any(|n| n.contains("to pin a device list")),
            "{notes:?}"
        );
        // Pinned: the link stays, r8 is refused as on every host with a
        // list, and the Mac is admitted through a channel on that link and
        // sees the session in the host's new trust generation.
        assert!(
            !peer.drain(Duration::from_millis(300)).await,
            "the link stays"
        );
        let refused = peer.hello().await;
        assert_eq!(refused["op"], "error", "{refused}");
        assert_eq!(refused["code"], "unsupported_version");
        assert_eq!(refused["revision"], 9);
        let log = verifier.log.into_inner();
        let mut viewer = Viewer::open(&mut peer, &log, ATEM_ID, "mac-1").await;
        assert_eq!(viewer.attached.welcome().host_trust_gen, start + 1);
        viewer.list_until(&mut peer, &agent_session.id).await;
        rt.shutdown().await;
    });
}

/// A first verification that fails with device-list files left behind
/// keeps its own last line: `atem pair` again pins over them (the
/// pin removes leftovers first), so no re-pairing is asked for.
#[test]
fn a_failed_first_verification_with_leftovers_keeps_its_last_line() {
    local(async {
        let dir = Rc::new(short_dir());
        paired(&dir.path().join("profile"));
        let (url, mut peer) = Peer::listen().await;
        let keys = CredPaths::in_dir(&dir.path().join("profile"));
        let rt = Runtime::start(dir, Some(&url), Arc::new(test_agent(&keys))).await;
        let (mut op, question, _, _) = verify_until_the_question(&rt, &mut peer, "acct-op").await;
        let pairing = crate::paths::ProfilePaths::in_dir(&rt.profile).pairing;
        crate::paths::write_test_file(&pairing.host_channel_key, b"{}");
        op.answer(question, AnswerValue::No).await;
        peer.next("verifyAbort").await;
        let error = op.done().await.unwrap_err();
        assert_eq!(error, crate::pair_verify::PAIRED_NOT_VERIFIED);
        rt.shutdown().await;
    });
}
