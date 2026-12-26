//! A fake Astation WebSocket peer that authenticates any runtime link, and
//! the profile files of a paired, verified device for it.
#![allow(dead_code)]

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;

/// The Astation id the fake peer announces.
pub const ASTATION: &str = "astation-fixtures";

/// The pairing code the fake relay's `POST /api/pair` hands out.
pub const PAIR_CODE: &str = "PAIRCODE";

pub enum Event {
    /// Connection `n` authenticated.
    Authenticated(u64),
    Message(u64, Value),
}

enum Cmd {
    Send(String),
    /// These, in order, in one write: the host reads them together.
    SendAll(Vec<String>),
    Close,
}

/// How the fake answers Atem's `auth` (its proof).
#[derive(Clone, Debug, Default)]
pub enum AuthReply {
    /// `authenticated` (no session granted).
    #[default]
    Authenticated,
    /// `auth{status: granted}` with a new session to save.
    Grant { session_id: String, token: String },
    /// `auth{status: denied}` with this message.
    Deny(String),
    /// No reply: the `auth` arrives as an `Event::Message`, and the test
    /// answers it when it likes ([`authenticated`]): Astation slow to accept
    /// a re-authentication.
    Withhold,
}

/// The relay base URL (`http://host:port`) of a fake Astation's local URL
/// (`ws://host:port/ws`): the fake takes a host's relay connection too.
pub fn relay_base(url: &str) -> String {
    let base = url.replacen("ws://", "http://", 1);
    base.strip_suffix("/ws").unwrap_or(&base).to_owned()
}

/// Astation's `authenticated`, as the fake answers an accepted `auth`.
pub fn authenticated() -> Value {
    json!({"type": "statusUpdate", "data": {"status": "authenticated", "data": {}}})
}

pub struct FakeAstation {
    pub url: String,
    pub events: mpsc::Receiver<Event>,
    /// How every link answers an `auth` from now on.
    pub auth: Arc<Mutex<AuthReply>>,
    /// The command channel of each connection, by number.
    links: Arc<Mutex<HashMap<u64, tokio::sync::mpsc::UnboundedSender<Cmd>>>>,
    /// The connections that ended (either side).
    ended: LinkSet,
    /// Where the host's Station calls go once a fake Station took them,
    /// and the connections Astation authenticated.
    tap: Tap,
    /// The nonce of each connection's challenge at connect that is the
    /// Station's ([`Reply::Station`]), until the fake Station takes it.
    relay_nonces: RelayNonces,
    /// A relay fake ([`FakeAstation::start_relay`]), not Astation's local
    /// link.
    relay: bool,
    /// While set (a fake Station's `suspend`), every new host connection
    /// of a relay fake gets `host_challenge` and, for its proof,
    /// `host_route_refused` with `service_suspended` and this text, then
    /// the close (the delegated host-work design III.5, B-1).
    suspension: Suspension,
    /// Where an HTTP request for the Station's API (`GET /api/…`, `POST
    /// /api/…`) on Astation's own port goes, byte for byte, once a test
    /// set it ([`FakeAstation::forward_api`]): a fake HTTP Station.
    api: Arc<Mutex<Option<String>>>,
    /// While clear, a new connection waits unanswered
    /// ([`FakeAstation::reachable`]).
    up: Arc<AtomicBool>,
}

/// A relay fake's refusal of every new host connection with
/// `service_suspended` and its text (III.5), while set.
pub type Suspension = Arc<Mutex<Option<String>>>;

/// The host's Station calls (host-work-v1 §11.4: `control_sync`,
/// `control_ack`, `membership_fetch`; §11.5: `mailbox_sync`,
/// `mailbox_done`, `mailbox_put`; unlock custody's `custody_put`, #234;
/// a `host_route` answering the Station's
/// challenge; and `host_features`, the host's announcement after a
/// verified proof, #120 7428460136) once a fake Station took them
/// ([`FakeAstation::station_calls`]): each with its link, as the bytes Atem
/// sent, instead of an `Event::Message`.
type StationTap = Arc<Mutex<Option<mpsc::Sender<(u64, String)>>>>;

/// A set of connection numbers, shared with the links' tasks.
type LinkSet = Arc<Mutex<HashSet<u64>>>;

/// The nonce of a connection's challenge at connect when it is the
/// Station's ([`Reply::Station`]), by connection, for the fake Station to
/// check the host's proof against (tests/support/station.rs).
pub type RelayNonces = Arc<Mutex<HashMap<u64, [u8; 32]>>>;

/// What every link shares with the fake Station: the tap of the host's
/// Station calls, and the connections Astation authenticated.
#[derive(Clone, Default)]
struct Tap {
    calls: StationTap,
    authenticated: LinkSet,
}

/// Sends on a fake's links, as [`FakeAstation::send`] does, without
/// borrowing the fake (a fake Station keeps one), and tells what became of
/// them.
#[derive(Clone)]
pub struct LinkSender {
    links: Arc<Mutex<HashMap<u64, tokio::sync::mpsc::UnboundedSender<Cmd>>>>,
    ended: LinkSet,
    authenticated: LinkSet,
}

impl LinkSender {
    pub fn send(&self, link: u64, text: String) {
        if let Some(tx) = self.links.lock().unwrap().get(&link) {
            let _ = tx.send(Cmd::Send(text));
        }
    }

    /// `texts`, in order, in one write on `link` (one flush): the host
    /// reads them together.
    pub fn send_all(&self, link: u64, texts: Vec<String>) {
        if let Some(tx) = self.links.lock().unwrap().get(&link) {
            let _ = tx.send(Cmd::SendAll(texts));
        }
    }

    /// The newest link the fake took (connection numbers only grow).
    pub fn latest(&self) -> Option<u64> {
        self.links.lock().unwrap().keys().max().copied()
    }

    /// Closes `link` (as [`FakeAstation::close`]).
    pub fn close(&self, link: u64) {
        if let Some(tx) = self.links.lock().unwrap().remove(&link) {
            let _ = tx.send(Cmd::Close);
        }
    }

    /// Whether connection `link` ended (either side closed it, or the fake
    /// did).
    pub fn ended(&self, link: u64) -> bool {
        self.ended.lock().unwrap().contains(&link)
    }

    /// Whether Astation authenticated connection `link` (an `auth` the fake
    /// answered accepted).
    pub fn authenticated(&self, link: u64) -> bool {
        self.authenticated.lock().unwrap().contains(&link)
    }
}

/// Whether a connection begins an HTTP request for `/api/…` (peeked, so a
/// WebSocket handshake reads on as before).
async fn api_request(stream: &tokio::net::TcpStream) -> bool {
    let mut head = [0u8; 10];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let n = stream.peek(&mut head).await.unwrap_or(0);
        let seen = &head[..n];
        if seen.starts_with(b"GET /api/") || seen.starts_with(b"POST /api/") {
            return true;
        }
        let prefix = |p: &[u8]| p.len() >= seen.len() && p[..seen.len()] == *seen && n < p.len();
        if n == 0 || !(prefix(b"GET /api/") || prefix(b"POST /api/")) {
            return false;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

impl FakeAstation {
    /// Sends every HTTP request for the Station's API (`/api/…`) that
    /// reaches Astation's port to the fake HTTP server at `base`
    /// (`http://127.0.0.1:<port>`): a host's relay base and its Station's
    /// HTTP origin are one, as on station-dev.
    pub fn forward_api(&self, base: &str) {
        *self.api.lock().unwrap() = Some(base.trim_start_matches("http://").to_string());
    }

    /// Whether this fake can be reached from now on: while it can't, a new
    /// connection gets no answer (a host whose network isn't up). Not a
    /// relay fake ([`FakeAstation::start_relay`]).
    pub fn reachable(&self, up: bool) {
        self.up.store(up, Ordering::SeqCst);
    }

    /// Astation's local link (`ASTATION_WS`, [`FakeAstation::url`]); also
    /// reached as a relay with no challenge ([`FakeAstation::relay_base`]).
    pub fn start() -> Self {
        Self::start_inner(false)
    }

    /// Astation as a paired host meets it (the owner's decision of
    /// 2026-12-20: a paired host connects only through the relay, the
    /// local link pairs): its local link (`ASTATION_WS`,
    /// [`FakeAstation::url`]) for `atem pair`, and the relay identity room
    /// (`ASTATION_RELAY_URL`, [`FakeAstation::relay_base`]) with Astation
    /// in it: a host connection there (`/ws?role=atem&code=…`) gets the
    /// Station's `host_challenge` for its `code` at connect, its nonce
    /// handed to the fake Station (as [`Reply::Station`] does; the fake
    /// Station's `require_relay_proof` checks the proof), then Astation's
    /// `auth_required` at once.
    pub fn start_with_relay() -> Self {
        Self::start_inner(true)
    }

    fn start_inner(relay_rooms: bool) -> Self {
        let (url_tx, url_rx) = mpsc::channel();
        let (events_tx, events) = mpsc::channel();
        let links: Arc<Mutex<HashMap<u64, tokio::sync::mpsc::UnboundedSender<Cmd>>>> =
            Arc::default();
        let shared = links.clone();
        let auth: Arc<Mutex<AuthReply>> = Arc::default();
        let answers = auth.clone();
        let tap = Tap::default();
        let shared_tap = tap.clone();
        let ended: LinkSet = Arc::default();
        let shared_ended = ended.clone();
        let relay_nonces = RelayNonces::default();
        let rooms = relay_rooms.then(|| relay_nonces.clone());
        let api: Arc<Mutex<Option<String>>> = Arc::default();
        let forward = api.clone();
        let up = Arc::new(AtomicBool::new(true));
        let reachable = up.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                url_tx
                    .send(format!("ws://{}/ws", listener.local_addr().unwrap()))
                    .unwrap();
                let mut next = 0u64;
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    while !reachable.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    // The Station's API over HTTP, when a test set where.
                    let to = forward.lock().unwrap().clone();
                    if let Some(to) = to
                        && api_request(&stream).await
                    {
                        tokio::spawn(async move {
                            if let Ok(mut out) = tokio::net::TcpStream::connect(&to).await {
                                let mut stream = stream;
                                let _ = tokio::io::copy_bidirectional(&mut stream, &mut out).await;
                            }
                        });
                        continue;
                    }
                    next += 1;
                    let n = next;
                    let events = events_tx.clone();
                    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
                    shared.lock().unwrap().insert(n, cmd_tx);
                    let link = link(
                        n,
                        stream,
                        events,
                        cmd_rx,
                        (answers.clone(), shared_tap.clone()),
                        rooms.clone(),
                    );
                    let ended = shared_ended.clone();
                    tokio::spawn(async move {
                        link.await;
                        ended.lock().unwrap().insert(n);
                    });
                }
            });
        });
        let url = url_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        Self {
            url,
            events,
            auth,
            links,
            ended,
            tap,
            relay_nonces,
            relay: false,
            suspension: Suspension::default(),
            api,
            up,
        }
    }

    /// A relay fake ([`FakeAstation::start_relay`]).
    pub fn is_relay(&self) -> bool {
        self.relay
    }

    /// The relay base URL that reaches this fake (`ASTATION_RELAY_URL`): a
    /// paired host connects only through the relay (the owner's decision of
    /// 2026-12-20), so a test's paired host reaches Astation's fake there,
    /// and the local link (`ASTATION_WS`, [`FakeAstation::url`]) only pairs.
    pub fn relay_base(&self) -> String {
        if self.relay {
            return self.url.clone();
        }
        relay_base(&self.url)
    }

    /// The relay's suspension of new host connections (III.5's B-1), which
    /// a fake Station sets and clears.
    pub fn suspension(&self) -> Suspension {
        self.suspension.clone()
    }

    pub fn send(&self, link: u64, text: String) {
        self.sender().send(link, text);
    }

    /// A sender on this fake's links.
    pub fn sender(&self) -> LinkSender {
        LinkSender {
            links: self.links.clone(),
            ended: self.ended.clone(),
            authenticated: self.tap.authenticated.clone(),
        }
    }

    /// The nonces of the relay's challenges at connect that are the
    /// Station's ([`Reply::Station`]), which a fake Station takes.
    pub fn relay_nonces(&self) -> RelayNonces {
        self.relay_nonces.clone()
    }

    /// From now on the host's Station calls on every link of this fake go
    /// to the returned receiver, each with its link and as the bytes Atem
    /// sent, and no longer arrive as `Event::Message` (a fake Station reads
    /// them: tests/support/station.rs). One taker: a later call takes them
    /// over. Once the receiver is dropped they arrive as events again.
    pub fn station_calls(&self) -> mpsc::Receiver<(u64, String)> {
        let (tx, rx) = mpsc::channel();
        *self.tap.calls.lock().unwrap() = Some(tx);
        rx
    }

    pub fn close(&self, link: u64) {
        if let Some(tx) = self.links.lock().unwrap().remove(&link) {
            let _ = tx.send(Cmd::Close);
        }
    }
}

/// One link: authenticates the runtime (any proof), then relays.
async fn link(
    n: u64,
    stream: tokio::net::TcpStream,
    events: mpsc::Sender<Event>,
    commands: tokio::sync::mpsc::UnboundedReceiver<Cmd>,
    (auth, tap): (Arc<Mutex<AuthReply>>, Tap),
    rooms: Option<RelayNonces>,
) {
    let mut query = String::new();
    // tungstenite's own callback signature (its error a whole response).
    #[allow(clippy::result_large_err)]
    let callback = |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
                    response| {
        query = request.uri().query().unwrap_or_default().to_owned();
        Ok(response)
    };
    let Ok(mut socket) = tokio_tungstenite::accept_hdr_async(stream, callback).await else {
        return;
    };
    let query: Vec<(String, String)> = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_owned(), urlencoding::decode(v).unwrap().into_owned()))
        .collect();
    let room_link = query.iter().any(|(k, v)| k == "role" && v == "atem");
    // The relay identity room ([`FakeAstation::start_with_relay`]): the
    // Station's challenge at connect, then Astation's `auth_required`.
    if let Some(nonces) = rooms.filter(|_| room_link) {
        let room = query
            .iter()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        QUERIES.lock().unwrap().push(query);
        let challenge = atem_client::host_route::HostChallenge::new(&room);
        nonces.lock().unwrap().insert(n, challenge.nonce);
        for message in [challenge.to_json(), auth_required("relay")] {
            if socket
                .send(Message::Text(message.to_string()))
                .await
                .is_err()
            {
                return;
            }
        }
        serve(n, socket, events, commands, auth, tap).await;
        return;
    }
    if socket
        .send(Message::Text(auth_required("lan").to_string()))
        .await
        .is_err()
    {
        return;
    }
    serve(n, socket, events, commands, auth, tap).await;
}

/// Astation's `auth_required` for a link over `transport`.
pub fn auth_required(transport: &str) -> Value {
    json!({"type": "statusUpdate", "data": {"status": "auth_required",
        "data": {"astation_id": ASTATION, "challenge": "b".repeat(64),
                 "transport": transport, "protocol": "2"}}})
}

/// The rest of a link: Atem's messages as events (an `auth` answered
/// `authenticated`), the test's commands sent.
async fn serve(
    n: u64,
    socket: tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    events: mpsc::Sender<Event>,
    commands: tokio::sync::mpsc::UnboundedReceiver<Cmd>,
    auth: Arc<Mutex<AuthReply>>,
    tap: Tap,
) {
    serve_reporting(n, socket, events, commands, (auth, tap), None).await;
}

/// The connection's proof to report as the relay's, once it comes
/// ([`Reply::Station`]).
struct ProofReport {
    relay: mpsc::Sender<RelayEvent>,
    query: Vec<(String, String)>,
    room: String,
    nonce: [u8; 32],
}

/// [`serve`], the first `host_route` Atem sends reported as `report` says
/// (as well as handed to the fake Station).
async fn serve_reporting(
    n: u64,
    mut socket: tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    events: mpsc::Sender<Event>,
    mut commands: tokio::sync::mpsc::UnboundedReceiver<Cmd>,
    (auth, tap): (Arc<Mutex<AuthReply>>, Tap),
    mut report: Option<ProofReport>,
) {
    loop {
        tokio::select! {
            frame = socket.next() => {
                let Some(Ok(frame)) = frame else { return };
                let Message::Text(text) = frame else { continue };
                match serde_json::from_str::<Value>(&text) {
                    Ok(value) if is_auth(&value) => {
                        if !answer_auth(n, &mut socket, &events, (&auth, &tap), value).await {
                            return;
                        }
                    }
                    value => {
                        if let Ok(proof) = &value
                            && proof["type"] == "relay"
                            && proof["op"] == "host_route"
                            && let Some(report) = report.take()
                        {
                            let _ = report.relay.send(RelayEvent::Proof {
                                link: n,
                                query: report.query,
                                nonce: report.nonce,
                                room: report.room,
                                message: text.to_string(),
                            });
                        }
                        deliver(n, &text, value.ok(), &events, &tap.calls)
                    }
                }
            }
            command = commands.recv() => match command {
                Some(Cmd::Send(text)) => {
                    if socket.send(Message::Text(text)).await.is_err() {
                        return;
                    }
                }
                Some(Cmd::SendAll(texts)) => {
                    for text in texts {
                        if socket.feed(Message::Text(text)).await.is_err() {
                            return;
                        }
                    }
                    if socket.flush().await.is_err() {
                        return;
                    }
                }
                Some(Cmd::Close) | None => {
                    let _ = socket.close(None).await;
                    return;
                }
            },
        }
    }
}

fn is_auth(value: &Value) -> bool {
    value["type"] == "statusUpdate" && value["data"]["status"] == "auth"
}

/// One of Atem's text messages on link `n` (`text` as sent, `value` it
/// parsed as JSON, if it did), not an `auth`: a Station call to the fake
/// Station's tap when one took them; any other JSON, or with no tap, an
/// `Event::Message`; any other text is dropped.
fn deliver(
    n: u64,
    text: &str,
    value: Option<Value>,
    events: &mpsc::Sender<Event>,
    tap: &StationTap,
) {
    use atem_client::control::relay::op;
    use atem_client::host_features::OP_HOST_FEATURES;
    use atem_client::host_mail::mailbox::op as mailbox;
    // The host's calls to its Station: §11.4's, host senders' mailbox
    // calls (host-work-v1 §11.5) and unlock custody's puts (#234).
    const CALLS: [&str; 7] = [
        op::CONTROL_SYNC,
        op::CONTROL_ACK,
        op::MEMBERSHIP_FETCH,
        mailbox::MAILBOX_SYNC,
        mailbox::MAILBOX_DONE,
        mailbox::MAILBOX_PUT,
        op::CUSTODY_PUT,
    ];
    let call = match &value {
        // A `host_route` past the relay's own challenge too: the proof a
        // Station's challenge got through Astation's local proxy (design
        // I.5.8), for the fake Station to verify; and `host_features`, the
        // host's announcement after a verified proof (#120 7428460136),
        // for the fake Station to take or ignore.
        Some(value) => {
            value["type"] == "relay"
                && value["op"].as_str().is_some_and(|op| {
                    CALLS.contains(&op) || op == "host_route" || op == OP_HOST_FEATURES
                })
        }
        // Not JSON, but naming a call: its bytes reach the fake Station
        // (whose strict reader refuses them), for the goldens.
        None => CALLS.iter().any(|op| text.contains(&format!("\"{op}\""))),
    };
    if call {
        let mut slot = tap.lock().unwrap();
        if let Some(calls) = slot.as_ref() {
            if calls.send((n, text.to_owned())).is_ok() {
                return;
            }
            // The fake Station is gone: events again.
            *slot = None;
        }
    }
    if let Some(value) = value {
        let _ = events.send(Event::Message(n, value));
    }
}

/// Every relay host connection's query (`code`, `atem_id`, …) in this test
/// process.
pub static QUERIES: Mutex<Vec<Vec<(String, String)>>> = Mutex::new(Vec::new());

/// Every `auth` data any fake received in this test process (tests check
/// fields of their own attempt, e.g. `pairing_attempt_id`).
pub static AUTHS: Mutex<Vec<Value>> = Mutex::new(Vec::new());

/// Answers Atem's `auth` (`value`) as `auth` says: `Event::Authenticated`
/// when accepted (the connection marked authenticated in `tap` first),
/// else the `auth` as a message. `false`: the socket failed.
async fn answer_auth(
    n: u64,
    socket: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    events: &mpsc::Sender<Event>,
    (auth, tap): (&Arc<Mutex<AuthReply>>, &Tap),
    value: Value,
) -> bool {
    AUTHS.lock().unwrap().push(value["data"]["data"].clone());
    let answer = auth.lock().unwrap().clone();
    let (reply, accepted) = match answer {
        AuthReply::Authenticated => (authenticated(), true),
        AuthReply::Grant { session_id, token } => (
            json!({"type": "statusUpdate", "data": {"status": "auth", "data": {"status": "granted",
                "session_id": session_id, "token": token}}}),
            true,
        ),
        AuthReply::Deny(message) => (
            json!({"type": "statusUpdate", "data": {"status": "auth", "data": {"status": "denied",
                "message": message}}}),
            false,
        ),
        AuthReply::Withhold => {
            let _ = events.send(Event::Message(n, value));
            return true;
        }
    };
    if accepted {
        tap.authenticated.lock().unwrap().insert(n);
    }
    if socket.send(Message::Text(reply.to_string())).await.is_err() {
        return false;
    }
    let _ = events.send(if accepted {
        Event::Authenticated(n)
    } else {
        Event::Message(n, value)
    });
    true
}

/// Writes `config` (an atem config dir) as paired with `ASTATION` in
/// `trust_gen` and verified as `account` / `device`, with a saved session.
pub fn write_verified_pairing(config: &Path, account: &str, device: &str, trust_gen: u64) {
    super::profile::write_pairing(config, ASTATION, trust_gen);
    write_verified_trust(config, account, device);
}

/// Writes `config`'s trust state as verified with `ASTATION` as `account` /
/// `device` (the pairing left as it is): what a verification's
/// `deviceVerified` leaves there, for the fields the runtime reads.
pub fn write_verified_trust(config: &Path, account: &str, device: &str) {
    let entry = json!({
        "device_id": device, "data_account": account, "sign_gen": 1,
        "astation_sign_pub": "", "astation_enc_pub": "", "recovery_sign_pub": "",
        "device_pub": "", "device_sign_pub": "", "unlock_auth_pub": "",
        "safety_code": "",
    });
    std::fs::create_dir_all(super::profile::CredPaths::in_dir(config).dir).unwrap();
    std::fs::write(
        super::profile::CredPaths::in_dir(config).trust,
        json!({"version": 1, "astations": {ASTATION: entry}}).to_string(),
    )
    .unwrap();
}

/// Writes `config`'s trust state with no Astation verified (the pairing
/// left as it is): `atem pair` then runs its ceremony.
pub fn write_unverified_trust(config: &Path) {
    std::fs::create_dir_all(super::profile::CredPaths::in_dir(config).dir).unwrap();
    std::fs::write(
        super::profile::CredPaths::in_dir(config).trust,
        json!({"version": 1, "astations": {}}).to_string(),
    )
    .unwrap();
}

/// The account key the binary tests' accounts have once their encryption is
/// on (K rotation v2).
pub const KEY_KID: &str = "0a1b2c3d";

/// K rotation v2: what counts for the account's key in the profile
/// `config`, whose pinned device list is `log`'s (`r9::write_pin`). `"on"`
/// makes [`KEY_KID`] the current kid (a `k_backup` the Mac signs, committed
/// with the list when it isn't yet) and applies the Mac's signed `on` state
/// to the host's key book in cred/state.json, as the cred agent keeps it
/// (`KeyBook::offer_state` at the pinned head); `"off"` removes the book
/// (no state counts). Vault context needs `on`. Call it while no runtime
/// commits the list.
pub fn write_encryption_mode(config: &Path, log: &mut super::r9log::TestLog, mode: &str) {
    use super::r9log::{MAC, auth};
    use atem_client::account_key::{
        KeyBook, KeyMode, KeySigned, Outcome, current_kid, key_state_request, sign_key_statement,
    };
    let path = super::profile::CredPaths::in_dir(config).trust;
    let mut trust: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    match mode {
        "off" => {
            trust.as_object_mut().unwrap().remove("keys");
        }
        "on" => {
            if current_kid(&log.log) != Some(KEY_KID) {
                log.k_backup(&[KEY_KID]);
                super::r9::commit_list(config, log);
            }
            let request = key_state_request(&log.log, MAC, KeyMode::On, KEY_KID).unwrap();
            let KeySigned::State(signed) =
                sign_key_statement(&log.keys, &auth(MAC), &request).unwrap()
            else {
                panic!("a state")
            };
            let mut book = KeyBook::new(log.log.account_id());
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            assert_eq!(book.offer_state(&log.log, &signed, now), Outcome::Applied);
            trust["keys"] = book.to_json();
        }
        other => panic!("K rotation v2 has no {other} state a test writes"),
    }
    let temp = path.with_extension("json.tmp");
    std::fs::write(&temp, trust.to_string()).unwrap();
    std::fs::rename(temp, path).unwrap();
}

/// Astation's side of a device verification ceremony (session-v1 §R9.2
/// "Pairing", host-work-v1 §11.5), signed as Astation signs it: its keys
/// (`verifyKeys`, naming the account and its device list's genesis), its
/// checks of the reveal (the host's encryption key and `enc_sig` among
/// them), the device list grown with the host's `add_host` and, under the
/// same confirmation, the `host_enc_key` of the revealed key at the next
/// `seq` (`key_entry`), and the signed
/// `deviceVerified` (the account has no key: no state, no grants).
pub struct Ceremony {
    pub account: String,
    /// The account's device list: the Mac's genesis, whose manager key is
    /// Astation's ceremony identity.
    pub log: super::r9log::TestLog,
    /// The account `verifyKeys` names when it isn't `account` (a mismatch
    /// Atem must refuse at `deviceVerified`); the reveal is checked for it.
    pub keys_account: Option<String>,
    mac_secret: [u8; 32],
    nonce_s: [u8; 32],
    commit: Option<Value>,
    /// Who signs the host's `add_host` and `host_enc_key`: the Mac, or a
    /// Recovery Kit manager (`Ceremony::recovering`).
    signer: String,
}

impl Ceremony {
    pub fn new(account: &str) -> Self {
        let mac_secret = super::r9log::secret("ceremony astation");
        Ceremony {
            account: account.into(),
            log: super::r9log::TestLog::genesis(account, &mac_secret),
            keys_account: None,
            mac_secret,
            nonce_s: [7; 32],
            commit: None,
            signer: super::r9log::MAC.into(),
        }
    }

    /// An account recovering with its Recovery Kit after every manager was
    /// lost (#234 item 2): the genesis Mac lost, Astation restored as
    /// `kit_device` by a `recovery_add` (its key the ceremony's identity),
    /// which signs this host's `add_host` and `host_enc_key` once its own
    /// 24 h passed; a host first sees the recovery at its pairing.
    pub fn recovering(account: &str, kit_device: &str) -> Self {
        let mac_secret = super::r9log::secret("ceremony astation");
        let mut log = super::r9log::TestLog::genesis(account, &super::r9log::secret("lost mac"));
        log.recovery_add_keyed(kit_device, &mac_secret);
        Ceremony {
            account: account.into(),
            log,
            keys_account: None,
            mac_secret,
            nonce_s: [7; 32],
            commit: None,
            signer: kit_device.into(),
        }
    }

    /// The `verifyKeys` message answering `commit` (a `verifyCommit`'s
    /// `data`), kept for the reveal's checks.
    pub fn verify_keys(&mut self, commit: &Value) -> Value {
        use base64::Engine;
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let sign_pub = p256::ecdsa::SigningKey::from_bytes((&self.mac_secret).into())
            .unwrap()
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        self.commit = Some(commit.clone());
        json!({"type": "verifyKeys", "data": {
            "sign_pub": b64(&sign_pub), "enc_pub": b64(&[5; 32]),
            "recovery_sign_pub": b64(&[6; 32]), "nonce": b64(&self.nonce_s),
            "genesis_hash": self.log.genesis_hash().to_hex(),
            "account_id": self.keys_account()}})
    }

    /// The account `verifyKeys` names.
    fn keys_account(&self) -> &str {
        self.keys_account.as_deref().unwrap_or(&self.account)
    }

    /// Checks `reveal` (a `verifyReveal`'s `data`) as Astation does, then
    /// appends the host's `add_host` and, with `key_entry`, its
    /// `host_enc_key` of the revealed key; the signed `deviceVerified`
    /// message, and the revealed key's public half. `Err`: why Astation
    /// would refuse the reveal (`verifyAbort`).
    pub fn device_verified(
        &mut self,
        reveal: &Value,
        key_entry: bool,
    ) -> Result<(Value, [u8; 32]), String> {
        use atem_client::encoding::{enc, u64_field};
        use base64::Engine;
        let commit = self.commit.clone().ok_or("no verifyCommit")?;
        let host_id = commit["device_id"].as_str().ok_or("device_id")?.to_owned();
        let host_trust_gen = commit["host_trust_gen"].as_u64().ok_or("host_trust_gen")?;
        let (enc_pub, enc_sig) = super::r9log::reveal_host_enc_key(
            reveal,
            self.keys_account(),
            &self.log.genesis_hash(),
            &host_id,
            host_trust_gen,
        )?;
        let key32 = |name: &str| -> Result<[u8; 32], String> {
            let text = reveal[name].as_str().ok_or(name.to_string())?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(text)
                .map_err(|e| e.to_string())?;
            bytes.try_into().map_err(|_| format!("{name} length"))
        };
        let host = super::r9log::revealed_host(reveal, &host_id, host_trust_gen)?;
        let commitment: [u8; 32] = base64::engine::general_purpose::STANDARD
            .decode(commit["commitment"].as_str().ok_or("commitment")?)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "commitment length")?;
        // One confirmation: the add_host, then the host's key right after.
        self.log.add_host_as(&self.signer, host);
        if key_entry {
            self.log.host_enc_key_entry_by(
                &self.signer,
                &host_id,
                host_trust_gen,
                &enc_pub,
                &enc_sig,
            );
        }
        let transcript: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(enc(&[
            b"atem-verify-transcript-v1",
            &commitment,
            &key32("nonce")?,
            &self.nonce_s,
        ]))
        .into();
        let certificate = enc(&[
            b"atem-device-verified-v1",
            self.account.as_bytes(),
            &u64_field(1),
            host_id.as_bytes(),
            &key32("device_pub")?,
            &key32("device_sign_pub")?,
            &key32("unlock_auth_pub")?,
            &transcript,
            &u64_field(1),
        ]);
        // K rotation v2: the account has no key yet, so no state.
        Ok((
            json!({"type": "deviceVerified", "data": {
                "device_verified": self.sign(&certificate),
                "grants": [],
                "membership": {"entries": self.log.wire()}}}),
            enc_pub,
        ))
    }

    /// A statement signed by Astation's ceremony identity (P-256, low S).
    fn sign(&self, statement: &[u8]) -> Value {
        use base64::Engine;
        use p256::ecdsa::signature::Signer;
        let key = p256::ecdsa::SigningKey::from_bytes((&self.mac_secret).into()).unwrap();
        let signature: p256::ecdsa::Signature = key.sign(statement);
        let signature = signature.normalize_s().unwrap_or(signature);
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        json!({"statement": b64(statement), "signature": b64(&signature.to_bytes())})
    }
}

/// How the fake relay answers a host connection's route proof (§R9.7b).
#[derive(Clone, Debug)]
pub enum Reply {
    /// `host_route_ok` for this host and head after the proof.
    Ok { host_id: String, head: Value },
    /// `host_route_ok` before any challenge, then the challenge and no
    /// reply to the proof.
    Unsolicited { host_id: String, head: Value },
    /// `host_route_refused` with this code, then the relay closes.
    Refused(&'static str),
    /// `host_route_refused` before the challenge (not for any proof), then
    /// the challenge and `host_route_ok` for the proof.
    RefusedFirst { host_id: String, head: Value },
    /// No reply to the proof.
    Nothing,
    /// `host_route_ok`, then the relay closes the connection at once.
    OkThenClose { host_id: String, head: Value },
    /// The WebSocket upgrade answered HTTP 503 (a replica draining), no
    /// link: reported as [`RelayEvent::Closed`].
    Unavailable,
    /// The room's owner is in the room: `host_challenge`, then Astation's
    /// `auth_required` at once; once both the proof and Atem's `auth`
    /// arrived (Atem waiting for Astation's reply), `host_route_refused`
    /// with this code, and the relay closes. Astation never answers.
    AstationFirstRefused(&'static str),
    /// No verdict and no proof expected: after the challenge the link
    /// carries what the test sends (a pairing-code room's link, which
    /// answers no challenge, gets the pairing introduction from the test).
    Serve,
    /// `host_route_refused` with `service_suspended` and this text after
    /// the proof, then the relay closes (the delegated host-work design
    /// III.5, B-1): every connection's while [`FakeAstation::suspension`]
    /// is set.
    Suspended(String),
    /// The room's owner is in the room (carrier A): `host_challenge`, then
    /// Astation's `auth_required` at once (before any verdict). Atem's
    /// `auth` is answered as `auth` says. `ok`: once both the proof and the
    /// `auth` arrived, `host_route_ok` is sent before Astation's reply, or
    /// after it with `reply_first`. `None`: no verdict (a proof is still
    /// reported); Astation's reply as soon as the `auth` arrives.
    AstationFirst {
        ok: Option<(String, Value)>,
        reply_first: bool,
    },
    /// The challenge at connect is the Station's: its nonce handed to the
    /// fake Station ([`FakeAstation::relay_nonces`]), and the proof (still
    /// reported as [`RelayEvent::Proof`]) handed to it with the host's
    /// other calls, the verdict the fake Station's once it serves the link
    /// (tests/support/station.rs, `require_relay_proof`): the relay sends
    /// none of its own. `astation`: Astation is in the room (its
    /// `auth_required` at once after the challenge, Atem's `auth` answered
    /// as `auth` says); else none, the link routed on the Station's
    /// verdict.
    Station { astation: bool },
}

/// What the fake relay saw of one host connection.
#[derive(Debug)]
pub enum RelayEvent {
    /// The proof Atem sent for this connection's challenge.
    Proof {
        link: u64,
        query: Vec<(String, String)>,
        nonce: [u8; 32],
        room: String,
        message: String,
    },
    /// The connection ended (either side).
    Closed(u64),
}

impl FakeAstation {
    /// A relay with no Astation behind it: every host connection
    /// (`/ws?role=atem&code=…&atem_id=…`) gets `host_challenge` for its
    /// `code` first and `plan(n)`'s reply to the proof; the link then
    /// carries what the test sends (an `auth_required` from Astation
    /// included: an `auth` is answered `authenticated`).
    pub fn start_relay(
        plan: impl Fn(u64) -> Reply + Send + Sync + 'static,
    ) -> (Self, mpsc::Receiver<RelayEvent>) {
        let (url_tx, url_rx) = mpsc::channel();
        let (events_tx, events) = mpsc::channel();
        let (relay_tx, relay) = mpsc::channel();
        let links: Arc<Mutex<HashMap<u64, tokio::sync::mpsc::UnboundedSender<Cmd>>>> =
            Arc::default();
        let shared = links.clone();
        let auth: Arc<Mutex<AuthReply>> = Arc::default();
        let answers = auth.clone();
        let tap = Tap::default();
        let shared_tap = tap.clone();
        let ended: LinkSet = Arc::default();
        let shared_ended = ended.clone();
        let relay_nonces = RelayNonces::default();
        let nonces = relay_nonces.clone();
        let plan = Arc::new(plan);
        let suspension = Suspension::default();
        let suspended = suspension.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                url_tx
                    .send(format!("http://{}", listener.local_addr().unwrap()))
                    .unwrap();
                let mut next = 0u64;
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    // `atem pair`'s registration: no host connection.
                    let mut head = [0u8; 5];
                    if matches!(stream.peek(&mut head).await, Ok(5)) && &head == b"POST " {
                        tokio::spawn(pair_registration(stream));
                        continue;
                    }
                    next += 1;
                    let n = next;
                    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
                    shared.lock().unwrap().insert(n, cmd_tx);
                    // A suspended account's host gets the Station's refusal
                    // of its proof, whatever the plan (III.5).
                    let reply = match suspended.lock().unwrap().clone() {
                        Some(text) => Reply::Suspended(text),
                        None => plan(n),
                    };
                    let link = relay_link(
                        n,
                        stream,
                        reply,
                        events_tx.clone(),
                        relay_tx.clone(),
                        cmd_rx,
                        (answers.clone(), shared_tap.clone(), nonces.clone()),
                    );
                    let ended = shared_ended.clone();
                    tokio::spawn(async move {
                        link.await;
                        ended.lock().unwrap().insert(n);
                    });
                }
            });
        });
        let url = url_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        (
            Self {
                url,
                events,
                auth,
                links,
                ended,
                tap,
                relay_nonces,
                relay: true,
                suspension,
                api: Arc::default(),
                up: Arc::new(AtomicBool::new(true)),
            },
            relay,
        )
    }
}

/// `POST /api/pair`: `{"code": PAIR_CODE}` (the request is read to its
/// end, headers and `Content-Length` body).
async fn pair_registration(mut stream: tokio::net::TcpStream) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut request = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let Ok(n) = stream.read(&mut buf).await else {
            return;
        };
        if n == 0 {
            return;
        }
        request.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&request);
        if let Some(end) = text.find("\r\n\r\n") {
            let length = text[..end]
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            if request.len() >= end + 4 + length {
                break;
            }
        }
    }
    let body = json!({"code": PAIR_CODE}).to_string();
    let response = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn ok_message(host_id: &str, head: &Value) -> String {
    json!({"type": "relay", "op": "host_route_ok", "v": 1, "host_id": host_id, "head": head})
        .to_string()
}

// The handshake callback's `Err` is tungstenite's own response type.
#[allow(clippy::result_large_err)]
async fn relay_link(
    n: u64,
    stream: tokio::net::TcpStream,
    reply: Reply,
    events: mpsc::Sender<Event>,
    relay: mpsc::Sender<RelayEvent>,
    commands: tokio::sync::mpsc::UnboundedReceiver<Cmd>,
    (auth, tap, nonces): (Arc<Mutex<AuthReply>>, Tap, RelayNonces),
) {
    let mut query = String::new();
    let unavailable = matches!(reply, Reply::Unavailable);
    let callback = |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
                    response| {
        query = request.uri().query().unwrap_or_default().to_owned();
        if unavailable {
            return Err(tokio_tungstenite::tungstenite::http::Response::builder()
                .status(503)
                .body(None)
                .unwrap());
        }
        Ok(response)
    };
    let Ok(mut socket) = tokio_tungstenite::accept_hdr_async(stream, callback).await else {
        if unavailable {
            let _ = relay.send(RelayEvent::Closed(n));
        }
        return;
    };
    let query: Vec<(String, String)> = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_owned(), urlencoding::decode(v).unwrap().into_owned()))
        .collect();
    let room = query
        .iter()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    QUERIES.lock().unwrap().push(query.clone());
    if let Reply::Unsolicited { host_id, head } = &reply {
        let _ = socket.send(Message::Text(ok_message(host_id, head))).await;
    }
    if let Reply::RefusedFirst { .. } = &reply {
        let refused =
            json!({"type": "relay", "op": "host_route_refused", "v": 1, "code": "unknown_host"});
        let _ = socket.send(Message::Text(refused.to_string())).await;
    }
    let challenge = atem_client::host_route::HostChallenge::new(&room);
    // The Station's challenge: its nonce for the fake Station before the
    // host can answer it.
    if let Reply::Station { .. } = reply {
        nonces.lock().unwrap().insert(n, challenge.nonce);
    }
    if socket
        .send(Message::Text(challenge.to_json().to_string()))
        .await
        .is_err()
    {
        let _ = relay.send(RelayEvent::Closed(n));
        return;
    }
    if let Reply::Station { astation } = reply {
        if astation
            && socket
                .send(Message::Text(auth_required("relay").to_string()))
                .await
                .is_err()
        {
            let _ = relay.send(RelayEvent::Closed(n));
            return;
        }
        let report = ProofReport {
            relay: relay.clone(),
            query,
            room,
            nonce: challenge.nonce,
        };
        serve_reporting(n, socket, events, commands, (auth, tap), Some(report)).await;
        let _ = relay.send(RelayEvent::Closed(n));
        return;
    }
    if let Reply::Serve = reply {
        serve(n, socket, events, commands, auth, tap).await;
        let _ = relay.send(RelayEvent::Closed(n));
        return;
    }
    if let Reply::AstationFirstRefused(code) = reply {
        let _ = socket
            .send(Message::Text(auth_required("relay").to_string()))
            .await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let (mut proof, mut asked) = (None, false);
        while proof.is_none() || !asked {
            let frame = tokio::time::timeout_at(deadline, socket.next()).await;
            let Ok(Some(Ok(frame))) = frame else { break };
            let Message::Text(text) = frame else { continue };
            match serde_json::from_str::<Value>(&text) {
                Ok(value) if value["op"] == "host_route" => proof = Some(text.to_string()),
                Ok(value) if is_auth(&value) => asked = true,
                _ => {}
            }
        }
        if let Some(message) = proof {
            let _ = relay.send(RelayEvent::Proof {
                link: n,
                query,
                nonce: challenge.nonce,
                room,
                message,
            });
        }
        if asked {
            let refused =
                json!({"type": "relay", "op": "host_route_refused", "v": 1, "code": code});
            let _ = socket.send(Message::Text(refused.to_string())).await;
        }
        let _ = socket.close(None).await;
        let _ = relay.send(RelayEvent::Closed(n));
        return;
    }
    if let Reply::AstationFirst { ok, reply_first } = reply {
        astation_first(
            n,
            socket,
            query,
            room,
            challenge.nonce,
            (ok, reply_first),
            (events, relay, commands, auth, tap),
        )
        .await;
        return;
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let proof = loop {
        let frame = tokio::time::timeout_at(deadline, socket.next()).await;
        let Ok(Some(Ok(frame))) = frame else {
            break None;
        };
        let Message::Text(text) = frame else { continue };
        if text.contains("\"host_route\"") {
            break Some(text);
        }
        let value = serde_json::from_str::<Value>(&text).ok();
        deliver(n, &text, value, &events, &tap.calls);
    };
    let Some(message) = proof else {
        let _ = socket.close(None).await;
        let _ = relay.send(RelayEvent::Closed(n));
        return;
    };
    let _ = relay.send(RelayEvent::Proof {
        link: n,
        query,
        nonce: challenge.nonce,
        room,
        message,
    });
    match reply {
        Reply::Ok { host_id, head } | Reply::RefusedFirst { host_id, head } => {
            if socket
                .send(Message::Text(ok_message(&host_id, &head)))
                .await
                .is_err()
            {
                let _ = relay.send(RelayEvent::Closed(n));
                return;
            }
        }
        Reply::Refused(code) => {
            let refused =
                json!({"type": "relay", "op": "host_route_refused", "v": 1, "code": code});
            let _ = socket.send(Message::Text(refused.to_string())).await;
            let _ = socket.close(None).await;
            let _ = relay.send(RelayEvent::Closed(n));
            return;
        }
        Reply::OkThenClose { host_id, head } => {
            let _ = socket
                .send(Message::Text(ok_message(&host_id, &head)))
                .await;
            let _ = socket.close(None).await;
            let _ = relay.send(RelayEvent::Closed(n));
            return;
        }
        Reply::Suspended(text) => {
            let refused = atem_client::host_route::RelayReply::suspended(&text)
                .expect("a valid text")
                .to_json();
            let _ = socket.send(Message::Text(refused.to_string())).await;
            let _ = socket.close(None).await;
            let _ = relay.send(RelayEvent::Closed(n));
            return;
        }
        Reply::Unsolicited { .. }
        | Reply::Nothing
        | Reply::AstationFirst { .. }
        | Reply::Serve
        | Reply::Station { .. }
        | Reply::Unavailable
        | Reply::AstationFirstRefused(_) => {}
    }
    serve(n, socket, events, commands, auth, tap).await;
    let _ = relay.send(RelayEvent::Closed(n));
}

/// [`Reply::AstationFirst`]: the rest of a host connection whose room's
/// owner challenges it before the relay's verdict.
#[allow(clippy::type_complexity)]
async fn astation_first(
    n: u64,
    mut socket: tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    query: Vec<(String, String)>,
    room: String,
    nonce: [u8; 32],
    (ok, reply_first): (Option<(String, Value)>, bool),
    (events, relay, commands, auth, tap): (
        mpsc::Sender<Event>,
        mpsc::Sender<RelayEvent>,
        tokio::sync::mpsc::UnboundedReceiver<Cmd>,
        Arc<Mutex<AuthReply>>,
        Tap,
    ),
) {
    if socket
        .send(Message::Text(auth_required("relay").to_string()))
        .await
        .is_err()
    {
        let _ = relay.send(RelayEvent::Closed(n));
        return;
    }
    let mut proof = false;
    let mut pending_auth: Option<Value> = None;
    let mut answered = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut query = Some(query);
    while !(answered && (proof || ok.is_none())) {
        let frame = tokio::time::timeout_at(deadline, socket.next()).await;
        let Ok(Some(Ok(frame))) = frame else {
            let _ = socket.close(None).await;
            let _ = relay.send(RelayEvent::Closed(n));
            return;
        };
        let Message::Text(text) = frame else { continue };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            deliver(n, &text, None, &events, &tap.calls);
            continue;
        };
        if value["op"] == "host_route" {
            proof = true;
            let _ = relay.send(RelayEvent::Proof {
                link: n,
                query: query.take().unwrap_or_default(),
                nonce,
                room: room.clone(),
                message: text.to_string(),
            });
        } else if is_auth(&value) {
            pending_auth = Some(value);
        } else {
            deliver(n, &text, Some(value), &events, &tap.calls);
        }
        // Astation answers at once without a verdict to order; else once
        // the proof and the `auth` both arrived, in the planned order.
        let ready = ok.is_none() || proof;
        if ready && let Some(value) = pending_auth.take() {
            let verdict = ok.as_ref().map(|(host_id, head)| ok_message(host_id, head));
            if !reply_first && let Some(verdict) = &verdict {
                let _ = socket.send(Message::Text(verdict.clone())).await;
            }
            if !answer_auth(n, &mut socket, &events, (&auth, &tap), value).await {
                let _ = relay.send(RelayEvent::Closed(n));
                return;
            }
            if reply_first && let Some(verdict) = &verdict {
                let _ = socket.send(Message::Text(verdict.clone())).await;
            }
            answered = true;
        }
    }
    serve(n, socket, events, commands, auth, tap).await;
    let _ = relay.send(RelayEvent::Closed(n));
}
