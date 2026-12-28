use anyhow::{Result, anyhow};
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::sync::mpsc;
use tokio::time::Duration;
use tokio_tungstenite::{connect_async_with_config, tungstenite::Message};

/// Authentication response from Astation
#[derive(Debug, PartialEq)]
pub(crate) enum AuthResponse {
    Authenticated,
    SessionExpired,
    Denied(String),
}

/// How long a relay identity link whose route proof went out waits for the
/// relay's verdict once Astation's authentication failed first (§R9.7b).
const ROUTE_VERDICT_GRACE: Duration = Duration::from_secs(10);

/// What a session Astation grants may do with the pairing record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrantSave {
    /// Nothing is saved (re-authentication over an open socket).
    Never,
    /// Only `atem pair`'s connections: may start the record.
    Pairing,
    /// Background connections: only the existing record of the pairing
    /// this connection captured, bound to that Astation, gets the session;
    /// without one it stays in memory (never creates a record).
    UpdateBound,
}

/// A validated `auth_required` challenge (protocol v2).
struct AuthChallenge {
    astation_id: String,
    challenge: String,
}

impl AuthChallenge {
    fn parse(auth_required: &AstationMessage) -> Result<Self> {
        let AstationMessage::StatusUpdate { data, .. } = auth_required else {
            return Err(anyhow!("Invalid auth_required message"));
        };
        let astation_id = data
            .get("astation_id")
            .ok_or_else(|| anyhow!("auth_required missing astation_id"))?
            .clone();
        if data.get("protocol").map(String::as_str) != Some("2") {
            return Err(anyhow!("Astation authentication protocol v2 is required"));
        }
        let challenge = data
            .get("challenge")
            .filter(|value| {
                value.len() == 64
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
            .ok_or_else(|| anyhow!("Invalid Astation authentication challenge"))?
            .clone();
        if data.get("transport").map(String::as_str) != Some("relay") {
            return Err(anyhow!("Invalid Astation authentication transport"));
        }
        Ok(Self { astation_id, challenge })
    }
}

/// True for Astation's `auth_required` challenge.
pub(crate) fn is_auth_required(message: &AstationMessage) -> bool {
    matches!(message, AstationMessage::StatusUpdate { status, .. } if status == "auth_required")
}

/// Whether `text` is a relay message for Atem (`{"type":"relay",…}`,
/// atem-session-v1.md §R9.9: the relay's `push_ack`), from its `type`;
/// `runtime_link`: this is a link of the runtime's, whose Station link
/// takes the Station's messages.
fn is_relay_message(text: &str, runtime_link: bool) -> bool {
    #[derive(Deserialize)]
    struct Peek {
        #[serde(rename = "type")]
        kind: Option<String>,
    }
    match serde_json::from_str::<Peek>(text) {
        Ok(peek) => peek.kind.is_some_and(|kind| kind == "relay"),
        // One the peek can't read (a duplicate key, a message cut short) is
        // a relay message only on the runtime's link, and only when its
        // top-level names say it is a Station's to this host (a custody
        // answer or a mailbox message among them): it goes to the Station link, whose
        // strict reader answers it as a Station fault (host-work-v1 §11.4,
        // §11.5; Task 33 review m2). Otherwise it is dropped unread.
        Err(_) => {
            runtime_link
                && crate::session_protocol::r9::peek::relay_op(text, |op| {
                    crate::session_protocol::r9::is_station_message(op)
                        || crate::session_protocol::r9::is_custody_message_to_host(op)
                        || crate::session_protocol::r9::is_mailbox_message_to_host(op)
                })
        }
    }
}

/// The link's WebSocket limits: no message (or frame) larger than the
/// §R9.7a envelope bound plus a margin is ever buffered; a larger one
/// ends the link (tungstenite's default would be 64 MiB).
pub(crate) const MAX_LINK_MESSAGE_BYTES: usize =
    crate::session_protocol::r9::envelope::MAX_ENVELOPE_BYTES + (2 << 20);

/// The link's WebSocket configuration (the limits above).
pub(crate) fn link_ws_config() -> tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
    tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
        max_message_size: Some(MAX_LINK_MESSAGE_BYTES),
        max_frame_size: Some(MAX_LINK_MESSAGE_BYTES),
        ..Default::default()
    }
}

/// Resolves once the writer wrote a frame (`Ok`) or couldn't (`Err`).
pub(crate) type DeliveryReceipt = tokio::sync::oneshot::Receiver<Result<(), String>>;

struct OutboundMessage {
    message: AstationMessage,
    delivered: Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum AstationMessage {
    /// Strictly decoded by the selected-Station transport handoff.
    #[serde(skip)]
    StationRoute(String),
    /// A message to send as its raw JSON text, written as is (outbound
    /// only).
    #[serde(skip)]
    SessionWire(String),

    /// An r9 channel envelope (`{"type":"channel",…}`, atem-session-v1.md
    /// §R9.7a) as its raw JSON text: demultiplexed before every other
    /// message on the link, parsed strictly by the runtime's r9 host.
    /// Outbound, the text is written as is.
    #[serde(skip)]
    Channel(String),

    /// An r9 channel envelope over its 2 MiB bound (not kept, not
    /// parsed): its handle, closed `too_large`.
    #[serde(skip)]
    ChannelTooLarge(String),

    /// A relay message for Atem (`{"type":"relay",…}`, §R9.9: `push_ack`)
    /// as its raw JSON text, for the runtime's r9 push; with the route
    /// counts on its socket when the link's reader read it (none on a link
    /// that answers no challenge): the host's Station link judges a `heads`
    /// at its place on the socket (designs/offline-tasks.md §3.7).
    #[serde(skip)]
    Relay(String, Option<crate::session_protocol::r9::route::RouteContact>),
    /// A relay message over 256 KiB (§R9.9, host-work-v1 §11.4), dropped by
    /// the reader before anything else reads it: after the scan every
    /// message gets (a channel envelope?), its length, then a scan of its
    /// `type` that builds no tree. Only its size is
    /// passed on (counted while the link carries r9), never its text. One
    /// over the link's 2 MiB bound never gets here: it is dropped from its
    /// first bytes, and logged.
    #[serde(skip)]
    RelayTooLarge(usize),

    /// The relay verified this link's host route proof (§R9.7b,
    /// `host_route_ok`, checked by the link's reader: this host, a head it
    /// holds): the route is this host's.
    #[serde(skip)]
    HostRouted,

    /// The relay refused this link's host route proof (`host_route_refused`,
    /// the verifier's code); it closes the connection.
    #[serde(skip)]
    HostRouteRefused(String),

    /// The Station refused this link's host route proof, which verified,
    /// with `service_suspended` (the delegated host-work design III.5): its
    /// text, checked by the link's reader. The relay closes the connection.
    #[serde(skip)]
    HostRouteSuspended(String),

    /// The Station's `service_suspended` notice on the open link (the
    /// delegated host-work design III.5,
    /// `atem_client::station_notice::ServiceSuspended`, read strictly by the
    /// link's reader): its text. The Station closes the socket after it.
    #[serde(skip)]
    ServiceSuspended(String),

    #[serde(rename = "terminal")]
    Terminal(crate::terminal_share::Envelope),

    #[serde(rename = "agentChat")]
    AgentChat(crate::chat::wire::ChatEnvelope),

    #[serde(rename = "statusUpdate")]
    StatusUpdate {
        status: String,
        data: std::collections::HashMap<String, String>,
    },

    /// The token-free pairing bootstrap v1 (Astation's
    /// `designs/protocol/pairing-and-service-authorization.md`): Atem sends
    /// `hello{id}` on its pairing connection (the same `id` for every
    /// retransmission of one attempt); Astation answers
    /// `introduction{id, astation_id}` or `error{id, code}`. It carries no
    /// account, token, credential or key: `astation_id` is only a routing
    /// hint, and trust comes from the authenticated identity connection and
    /// the device verification after it.
    /// Outbound only through serde: a received `pairing` frame is read by
    /// `pairing_wire::parse` (strict) instead.
    #[serde(rename = "pairing")]
    Pairing {
        v: u64,
        op: String,
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        astation_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
    },


    /// A received `pairing` frame that `pairing_wire::parse` refused
    /// (over 4096 bytes, not strict JSON, or not an exact v1 shape).
    #[serde(skip)]
    PairingInvalid { reason: String },

    /// Atem → Astation: start device verification with a commitment to keys
    /// atem hasn't revealed yet. All values base64.
    #[serde(rename = "verifyCommit")]
    /// r9 (§R9.2 "Pairing"): `host_trust_gen` is the binding's host trust
    /// generation (1 ≤ n ≤ 2^53−1), public; Astation copies it into the
    /// signed `add_host`.
    VerifyCommit { device_id: String, commitment: String, host_trust_gen: u64 },

    /// Astation → Atem: Astation's public keys and nonce, sent only after it
    /// stored the commitment. `sign_pub` is a 65-byte SEC1 P-256 point.
    /// r9 (§R9.2 "Pairing"): `genesis_hash` (hex) names the account's
    /// device list; a verifyKeys without it can't pin one and is refused.
    #[serde(rename = "verifyKeys")]
    VerifyKeys {
        sign_pub: String,
        enc_pub: String,
        recovery_sign_pub: String,
        nonce: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        genesis_hash: Option<String>,
        /// host-work-v1 §11.5: the account whose device list `genesis_hash`
        /// names, which the host's `enc_sig` binds before the reveal. Taken
        /// as any JSON value so that a missing or malformed one fails the
        /// ceremony (`verifyAbort`, no compatibility) instead of dropping
        /// the whole message unread (`pair_verify::verify_keys_account`
        /// reads it).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account_id: Option<serde_json::Value>,
    },

    /// Atem → Astation: the keys and nonce behind the commitment.
    /// r9: `host_channel_pub` (base64url, §R9.1) is this host's new
    /// `host_channel_key`, inside the commitment.
    #[serde(rename = "verifyReveal")]
    VerifyReveal {
        device_pub: String,
        device_sign_pub: String,
        unlock_auth_pub: String,
        host_channel_pub: String,
        nonce: String,
        /// host-work-v1 §11.5: this host's new encryption key, vouched for
        /// by the new `host_channel_key`. Outside the commitment (`enc_sig`
        /// binds it to `host_channel_pub`, which the commitment covers);
        /// required.
        host_enc_key: crate::pair_verify::RevealHostEncKey,
        /// designs/credentials.md "The machine proof": what this host
        /// registers of its machine, in the form of `add_host`'s
        /// `host.machine`, which Astation copies unchanged. Outside the
        /// commitment and the safety code; required.
        machine: serde_json::Value,
    },

    /// Astation → Atem: after Touch ID, the signed device certificate and,
    /// K rotation v2 (e2e-encryption.md "K rotation v2 (#234)",
    /// "`deviceVerified`"), a manager's `atem-account-state-v2` (absent for
    /// an account with no `k_backup` yet) and its `atem-grant-v2`s, each as
    /// its wire JSON, read strictly by the shared core when the cred agent
    /// judges them (`key_put`'s items; a malformed one `refused`).
    #[serde(rename = "deviceVerified")]
    DeviceVerified {
        device_verified: crate::memory::statements::SignedWire,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account_state: Option<serde_json::Value>,
        #[serde(default)]
        grants: Vec<serde_json::Value>,
        /// r9: `{"entries": [...]}`, the device list from its genesis to
        /// the `add_host` naming this host (§R9.2 "Pairing").
        #[serde(default, skip_serializing_if = "Option::is_none")]
        membership: Option<serde_json::Value>,
    },

    /// Either side: verification was cancelled; discard everything from it.
    #[serde(rename = "verifyAbort")]
    VerifyAbort { reason: String },

    /// Atem → Astation: an `atem-unlock-request-v1` statement (base64) and
    /// its Ed25519 signature by this device's unlock-auth key. Unlock
    /// custody (#234; Astation's answer on #234 7777373284, item 1):
    /// `unlock_id` (a UUID v4) names the unlock, so Astation shows one
    /// prompt for it and answers with `atem-unlock-grant-v2` as a custodian.
    /// `ask` says who asks and for whom (the shared core's `Ask`), as
    /// `unlock_pending` does.
    #[serde(rename = "unlockRequest")]
    UnlockRequest {
        request: String,
        signature: String,
        unlock_id: String,
        ask: serde_json::Value,
    },

    /// Astation → Atem: after Touch ID, the storage key sealed to the
    /// request's `e_pub`, with a custodian's signed `atem-unlock-grant-v2`
    /// (any other statement is read as no grant at all: `custody_unlock`).
    #[serde(rename = "unlockGrant")]
    UnlockGrant { grant: crate::memory::statements::SignedWire, encapped_key: String, ciphertext: String },

    /// Astation → Atem: the unlock was denied. `revoked` is set when the
    /// user chose Deny and revoke.
    /// Unlock custody (#234, item 1 of Astation's answer): `code`, the
    /// custodian's `denied.code` (only `owner_denied` ends an unlock; one the
    /// shared core doesn't know ends nothing), and `held`, `{storage_kid,
    /// epoch}` of the copy it holds beside `storage_kid_not_current`; and,
    /// asked of Astation (row 10's review M4), `unlock_id`, the request it
    /// answers. Each is kept as it came, for the readers that judge it
    /// (`DeniedCode::of_str`, `HeldKid::from_json`), so one of another shape
    /// never drops the denial unread.
    #[serde(rename = "unlockDenied")]
    UnlockDenied {
        reason: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        revoked: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        held: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unlock_id: Option<serde_json::Value>,
    },

}

/// Channel envelopes handed to the link and not yet written, at most (bytes):
/// beyond it `try_send_channel` refuses and the r9 host's per-channel
/// queues hold the rest (§R9.7a "Bounds").
const CHANNEL_INFLIGHT_BYTES: usize = 8 << 20;

/// The next socket's process-wide id ([`AstationClient::socket_id`]).
static NEXT_SOCKET_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub struct AstationClient {
    sender: Option<mpsc::UnboundedSender<OutboundMessage>>,
    /// Bytes of channel envelopes queued on `sender` and not yet written.
    channel_inflight: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    receiver: Option<mpsc::Receiver<AstationMessage>>,
    transport_tasks: Vec<tokio::task::JoinHandle<()>>,
    atem_id_override: Option<String>,
    /// Set to true when the WebSocket reader task exits (connection dropped).
    ws_closed: bool,
    /// The current socket's peer close code (0 until its reader read a
    /// close frame with one).
    peer_close: Option<std::sync::Arc<std::sync::atomic::AtomicU16>>,
    /// The socket this client opened last, named across the process
    /// ([`NEXT_SOCKET_ID`]; 0: none yet): a channel generation's channels
    /// live on one socket only (§R9.7a).
    socket_id: u64,
    connected_astation_id: Option<String>,
    /// The newest challenge answered on this socket, as (astation_id,
    /// challenge): a repeat of it is spent and is not answered again.
    answered_challenge: Option<(String, String)>,
    /// The profile whose pairing errors advise on (`with_profile`); `None`
    /// is this user's profile.
    profile: Option<crate::profile::Sources>,
    /// The pairing state and session this connection's authentication
    /// started under, captured before the proof went out. Every reply with
    /// effects (auth success, credentials, encryption, keys) is applied only
    /// while it is still current (`pairing::Captured::apply`).
    capture: Option<crate::pairing::Captured>,
    /// Shows the pairing code and its outcome (`authenticate_with_pairing`);
    /// `None` prints them. The runtime sends them to the CLI that pairs.
    pairing_notice: Option<std::sync::Arc<dyn Fn(&str) + Send + Sync>>,
    /// The pairing attempt this identity link continues (`atem pair`): the
    /// room's code and the bootstrap hello's id, sent as `pairing_code` and
    /// `pairing_attempt_id` (`with_pairing_attempt`).
    pairing_attempt: Option<(String, String)>,
    /// The cred agent encryption messages and reports use (`with_agent`);
    /// `None` is this user's agent.
    agent: Option<std::sync::Arc<dyn crate::memory::cred_agent::CredAgentApi>>,
    /// The identity link's relay, once connected ([`relay_label`]).
    relay_label: Option<String>,
    relay_origin: Option<String>,
    /// The runtime's host route state (§R9.7b): a relay link answers the
    /// relay's `host_challenge` from it (`with_host_route`).
    host_route: Option<crate::session_protocol::r9::route::RouteHandle>,
    /// The room and `atem_id` of the relay identity link `connect_raw`
    /// opens next (taken by it): only a relay identity link answers the
    /// relay's challenges.
    route_link: Option<(String, String)>,
    /// A relay identity link the relay routed on a host route proof
    /// (§R9.7b) before any Astation authenticated it: the Astation (room)
    /// it is for. Only r9 traffic goes over it; Astation's `auth_required`
    /// upgrades it (`upgrade_routed`).
    routed: Option<String>,
    /// The link's "Astation authenticated it" flag, shared with its
    /// reader's `LinkRoute` (no first challenge is answered after it,
    /// §R9.7b).
    route_authenticated: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// The link's "its route proof went out" flag, shared with its
    /// reader's `LinkRoute` (§R9.7b).
    route_proved: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// The link's "the relay's `host_route_ok` for its latest proof came"
    /// flag, shared with its reader's `LinkRoute` (§R9.7b): `None` on a
    /// link that answers no challenge (not the runtime's).
    route_ok: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// What the host's Station link reads of the link's route (a Station's
    /// sign, the proofs, the `host_features` announcements handed to the
    /// socket), shared with its reader's `LinkRoute` (designs/offline-
    /// tasks.md §3.7).
    route_contact: Option<crate::session_protocol::r9::route::ContactCell>,
    /// The link's "this host's identity changed on its socket" flag, shared
    /// with its reader's `LinkRoute` (§R9.7b: a relay link's fresh
    /// challenges are answered there; `retire_route`).
    route_retired: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// While the connect path authenticates a relay identity link after
    /// Astation's `auth_required` came first (§R9.7b): the relay's verdict
    /// on the link's proof, recorded whenever it arrives.
    route_wait: Option<RouteWait>,
    /// A link routed while Astation was authenticating it (§R9.7b), for the
    /// App to take with the link: that authentication still pending, or
    /// failed.
    routed_auth: Option<RoutedAuth>,
    /// A Station's `service_suspended` (its proof's refusal, or the open
    /// link's notice) read while the connect path authenticated the link
    /// (the delegated host-work design III.5): its text, which that connect
    /// then fails with ([`ServiceSuspendedError`]).
    connect_suspension: Option<String>,
    /// The relay's `host_route_refused` code read while a relay identity
    /// link's connect waited for Astation (`route_wait`): a connect that
    /// then fails fails with it ([`RouteRefusedError`]), so the App paces
    /// its retries (`app/retry.rs`).
    connect_refusal: Option<String>,
    /// The runtime's link: a Station's message to this host that the peek
    /// can't read, a custody answer or a mailbox message among them, still
    /// reaches the Station link (`is_relay_message`).
    runtime_link: bool,
}

/// A relay link's connect the Station refused with `service_suspended`
/// (the delegated host-work design III.5): at its route proof, or with the
/// notice while the link was being authenticated. The App records the
/// text for `atem status` and retries after the usual 30 s; no trust or
/// state changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSuspendedError {
    pub text: String,
    /// The Station's origin (the relay URL, normalized).
    pub origin: Option<String>,
}

impl std::fmt::Display for ServiceSuspendedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the Station suspended this host's service ({})", self.text)
    }
}

impl std::error::Error for ServiceSuspendedError {}

/// The relay refused this host's route proof (`host_route_refused`, the
/// verifier's code) on a relay identity link's connect: the connect fails
/// with it. `unknown_host` (the Station's device list doesn't hold this
/// host: removed, this host's own list not caught up) slows the App's
/// retries and is shown by `atem status` (`app/retry.rs`; Astation's note,
/// #120 7908054663 item 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRefusedError {
    pub code: String,
    /// The device-list entries after this host's head that the Station
    /// answered before it closed the link, a page each: a removed host's
    /// removal (designs/projects.md §10).
    pub removal: Vec<Vec<atem_client::SignedObject>>,
}

impl RouteRefusedError {
    fn new(code: String) -> Self {
        Self { code, removal: Vec::new() }
    }
}

/// How long a host that the Station refused `unknown_host` reads the device
/// list on that link (designs/projects.md §10: the Station answers for up to
/// 60 s). A Station that knows no key of this host's answers nothing, and
/// the refusal itself waits for this.
const REMOVAL_READ: Duration = Duration::from_secs(15);

impl std::fmt::Display for RouteRefusedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the relay refused this host's route ({})", self.code)
    }
}

impl std::error::Error for RouteRefusedError {}

/// The WebSocket upgrade was answered HTTP 503 (a replica draining, say):
/// the App's first retry after it comes soon (`app/retry.rs`; Astation's
/// note, #120 7908054663 item 3).
#[derive(Debug)]
pub struct UpgradeUnavailableError(pub(crate) String);

impl std::fmt::Display for UpgradeUnavailableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UpgradeUnavailableError {}

/// The relay's verdict while the connect path waits for Astation (§R9.7b).
#[derive(Default)]
struct RouteWait {
    /// An `ok` hands the authentication over to the routed link (the App
    /// finishes it as for any routed link); never while pairing.
    hand_over: bool,
    /// `Some(true)`: `host_route_ok`; `Some(false)`: `host_route_refused`.
    verdict: Option<bool>,
}

/// What became of Astation's authentication of a link the relay routed
/// while it ran (§R9.7b, the verdict after `auth_required`).
pub(crate) enum RoutedAuth {
    /// The proof is out; Astation's reply goes to the routed link.
    Pending,
    /// Astation denied, expired or didn't finish: the link stays routed.
    Failed(anyhow::Error),
}

/// `<relay host> as <atem_id>`: what `atem status` shows for a relay link.
pub(crate) fn relay_label(relay_url: &str, atem_id: &str) -> String {
    let host = relay_url
        .split_once("://")
        .map_or(relay_url, |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .rsplit('@')
        .next()
        .unwrap_or_default();
    format!("{host} as {atem_id}")
}

/// Why a connection couldn't authenticate with the saved session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionProblem {
    /// Astation denied the saved session.
    Refused,
    /// No saved session for this Astation.
    Missing,
    /// The session didn't authenticate and pairing isn't allowed here.
    PairingRequired,
}

/// A `SessionProblem` with its message; `advised` when the message already
/// says to run `atem unpair`, then `atem pair` (a paired profile).
#[derive(Debug)]
pub struct SessionError {
    pub problem: SessionProblem,
    pub advised: bool,
    message: String,
}

impl SessionError {
    pub fn new(problem: SessionProblem, advised: bool, message: String) -> Self {
        Self { problem, advised, message }
    }
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SessionError {}

impl AstationClient {
    pub fn new() -> Self {
        Self {
            sender: None,
            channel_inflight: Default::default(),
            receiver: None,
            transport_tasks: Vec::new(),
            atem_id_override: None,
            ws_closed: false,
            peer_close: None,
            socket_id: 0,
            connected_astation_id: None,
            answered_challenge: None,
            profile: None,
            capture: None,
            pairing_notice: None,
            pairing_attempt: None,
            agent: None,
            relay_label: None,
            relay_origin: None,
            host_route: None,
            route_link: None,
            routed: None,
            route_authenticated: None,
            route_proved: None,
            route_ok: None,
            route_contact: None,
            route_retired: None,
            route_wait: None,
            routed_auth: None,
            connect_suspension: None,
            connect_refusal: None,
            runtime_link: false,
        }
    }

    /// A link of the runtime's, whose Station link reads the Station's
    /// messages to this host.
    pub(crate) fn for_runtime(mut self) -> Self {
        self.runtime_link = true;
        self
    }

    /// Its relay links answer the relay's `host_challenge` from `handle`
    /// (§R9.7b; the runtime's links only).
    pub(crate) fn with_host_route(
        mut self,
        handle: crate::session_protocol::r9::route::RouteHandle,
    ) -> Self {
        self.host_route = Some(handle);
        self
    }

    /// The host's identity changed on this socket (host-work-v1 §11.4): its
    /// route answers nothing more there (a relay link's fresh challenges,
    /// which its reader answers, §R9.7b).
    pub(crate) fn retire_route(&mut self) {
        if let Some(flag) = &self.route_retired {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// The relay link's route, in its reader, answers nothing more on this
    /// socket: retired (`retire_route`), or a fresh challenge under another
    /// route identity than its first proof's (a re-verify's
    /// `host_channel_key`, §R9.7b), in every build.
    pub(crate) fn relay_route_retired(&self) -> bool {
        self.route_retired
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// The hostname and `atem_id` a link of this client is opened with: the
    /// relay link's URL and its route proof (one source).
    fn link_identity(&self) -> (String, String) {
        let hostname = hostname::get()
            .map(|h| h.to_string_lossy().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        let atem_id = self.resolved_atem_id(&hostname);
        (hostname, atem_id)
    }

    /// Reports use `agent` (not this user's).
    pub(crate) fn with_agent(
        mut self,
        agent: std::sync::Arc<dyn crate::memory::cred_agent::CredAgentApi>,
    ) -> Self {
        self.agent = Some(agent);
        self
    }

    /// Pairing lines go to `notice` instead of stdout.
    pub(crate) fn with_pairing_notice(
        mut self,
        notice: std::sync::Arc<dyn Fn(&str) + Send + Sync>,
    ) -> Self {
        self.pairing_notice = Some(notice);
        self
    }

    /// The identity link of an explicit `atem pair` continues that attempt:
    /// its pairing-code authentication sends the room's `code` and the
    /// bootstrap hello's `attempt_id` (Astation matches both, and the same
    /// `atem_id`, before it prompts the owner).
    pub(crate) fn with_pairing_attempt(mut self, code: &str, attempt_id: &str) -> Self {
        self.pairing_attempt = Some((code.to_string(), attempt_id.to_string()));
        self
    }

    fn pairing_line(&self, text: &str) {
        match &self.pairing_notice {
            Some(notice) => notice(text),
            None => println!("{text}"),
        }
    }

    /// A handle for one operation on this link (`atem runtime`'s Astation
    /// operations): it sends through this link's writer and receives only
    /// what the link's owner routes to it through the returned sender. It
    /// shares the link's identity and captured pairing; dropping it leaves
    /// the link alone.
    pub(crate) fn op_view(&self) -> (Self, mpsc::Sender<AstationMessage>) {
        let (tx, rx) = mpsc::channel(64);
        let mut view = Self::new();
        view.sender = self.sender.clone();
        view.channel_inflight = self.channel_inflight.clone();
        view.receiver = Some(rx);
        view.atem_id_override = self.atem_id_override.clone();
        view.connected_astation_id = self.connected_astation_id.clone();
        view.profile = self.profile.clone();
        view.capture = self.capture.clone();
        view.agent = self.agent.clone();
        (view, tx)
    }

    /// This atem's relay identity (`atem_id`), the device id verification uses.
    pub(crate) fn device_atem_id(&self) -> String {
        self.resolved_atem_id(&crate::auth::get_hostname())
    }

    /// The profile this client reads and writes (`with_profile`, else this
    /// user's). Test clients must name one.
    fn profile_sources(&self) -> Result<crate::profile::Sources> {
        match &self.profile {
            Some(profile) => Ok(profile.clone()),
            None if cfg!(test) => Err(anyhow!("test client without a profile")),
            None => crate::profile::Sources::current(),
        }
    }

    /// The pairing this connection authenticated under.
    pub(crate) fn capture(&self) -> Option<&crate::pairing::Captured> {
        self.capture.as_ref()
    }

    /// This run's `atem pair` created a binding (`bind_new`) from `before`:
    /// the connection goes on under it.
    pub(crate) fn adopt_binding(
        &mut self,
        before: &crate::pairing::TrustState,
        after: &crate::pairing::TrustState,
    ) -> Result<()> {
        self.capture
            .as_mut()
            .ok_or_else(|| anyhow!(crate::pairing::NO_BINDING))?
            .adopt(before, after)
    }

    /// Runs `apply` (blocking file work) only while this connection's
    /// pairing and session are the ones its authentication captured, under
    /// the pairing lock.
    fn guarded<T>(&self, apply: impl FnOnce() -> Result<T>) -> Result<T> {
        let capture = self
            .capture
            .as_ref()
            .ok_or_else(|| anyhow!("this connection has no captured pairing; nothing was applied"))?;
        capture.apply(|| {
            self.check_session(capture)?;
            apply()
        })
    }

    /// The saved session is still the one the proof used (when one was).
    fn check_session(&self, capture: &crate::pairing::Captured) -> Result<()> {
        // A routed link being authenticated is checked against the
        // Astation it is pinned to, as the connect path checks its own.
        let (Some((session_id, token)), Some(astation_id)) =
            (&capture.session, self.pinned_astation_id())
        else {
            return Ok(());
        };
        let current = self.saved_session(astation_id)?;
        if current.is_some_and(|s| &s.session_id == session_id && &s.token == token) {
            Ok(())
        } else {
            Err(anyhow!(
                "The saved Astation session changed while this connection authenticated; nothing from it was applied"
            ))
        }
    }

    /// Runs `apply` only while this connection is bound to `astation_id`'s
    /// current pairing (the Station route Astation selects, for example).
    pub(crate) fn apply_bound<T>(&self, astation_id: &str, apply: impl FnOnce() -> Result<T>) -> Result<T> {
        let capture = self
            .capture
            .as_ref()
            .ok_or_else(|| anyhow!(crate::pairing::NO_BINDING))?;
        capture.bound_to(astation_id)?;
        if self.connected_astation_id.as_deref() != Some(astation_id) {
            return Err(anyhow!("this connection authenticated another Astation than {astation_id}"));
        }
        self.guarded(apply)
    }

    pub(crate) fn with_station_route<T>(
        &self,
        apply: impl FnOnce(&crate::profile::Sources, &atem_client::station_route::Context, &str) -> Result<T>,
    ) -> Result<T> {
        let astation_id = self.pinned_astation_id().ok_or_else(|| anyhow!("no paired Astation"))?;
        self.apply_bound(astation_id, || {
            if self.saved_session(astation_id)?.is_none() {
                return Err(anyhow!("no usable paired session for Station routing"));
            }
            let src = self.profile_sources()?;
            let (context, token) = crate::station_route::identity(&src, &self.device_atem_id())?;
            if context.astation_id != astation_id {
                return Err(anyhow!(crate::pairing::CHANGED));
            }
            apply(&src, &context, &token)
        })
    }

    /// A saved session may answer `astation_id` only when the captured
    /// pairing binding is with it: after an `atem unpair` that stopped before
    /// removing the sessions (or one for another Astation), it is never used.
    fn session_usable(&self, astation_id: &str) -> bool {
        self.capture
            .as_ref()
            .and_then(|capture| capture.state.binding.as_ref())
            .is_some_and(|binding| binding.astation_id == astation_id)
    }

    /// No saved session may answer: what to do (`advised` when the message
    /// says to unpair). `unpaired` is the message for a profile not paired.
    fn no_session(&self, problem: SessionProblem, lead: &str, unpaired: &str) -> anyhow::Error {
        let paired = self.profile_paired();
        let unbound = self
            .capture
            .as_ref()
            .is_some_and(|capture| capture.state.binding.is_none());
        let message = if paired && unbound {
            format!("{lead}. {}", crate::pairing::NO_BINDING)
        } else if paired {
            format!("{lead}. {}", crate::status::SESSION_GONE)
        } else {
            unpaired.to_string()
        };
        SessionError::new(problem, paired, message).into()
    }

    /// Advise on pairing errors from `profile` instead of this user's profile.
    pub(crate) fn with_profile(mut self, profile: crate::profile::Sources) -> Self {
        self.profile = Some(profile);
        self
    }

    /// Whether the client's profile is paired (`status::profile_paired`).
    pub(crate) fn profile_paired(&self) -> bool {
        match &self.profile {
            Some(profile) => crate::status::profile_paired(profile),
            None => crate::status::current_profile_paired(),
        }
    }

    /// The Astation this client authenticated with, once it said who it is.
    pub fn connected_astation_id(&self) -> Option<&str> {
        self.connected_astation_id.as_deref()
    }

    /// The relay's host and this Atem's id in the room, for `atem status`
    /// (`None`: not connected yet).
    pub fn relay_label(&self) -> Option<&str> {
        self.relay_label.as_deref()
    }

    pub(crate) fn relay_origin(&self) -> Option<&str> {
        self.relay_origin.as_deref()
    }

    /// The selected Station's origin (`station_route::destination`,
    /// normalized by `normalize_relay`): the host's own
    /// Station (the delegated host-work design I.5.8). `None` when the
    /// selection can't be read.
    pub(crate) fn selected_station_origin(&self) -> Option<String> {
        let src = self.profile_sources().ok()?;
        let origin = crate::station_route::destination(&src, &self.device_atem_id()).ok()?;
        atem_client::station_route::normalize_relay(&origin).ok()
    }

    pub(crate) fn selected_destination_current(&self) -> bool {
        self.profile_sources().and_then(|src| {
            let origin = crate::station_route::destination(&src, &self.device_atem_id())?;
            Ok(self.relay_origin() == Some(
                atem_client::station_route::normalize_relay(&origin).unwrap_or(origin).as_str()))
        }).unwrap_or(false)
    }

    #[cfg(test)]
    pub(crate) fn new_with_test_state(atem_id: &str, profile: &std::path::Path) -> Self {
        let mut client = Self::new();
        client.atem_id_override = Some(atem_id.to_string());
        client.profile = Some(crate::profile::Sources::in_dir(profile));
        client
    }

    /// Pretend this socket is a relay identity link whose reader answers
    /// the relay's challenges for `room` from `handle` (`connect_raw`'s):
    /// the route, for the test to play the reader with, its flags the
    /// client's.
    #[cfg(test)]
    pub(crate) fn relay_route_for_test(
        &mut self,
        handle: crate::session_protocol::r9::route::RouteHandle,
        room: &str,
    ) -> crate::session_protocol::r9::route::LinkRoute {
        let route = crate::session_protocol::r9::route::LinkRoute::new(handle, room, "atem-test");
        self.route_authenticated = Some(route.authenticated_flag());
        self.route_proved = Some(route.proved_flag());
        self.route_ok = Some(route.routed_ok_flag());
        self.route_contact = Some(route.contact_cell());
        self.route_retired = Some(route.retired_flag());
        route
    }

    /// Pretend the client's socket is `socket_id` (a reconnect makes a new
    /// one).
    #[cfg(test)]
    pub(crate) fn socket_id_for_test(&mut self, socket_id: u64) {
        self.socket_id = socket_id;
    }

    /// Pretend the relay routed this link (§R9.7b) for `room` and its proof
    /// for `auth_required` used the saved session.
    #[cfg(test)]
    pub(crate) fn route_for_test(&mut self, room: &str) {
        self.routed = Some(room.to_string());
        let profile = self.profile_sources().expect("a test profile");
        let mut capture = crate::pairing::Captured::now(&profile).unwrap();
        capture.session = self
            .saved_session(room)
            .unwrap()
            .map(|s| (s.session_id, s.token));
        self.capture = Some(capture);
    }

    /// Tests: every message handed to the link from now on, kept for the
    /// test to read ([`SentForTest::texts`]) instead of written: as if
    /// connected, whether or not the client is.
    #[cfg(test)]
    pub(crate) fn capture_sent_for_test(&mut self) -> SentForTest {
        let (tx, rx) = mpsc::unbounded_channel::<OutboundMessage>();
        self.sender = Some(tx);
        SentForTest { rx }
    }

    /// Pretend the connect-time authentication pinned `astation_id`.
    #[cfg(test)]
    /// Also captures the profile's pairing and saved session, as the
    /// connect-time authentication does.
    pub(crate) fn pin_astation_for_test(&mut self, astation_id: &str) {
        self.connected_astation_id = Some(astation_id.to_string());
        let profile = self.profile_sources().expect("a test profile");
        let mut capture = crate::pairing::Captured::now(&profile).unwrap();
        capture.session = self
            .saved_session(astation_id)
            .unwrap()
            .map(|s| (s.session_id, s.token));
        self.capture = Some(capture);
    }

    fn resolved_atem_id(&self, hostname: &str) -> String {
        self.atem_id_override
            .clone()
            .unwrap_or_else(|| crate::identity::atem_id(hostname))
    }

    /// This host's display name as it travels to Astation (the pairing
    /// `auth`, the relay link's `hello`): the profile's, else the
    /// hostname's (designs/atem-identity.md; Atem's proposal, for
    /// Astation's agreement).
    fn display_name(&self) -> String {
        let config = self
            .profile_sources()
            .map(|src| src.config)
            .unwrap_or_default();
        crate::identity::display_name(&config).name.into_string()
    }

    /// The pairing's valid saved session for `astation_id`.
    fn saved_session(&self, astation_id: &str) -> Result<Option<crate::records::SavedSession>> {
        let paths = self.profile_sources()?.paths.pairing;
        Ok(crate::records::PairingRecord::load(&paths)?
            .and_then(|record| record.session_for(astation_id).cloned()))
    }

    /// Saves the session Astation granted `astation_id` as `mode` allows
    /// (under the pairing lock, `guarded`): whether it was saved. Only a
    /// pairing in progress (`atem pair`) starts a record.
    fn persist_session(
        &self,
        astation_id: &str,
        session: crate::records::SavedSession,
        mode: GrantSave,
    ) -> Result<bool> {
        let paths = self.profile_sources()?.paths.pairing;
        match mode {
            GrantSave::Never => Ok(false),
            GrantSave::Pairing => {
                let mut record = crate::records::PairingRecord::load(&paths)?
                    .filter(|record| record.astation_id == astation_id)
                    .unwrap_or_else(|| crate::records::PairingRecord::new(astation_id));
                record.session = Some(session);
                record.save(&paths)?;
                Ok(true)
            }
            GrantSave::UpdateBound => {
                let bound = self
                    .capture
                    .as_ref()
                    .is_some_and(|capture| capture.bound_to(astation_id).is_ok());
                if !bound {
                    return Ok(false);
                }
                crate::records::PairingRecord::update_locked(&paths, astation_id, |record| {
                    record.session = Some(session);
                })
            }
        }
    }

    fn abort_transport(&mut self) {
        self.sender = None;
        self.receiver = None;
        for task in self.transport_tasks.drain(..) {
            task.abort();
        }
        self.ws_closed = true;
        self.answered_challenge = None;
        self.capture = None;
        self.routed = None;
        self.routed_auth = None;
        self.relay_origin = None;
    }

    /// Connect WebSocket transport only, without authentication.
    pub async fn connect_raw(&mut self, url: &str) -> Result<()> {
        // §R9.7b: a relay identity link answers the relay's challenge in its
        // reader, as it arrives (the authentication reads nothing else).
        use crate::session_protocol::r9::route::LinkRoute;
        let route_link = self.route_link.take();
        self.abort_transport();
        let mut route = match (&self.host_route, route_link) {
            (Some(handle), Some((room, atem_id))) => {
                Some(LinkRoute::new(handle.clone(), &room, &atem_id))
            }
            _ => None,
        };
        self.route_authenticated = route.as_ref().map(|route| route.authenticated_flag());
        self.route_proved = route.as_ref().map(|route| route.proved_flag());
        self.route_ok = route.as_ref().map(|route| route.routed_ok_flag());
        self.route_contact = route.as_ref().map(|route| route.contact_cell());
        self.route_retired = route.as_ref().map(|route| route.retired_flag());
        let (ws_stream, _) = tokio::time::timeout(Duration::from_secs(5), connect_async_with_config(url, Some(link_ws_config()), false))
            .await
            .map_err(|_| anyhow!("WebSocket connection timed out after 5s"))?
            .map_err(|e| {
                let text = format!("Failed to connect to WebSocket: {e}");
                match &e {
                    tokio_tungstenite::tungstenite::Error::Http(response)
                        if response.status()
                            == tokio_tungstenite::tungstenite::http::StatusCode::SERVICE_UNAVAILABLE =>
                    {
                        anyhow::Error::new(UpgradeUnavailableError(text))
                    }
                    _ => anyhow!(text),
                }
            })?;

        let (mut write, mut read) = ws_stream.split();
        let (tx, rx) = mpsc::channel::<AstationMessage>(64);
        let (msg_tx, mut msg_rx) = mpsc::unbounded_channel::<OutboundMessage>();

        // A new socket: nothing of the old one is in flight.
        self.channel_inflight = Default::default();
        let inflight = self.channel_inflight.clone();

        // Spawn task to handle outgoing messages
        let writer_task = tokio::spawn(async move {
            while let Some(outbound) = msg_rx.recv().await {
                if let AstationMessage::Channel(text) = &outbound.message {
                    inflight.fetch_sub(text.len(), std::sync::atomic::Ordering::Relaxed);
                }
                let encoded = match &outbound.message {
                    AstationMessage::SessionWire(text) | AstationMessage::Channel(text) => Ok(text.clone()),
                    message => serde_json::to_string(message),
                };
                let result = match encoded {
                    Ok(json) => write.send(Message::Text(json)).await.map_err(|_| "WebSocket write failed".to_string()),
                    Err(_) => Err("WebSocket message encoding failed".to_string()),
                };
                let failed = result.is_err();
                if let Some(delivered) = outbound.delivered { let _ = delivered.send(result); }
                if failed { break; }
            }
        });

        let route_tx = msg_tx.clone();
        let runtime_link = self.runtime_link;
        let mut route_ignored = false;
        let mut unread_notices: u64 = 0;
        // The peer's close code, once the reader read its close frame.
        let close_code = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(0));
        self.peer_close = Some(close_code.clone());
        // Spawn task to handle incoming messages
        let reader_task = tokio::spawn(async move {
            loop {
                // §R9.7b: a relay link's proof with no verdict counts as
                // unanswered at its mark, read here (its line written then,
                // nothing sent; a challenge or a verdict finds the same mark).
                let due = route
                    .as_ref()
                    .and_then(crate::session_protocol::r9::route::LinkRoute::unanswered_at);
                let message = match due {
                    Some(at) => tokio::select! {
                        message = read.next() => message,
                        () = tokio::time::sleep_until(tokio::time::Instant::from_std(at)) => {
                            if let Some(route) = route.as_mut() {
                                route.check_unanswered();
                            }
                            continue;
                        }
                    },
                    None => read.next().await,
                };
                let Some(message) = message else { break };
                match message {
                    Ok(Message::Text(text)) => {
                        // §R9.7a 7: channel traffic is demultiplexed first;
                        // one over its bound is never parsed (its handle only,
                        // from its first bytes, for the `too_large` close).
                        if text.len() > crate::session_protocol::r9::envelope::MAX_ENVELOPE_BYTES {
                            use crate::session_protocol::r9::envelope::{oversize_envelope, Oversize};
                            match oversize_envelope(&text) {
                                Oversize::Channel(handle) => {
                                    if tx.send(AstationMessage::ChannelTooLarge(handle)).await.is_err() {
                                        break;
                                    }
                                    continue;
                                }
                                Oversize::Unaddressed => {
                                    eprintln!("atem: r9: an oversize channel envelope without a readable handle was dropped ({} bytes)", text.len());
                                    continue;
                                }
                                Oversize::Other => {
                                    eprintln!("atem: an oversize message was dropped unread ({} bytes)", text.len());
                                    continue;
                                }
                            }
                        } else if crate::session_protocol::r9::envelope::is_envelope(&text) {
                            if tx.send(AstationMessage::Channel(text)).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        // §R9.9, host-work-v1 §11.4: a relay message over
                        // 256 KiB is dropped before anything else reads it:
                        // the length first, then a scan of its `type` that
                        // builds no tree; only its size is passed on.
                        // A mailbox message keeps 512 KiB (host-work-v1
                        // §11.5 rule 9).
                        let astation_msg = if text.len() > crate::app::hosted::RELAY_MESSAGE_BYTES
                            && is_relay_message(&text, runtime_link)
                            && text.len() > crate::app::hosted::relay_bound(&text)
                        {
                            Some(AstationMessage::RelayTooLarge(text.len()))
                        // §R9.7b: answered here (one proof at a time: the
                        // first before Astation authenticated the link, a
                        // fresh one 30 s after its proof's verdict or
                        // unanswered mark, none once routed); never passed
                        // on.
                        } else if crate::session_protocol::r9::route::is_host_challenge(&text) {
                            match route.as_mut() {
                                Some(route) => {
                                    if let Some(answer) = route.answer_when_open(&text).await {
                                        let _ = route_tx.send(OutboundMessage { message: AstationMessage::SessionWire(answer), delivered: None });
                                    }
                                }
                                None if !route_ignored => {
                                    route_ignored = true;
                                    eprintln!("atem: r9: a host_challenge on a pairing's own link was ignored");
                                }
                                None => {}
                            }
                            None
                        // The Station's notice on the open link (the
                        // delegated host-work design III.5), read strictly
                        // here; one the reader refuses is dropped, counted.
                        // Told by its top-level names with no tree
                        // (`peek`, review L3).
                        } else if crate::session_protocol::r9::peek::relay_op(&text, |op| {
                            op == atem_client::station_notice::OP_SERVICE_SUSPENDED
                        }) {
                            match atem_client::station_notice::ServiceSuspended::parse(text.as_bytes()) {
                                Ok(notice) => Some(AstationMessage::ServiceSuspended(notice.text().to_owned())),
                                Err(error) => {
                                    unread_notices += 1;
                                    if unread_notices.is_power_of_two() {
                                        eprintln!(
                                            "atem: {unread_notices} service_suspended notice(s) the reader refused were dropped (the last: {})",
                                            error.code()
                                        );
                                    }
                                    None
                                }
                            }
                        // §R9.7b: the relay's reply to this link's proof,
                        // checked here (never passed on raw). After a
                        // verified proof, `host_features` goes on this
                        // socket's own queue before anything the App
                        // sends once it hears of the verdict (#120
                        // 7428460136).
                        } else if is_relay_message(&text, runtime_link) {
                            match route.as_mut().map(|route| {
                                let verdict = route.on_reply(&text);
                                if let Some(features) = route.announcement(verdict.as_ref())
                                    && route_tx.send(OutboundMessage { message: AstationMessage::SessionWire(features), delivered: None }).is_ok()
                                {
                                    // Counted for the Station link only once
                                    // handed to the socket (designs/offline-tasks.md §3.7).
                                    route.announced_sent();
                                }
                                (verdict, atem_client::host_route::RelayReply::parse(text.as_bytes()).is_some())
                            }) {
                                Some((Some(crate::session_protocol::r9::route::RouteResult::Routed { .. }), _)) => Some(AstationMessage::HostRouted),
                                Some((Some(crate::session_protocol::r9::route::RouteResult::Refused(code)), _)) => Some(AstationMessage::HostRouteRefused(code)),
                                Some((Some(crate::session_protocol::r9::route::RouteResult::Suspended(text)), _)) => Some(AstationMessage::HostRouteSuspended(text)),
                                Some((None, true)) => None,
                                // Stamped with the route's counts now, in
                                // order with the route events this reader
                                // counted (designs/offline-tasks.md §3.7).
                                _ => {
                                    let stamp = route.as_ref().map(|route| route.contact());
                                    Some(AstationMessage::Relay(text, stamp))
                                }
                            }
                        // The pairing bootstrap: read strictly (bound,
                        // exact shapes), never through the generic decoder.
                        } else if crate::pairing_wire::is_pairing(&text) {
                            Some(match crate::pairing_wire::parse(&text) {
                                Ok(message) => message,
                                Err(reason) => AstationMessage::PairingInvalid { reason: reason.to_string() },
                            })
                        } else if serde_json::from_str::<serde_json::Value>(&text).ok()
                            .is_some_and(|v| v.get("type").and_then(|t| t.as_str()) == Some("stationRoute"))
                        {
                            (text.len() <= atem_client::station_route::MAX_BYTES)
                                .then_some(AstationMessage::StationRoute(text))
                        } else {
                            serde_json::from_str::<AstationMessage>(&text).ok()
                        };
                        if let Some(astation_msg) = astation_msg
                            && tx.send(astation_msg).await.is_err()
                        {
                            break; // Receiver has been dropped
                        }
                    }
                    Ok(Message::Close(frame)) => {
                        if let Some(frame) = frame {
                            close_code
                                .store(frame.code.into(), std::sync::atomic::Ordering::SeqCst);
                        }
                        break;
                    }
                    Err(_) => {
                        break;
                    }
                    _ => {}
                }
            }
        });

        self.sender = Some(msg_tx);
        self.receiver = Some(rx);
        self.transport_tasks = vec![writer_task, reader_task];
        self.ws_closed = false;
        self.socket_id = NEXT_SOCKET_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        Ok(())
    }

    /// The code of the close frame the peer sent on this socket, once the
    /// reader read it (`None` before, or for a close without one).
    pub(crate) fn peer_close_code(&self) -> Option<u16> {
        self.peer_close
            .as_ref()
            .map(|code| code.load(std::sync::atomic::Ordering::SeqCst))
            .filter(|&code| code != 0)
    }

    /// The socket the client uses now, named across the process: no other
    /// socket any client of this process opened has it (0: none opened).
    /// A count of one client's sockets would start again in each new
    /// client (every reconnect makes one); this tells two links' sockets
    /// apart (host-work-v1 §11.4: a `control_sync` is captured with its
    /// socket and answered only there; §R9.7a: a channel generation's
    /// channels live on one socket).
    pub fn socket_id(&self) -> u64 {
        self.socket_id
    }

    /// A relay identity link: Astation's `auth_required`, or the relay's
    /// verdict on this host's route proof (§R9.7b), whichever comes first
    /// within `challenge_timeout`; `completion_timeout` bounds everything
    /// after Astation's challenge. `host_route_ok` leaves the link routed for r9
    /// only (`routed`), pinned to the pairing's Astation `room` for a later
    /// `auth_required`; `host_route_refused` fails the connect.
    ///
    /// The verdict counts in either order: when `auth_required` comes
    /// first, an `ok` arriving while Astation authenticates (or, once
    /// Astation failed, within [`ROUTE_VERDICT_GRACE`] of a proof that went
    /// out) routes the link; Astation's reply then goes to the routed link
    /// (`RoutedAuth::Pending`), and a denial, expiry or timeout leaves it
    /// routed (`RoutedAuth::Failed`), as on a link routed first.
    pub(crate) async fn authenticate_or_route(
        &mut self,
        room: &str,
        challenge_timeout: Duration,
        completion_timeout: Duration,
    ) -> Result<()> {
        let first = tokio::time::timeout(
            challenge_timeout,
            self.wait_for_message(|m| {
                is_auth_required(m)
                    || matches!(
                        m,
                        AstationMessage::HostRouted
                            | AstationMessage::HostRouteRefused(_)
                            | AstationMessage::HostRouteSuspended(_)
                            | AstationMessage::ServiceSuspended(_)
                    )
            }),
        )
        .await
        .map_err(|_| anyhow!("Timeout waiting for auth_required"))?
        .ok_or_else(|| anyhow!("Connection closed before auth_required"))?;
        match first {
            // The delegated host-work design III.5: the connect fails (no
            // route, no Astation authentication on this socket); the text
            // is the connect's (`connect_relay_identity`).
            AstationMessage::HostRouteSuspended(text) | AstationMessage::ServiceSuspended(text) => {
                self.connect_suspension = Some(text.clone());
                Err(anyhow!("the Station suspended this host's service ({text})"))
            }
            AstationMessage::HostRouted => {
                // Under the pairing it was opened for: `atem unpair` (or a
                // new pairing) drops it like an authenticated link.
                self.capture = Some(crate::pairing::Captured::now(&self.profile_sources()?)?);
                self.routed = Some(room.to_string());
                Ok(())
            }
            AstationMessage::HostRouteRefused(code) => {
                Err(anyhow::Error::new(RouteRefusedError::new(code)))
            }
            auth_required => {
                self.route_wait = Some(RouteWait {
                    hand_over: self.pairing_attempt.is_none(),
                    verdict: None,
                });
                let result = tokio::time::timeout(
                    completion_timeout,
                    self.authenticate_after_challenge(auth_required),
                )
                .await
                .unwrap_or_else(|_| Err(anyhow!("Authentication timed out")));
                let wait = self.route_wait.take().unwrap_or_default();
                match (result, wait.verdict) {
                    // Handed over: Astation's reply goes to the routed link.
                    (Ok(()), Some(true)) if wait.hand_over => {
                        self.route_while_authenticating(room, RoutedAuth::Pending)
                    }
                    (Ok(()), _) => {
                        self.mark_route_authenticated();
                        Ok(())
                    }
                    (Err(error), verdict) => {
                        let routed = match verdict {
                            Some(routed) => routed,
                            None => self.late_route_verdict().await,
                        };
                        if routed && !self.is_ws_closed() {
                            self.route_while_authenticating(room, RoutedAuth::Failed(error))
                        } else {
                            Err(error)
                        }
                    }
                }
            }
        }
    }

    /// Astation failed first on a link whose proof went out and has no
    /// verdict yet: the relay's verdict, waited for at most
    /// [`ROUTE_VERDICT_GRACE`] (`true`: routed). No proof: `false` at once.
    async fn late_route_verdict(&mut self) -> bool {
        let proved = self
            .route_proved
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::SeqCst));
        if !proved || self.is_ws_closed() {
            return false;
        }
        let verdict = tokio::time::timeout(
            ROUTE_VERDICT_GRACE,
            self.wait_for_message(|m| {
                matches!(
                    m,
                    AstationMessage::HostRouted
                        | AstationMessage::HostRouteRefused(_)
                        | AstationMessage::HostRouteSuspended(_)
                )
            }),
        )
        .await;
        if let Ok(Some(AstationMessage::HostRouteRefused(code))) = &verdict {
            self.connect_refusal = Some(code.clone());
        }
        matches!(verdict, Ok(Some(AstationMessage::HostRouted)))
    }

    /// The relay routed this link while Astation authenticated it
    /// (§R9.7b): routed for r9 only, pinned to `room`, under the capture
    /// that authentication took (the session its proof used), with what
    /// became of Astation's authentication for the App.
    fn route_while_authenticating(&mut self, room: &str, auth: RoutedAuth) -> Result<()> {
        if self.capture.is_none() {
            self.capture = Some(crate::pairing::Captured::now(&self.profile_sources()?)?);
        }
        self.connected_astation_id = None;
        self.routed = Some(room.to_string());
        self.routed_auth = Some(auth);
        Ok(())
    }

    /// What became of Astation's authentication of a link routed while it
    /// ran (taken once, by the App installing the link).
    pub(crate) fn take_routed_auth(&mut self) -> Option<RoutedAuth> {
        self.routed_auth.take()
    }

    /// Astation authenticated this link: a relay link's reader answers no
    /// first challenge from now on (a fresh one after its proof's verdict or
    /// unanswered mark still, §R9.7b).
    fn mark_route_authenticated(&mut self) {
        if let Some(flag) = &self.route_authenticated {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Astation's reply while it authenticates a routed link (§R9.7b), with
    /// the connect path's semantics: a granted session saved under the
    /// link's capture (`UpdateBound`), the connect path's errors (a denial
    /// is `Refused`, an expiry `PairingRequired`, both with the session
    /// advice). `Ok(None)`: not an auth reply. On success the link is
    /// Astation's (`upgrade_routed`).
    pub(crate) fn routed_auth_response(&mut self, msg: &AstationMessage) -> Result<Option<()>> {
        let astation_id = self
            .routed
            .clone()
            .ok_or_else(|| anyhow!("this link isn't routed"))?;
        let Some((response, saved)) =
            self.auth_response_saving(msg, &astation_id, GrantSave::UpdateBound)?
        else {
            return Ok(None);
        };
        if let (Some(saved), Some(capture)) = (saved, self.capture.as_mut()) {
            capture.session = Some(saved);
        }
        match response {
            AuthResponse::Authenticated => {
                self.upgrade_routed();
                self.guarded(|| {
                    self.refresh_saved_session(&astation_id);
                    Ok(())
                })?;
                Ok(Some(()))
            }
            AuthResponse::Denied(message) => Err(SessionError::new(
                SessionProblem::Refused,
                false,
                format!("Authentication denied: {message}"),
            )
            .into()),
            AuthResponse::SessionExpired => Err(self.no_session(
                SessionProblem::PairingRequired,
                "Pairing required",
                "Pairing required; run 'atem pair'",
            )),
        }
    }

    /// A relay link that has not proved its route (§R9.7b): it sent no
    /// proof and got no `host_route_ok`. A relay link with no challenge
    /// state (one an Astation operation made, e.g. `atem pair`'s) never
    /// proves, so it counts as unproved.
    pub(crate) fn route_unproved(&self) -> bool {
        use std::sync::atomic::Ordering;
        let set = |flag: &Option<std::sync::Arc<std::sync::atomic::AtomicBool>>| {
            flag.as_ref().is_some_and(|f| f.load(Ordering::SeqCst))
        };
        !set(&self.route_ok) && !set(&self.route_proved)
    }

    /// Tests: the route on the link's socket reads as `contact` (a relay
    /// link's flags, as its reader would set them).
    #[cfg(test)]
    pub(crate) fn route_contact_for_test(
        &mut self,
        contact: crate::session_protocol::r9::route::RouteContact,
    ) {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        self.route_proved = Some(Arc::new(AtomicBool::new(contact.proofs > 0)));
        self.route_contact = Some(Arc::new(std::sync::Mutex::new(contact)));
    }

    /// The route on the link's socket as the host's Station link reads it
    /// (designs/offline-tasks.md §3.7): a Station's sign, the proofs, the
    /// `host_features` announcements handed to it, from the relay link's
    /// reader's cell; none for a link that answers no challenge.
    pub(crate) fn route_contact(&self) -> crate::session_protocol::r9::route::RouteContact {
        self.route_contact
            .as_ref()
            .map(|cell| *cell.lock().unwrap_or_else(|e| e.into_inner()))
            .unwrap_or_default()
    }

    /// Routed for r9 only (§R9.7b): no Astation authenticated this link.
    pub fn routed(&self) -> bool {
        self.routed.is_some() && self.connected_astation_id.is_none()
    }

    /// The Astation a later `auth_required` must come from: the one this
    /// link authenticated, else the one a routed link was opened for.
    pub(crate) fn pinned_astation_id(&self) -> Option<&str> {
        self.connected_astation_id.as_deref().or(self.routed.as_deref())
    }

    /// Astation authenticated a routed link (its `auth_required` answered
    /// and accepted): the link is Astation's from now on.
    pub(crate) fn upgrade_routed(&mut self) {
        if let Some(room) = self.routed.take()
            && self.connected_astation_id.is_none()
        {
            self.connected_astation_id = Some(room);
        }
        self.mark_route_authenticated();
    }

    /// Answers Astation's challenge with the saved session's proof; without
    /// a session Astation accepts, only a client that continues a pairing
    /// attempt (`with_pairing_attempt`) goes on, by pairing.
    async fn authenticate_after_challenge(&mut self, auth_required: AstationMessage) -> Result<()> {
        // Remember who answered, even when the rest of the challenge is invalid.
        if let AstationMessage::StatusUpdate { data, .. } = &auth_required
            && let Some(astation_id) = data.get("astation_id")
        {
            self.connected_astation_id = Some(astation_id.clone());
        }
        let challenge = AuthChallenge::parse(&auth_required)?;
        let astation_id = challenge.astation_id.clone();
        // What this authentication runs under, captured before any proof
        // goes out: a reply that arrives after `atem unpair`/`atem pair`
        // can't adopt the later binding or refresh its session.
        self.capture = Some(crate::pairing::Captured::now(&self.profile_sources()?)?);
        if let Some((proof, session)) = self.auth_proof(&challenge)? {
            if let Some(capture) = self.capture.as_mut() {
                capture.session = Some(session);
            }
            self.send_message(proof).await?;
            self.answered_challenge = Some((astation_id.clone(), challenge.challenge.clone()));
            let save = if self.pairing_attempt.is_some() { GrantSave::Pairing } else { GrantSave::UpdateBound };
            let response = self.wait_for_auth_response(&astation_id, save).await?;
            // §R9.7b: the relay routed the link meanwhile; Astation's reply
            // goes to the routed link (`authenticate_or_route`).
            if self.route_wait.as_ref().is_some_and(|w| w.hand_over && w.verdict == Some(true)) {
                return Ok(());
            }
            // III.5: the Station suspended this host's service meanwhile: a
            // relay link's connect fails (never a pairing on that socket).
            if let Some(text) = &self.connect_suspension {
                return Err(anyhow!("the Station suspended this host's service ({text})"));
            }
            match response {
                Some(AuthResponse::Authenticated) => {
                    return self.guarded(|| {
                        self.refresh_saved_session(&astation_id);
                        Ok(())
                    });
                }
                // Fall through to pairing.
                Some(AuthResponse::SessionExpired) | None => {}
                Some(AuthResponse::Denied(msg)) => {
                    let message = format!("Authentication denied: {}", msg);
                    return Err(SessionError::new(SessionProblem::Refused, false, message).into());
                }
            }
        }

        let Some(attempt) = self.pairing_attempt.clone() else {
            return Err(self.no_session(
                SessionProblem::PairingRequired,
                "Pairing required",
                "Pairing required; run 'atem pair'",
            ));
        };

        // Session auth failed or no session - use explicit pairing.
        if let Some(capture) = self.capture.as_mut() {
            capture.session = None;
        }
        self.authenticate_with_pairing(&astation_id, attempt).await?;
        // Later checks compare against the session the grant saved.
        let granted = self
            .saved_session(&astation_id)?
            .map(|s| (s.session_id, s.token));
        if let Some(capture) = self.capture.as_mut() {
            capture.session = granted;
        }
        Ok(())
    }

    /// Authenticates with the pairing attempt `atem pair` started: its
    /// room's code and its hello's id.
    async fn authenticate_with_pairing(
        &mut self,
        astation_id: &str,
        (pairing_code, attempt_id): (String, String),
    ) -> Result<()> {
        let hostname = crate::auth::get_hostname();
        let atem_id = self.resolved_atem_id(&hostname);
        self.pairing_line("   Waiting for approval...");

        // Send pairing auth
        let mut auth_data = std::collections::HashMap::new();
        auth_data.insert("pairing_code".to_string(), pairing_code);
        auth_data.insert("pairing_attempt_id".to_string(), attempt_id);
        auth_data.insert("hostname".to_string(), hostname);
        auth_data.insert("display_name".to_string(), self.display_name());
        auth_data.insert("atem_id".to_string(), atem_id);

        let auth_msg = AstationMessage::StatusUpdate {
            status: "auth".to_string(),
            data: auth_data,
        };
        self.send_message(auth_msg).await?;

        // Wait for pairing response (longer timeout for user to approve)
        let response = tokio::time::timeout(
            Duration::from_secs(300), // 5 minutes for user to approve
            self.wait_for_auth_response(astation_id, GrantSave::Pairing)
        )
        .await
        .map_err(|_| anyhow!("Pairing timed out after 5 minutes"))??;

        match response {
            Some(AuthResponse::Authenticated) => {
                self.pairing_line("✅ Pairing approved!");
                Ok(())
            }
            Some(AuthResponse::Denied(msg)) => {
                self.pairing_line(&format!("❌ Pairing denied: {}", msg));
                Err(anyhow!("Pairing denied: {}", msg))
            }
            Some(AuthResponse::SessionExpired) => {
                Err(anyhow!("Unexpected session_expired during pairing"))
            }
            None => {
                Err(anyhow!("Connection closed during pairing"))
            }
        }
    }

    /// Build the non-interactive proof answering `challenge` with the saved
    /// session, and that session (`(session_id, token)`). `None` when there
    /// is no saved session for that Astation. Shared by the connect path and
    /// re-authentication over an open socket so the two can't drift.
    #[allow(clippy::type_complexity)]
    fn auth_proof(
        &self,
        challenge: &AuthChallenge,
    ) -> Result<Option<(AstationMessage, (String, String))>> {
        let astation_id = &challenge.astation_id;
        if !self.session_usable(astation_id) {
            return Ok(None);
        }
        let Some(session) = self.saved_session(astation_id)? else {
            return Ok(None);
        };
        let atem_id = self.device_atem_id();
        let proof = device_auth_proof(
            &session.token,
            &challenge.challenge,
            astation_id,
            &atem_id,
            &session.session_id,
        )?;
        let proof = AstationMessage::StatusUpdate {
            status: "auth".to_string(),
            data: std::collections::HashMap::from([
                ("session_id".to_string(), session.session_id.clone()),
                ("atem_id".to_string(), atem_id),
                ("proof".to_string(), proof),
            ]),
        };
        Ok(Some((proof, (session.session_id, session.token))))
    }

    /// Refresh the saved session's activity after a successful session proof.
    fn refresh_saved_session(&self, astation_id: &str) {
        let result = self.profile_sources().and_then(|src| {
            crate::records::PairingRecord::update_locked(&src.paths.pairing, astation_id, |record| {
                if let Some(session) = record.session.as_mut().filter(|s| s.is_valid()) {
                    session.last_activity = crate::memory::unlock::now_secs();
                }
            })
        });
        if let Err(error) = result {
            crate::diagnostics::warn(format!(
                "Warning: could not refresh saved Astation session: {error}"
            ));
        }
    }

    /// Answer an `auth_required` that arrives on an already-authenticated
    /// socket (Astation reconnected to the relay, which kept this socket).
    /// Only the pinned Astation is answered, and only non-interactively; the
    /// proof is queued without waiting.
    pub(crate) async fn answer_auth_required(&mut self, auth_required: &AstationMessage) -> Result<()> {
        let challenge = AuthChallenge::parse(auth_required)?;
        let pinned = self
            .pinned_astation_id()
            .ok_or_else(|| anyhow!("this connection never authenticated an Astation"))?;
        if challenge.astation_id != pinned {
            return Err(anyhow!(
                "Astation {} challenged a connection authenticated with {pinned}",
                challenge.astation_id
            ));
        }
        // Only for the pairing and session this connection authenticated
        // with: never answer with a replacement's session.
        self.guarded(|| Ok(()))?;
        let (proof, used) = self
            .auth_proof(&challenge)?
            .ok_or_else(|| {
                self.no_session(
                    SessionProblem::Missing,
                    "no saved session for this Astation",
                    "no saved session for this Astation; run `atem pair`",
                )
            })?;
        // A routed link is authenticated as the connect path does: later
        // checks compare against the session this proof used.
        if self.routed()
            && let Some(capture) = self.capture.as_mut()
        {
            capture.session = Some(used);
        }
        self.send_message(proof).await?;
        self.answered_challenge = Some((challenge.astation_id, challenge.challenge));
        Ok(())
    }

    /// True when `auth_required` repeats the challenge this socket already
    /// answered, from the same Astation (Astation re-sends a pending challenge
    /// when a hello races it). Answering a spent challenge would be denied.
    pub(crate) fn is_answered_challenge(&self, auth_required: &AstationMessage) -> bool {
        let AstationMessage::StatusUpdate { data, .. } = auth_required else { return false; };
        self.answered_challenge.as_ref().is_some_and(|(astation_id, challenge)| {
            data.get("astation_id") == Some(astation_id) && data.get("challenge") == Some(challenge)
        })
    }

    /// Keeps the saved session fresh (after a re-authentication, and while
    /// the link is in use; it expires after 7 days without activity), only
    /// while the pairing and session are still the ones this connection
    /// authenticated with (else nothing is touched).
    pub(crate) fn refresh_session(&self) -> Result<()> {
        self.guarded(|| {
            if let Some(astation_id) = self.connected_astation_id.as_deref() {
                self.refresh_saved_session(astation_id);
            }
            Ok(())
        })
    }

    /// Classify one message as an authentication response for `astation_id`.
    /// `None` when it is not one. A grant's new session is saved as `save`
    /// allows (only pairing starts a record; re-authentication saves none).
    pub(crate) fn auth_response(&self, msg: &AstationMessage, astation_id: &str, save: GrantSave) -> Result<Option<AuthResponse>> {
        Ok(self.auth_response_saving(msg, astation_id, save)?.map(|(response, _)| response))
    }

    /// `auth_response`, plus the granted session (`(session_id, token)`)
    /// when it was saved.
    #[allow(clippy::type_complexity)]
    fn auth_response_saving(&self, msg: &AstationMessage, astation_id: &str, save: GrantSave) -> Result<Option<(AuthResponse, Option<(String, String)>)>> {
        let AstationMessage::StatusUpdate { status, data } = msg else { return Ok(None); };
        let response = |response| Ok(Some((response, None)));
        match status.as_str() {
            "auth" => match data.get("status").map(String::as_str) {
                Some("granted") if save == GrantSave::Never => response(AuthResponse::Authenticated),
                Some("granted") => {
                    let session_id = data.get("session_id").ok_or_else(|| {
                        anyhow!("Pairing response missing session ID")
                    })?;
                    let token = data.get("token").ok_or_else(|| {
                        anyhow!("Pairing response missing session token")
                    })?;
                    let session = crate::records::SavedSession::new(
                        session_id.clone(),
                        token.clone(),
                        crate::auth::get_hostname(),
                    );

                    let saved = self.guarded(|| self.persist_session(astation_id, session, save))?;
                    let saved = saved.then(|| (session_id.clone(), token.clone()));
                    Ok(Some((AuthResponse::Authenticated, saved)))
                }
                Some("denied") => {
                    let msg = data.get("message")
                        .map(|s| s.as_str())
                        .unwrap_or("Unknown reason");
                    response(AuthResponse::Denied(msg.to_string()))
                }
                _ => Ok(None),
            },
            "authenticated" => {
                // Alternative authenticated message format
                self.guarded(|| Ok(()))?;
                response(AuthResponse::Authenticated)
            }
            "error" => Ok(data.get("message").map(|msg| {
                let lower = msg.to_ascii_lowercase();
                if lower.contains("expired") || lower.contains("pairing required") {
                    AuthResponse::SessionExpired
                } else {
                    AuthResponse::Denied(msg.clone())
                }
            }).map(|response| (response, None))),
            _ => Ok(None),
        }
    }

    /// Wait for auth response message and save the session if granted (as
    /// `save` allows).
    async fn wait_for_auth_response(&mut self, astation_id: &str, save: GrantSave) -> Result<Option<AuthResponse>> {
        while let Some(msg) = self.recv_message_async().await {
            // §R9.7b: the relay's verdict on this link's proof (its reader
            // checked it) counts after `auth_required` too: recorded, and an
            // `ok` ends the wait when it hands the authentication over.
            if let Some(wait) = self.route_wait.as_mut() {
                match msg {
                    AstationMessage::HostRouted => {
                        wait.verdict = Some(true);
                        if wait.hand_over {
                            return Ok(None);
                        }
                        continue;
                    }
                    AstationMessage::HostRouteRefused(ref code) => {
                        wait.verdict = Some(false);
                        self.connect_refusal = Some(code.clone());
                        continue;
                    }
                    // The connect is doomed (III.5): no more waiting for
                    // Astation's reply (review L6).
                    AstationMessage::HostRouteSuspended(ref text) => {
                        wait.verdict = Some(false);
                        self.connect_suspension = Some(text.clone());
                        return Ok(None);
                    }
                    _ => {}
                }
            }
            // The delegated host-work design III.5: the Station's notice
            // while Astation authenticates the link is the connect's, and
            // ends its wait.
            if let AstationMessage::ServiceSuspended(text) = msg {
                self.connect_suspension = Some(text);
                return Ok(None);
            }
            if let Some((response, saved)) = self.auth_response_saving(&msg, astation_id, save)? {
                // A grant saved a new session (under the captured pairing):
                // later checks compare against that one. One kept in memory
                // only leaves the capture as it was.
                if let (Some(saved), Some(capture)) = (saved, self.capture.as_mut()) {
                    capture.session = Some(saved);
                }
                return Ok(Some(response));
            }
            // Ignore other messages during auth
        }
        Ok(None) // Connection closed
    }

    /// Wait for a message matching the predicate
    async fn wait_for_message<F>(&mut self, predicate: F) -> Option<AstationMessage>
    where
        F: Fn(&AstationMessage) -> bool,
    {
        while let Some(msg) = self.recv_message_async().await {
            if predicate(&msg) {
                return Some(msg);
            }
            // The Station's suspension (III.5) is the connect's, never
            // dropped with the waits' other messages.
            if let AstationMessage::HostRouteSuspended(text) | AstationMessage::ServiceSuspended(text) = &msg {
                self.connect_suspension = Some(text.clone());
            }
        }
        None
    }

    /// A message as raw JSON text ([`AstationMessage::SessionWire`]).
    pub fn try_send_wire(&self, text: String) -> Result<()> {
        self.sender.as_ref().ok_or_else(|| anyhow!("Not connected to Astation"))?
            .send(OutboundMessage { message: AstationMessage::SessionWire(text), delivered: None })
            .map_err(|e| anyhow!("Failed to send message: {}", e))
    }

    pub(crate) fn try_send_wire_receipt(&self, text: String) -> Result<DeliveryReceipt> {
        let (delivered, receipt) = tokio::sync::oneshot::channel();
        self.sender.as_ref().ok_or_else(|| anyhow!("Not connected to Astation"))?
            .send(OutboundMessage { message: AstationMessage::SessionWire(text), delivered: Some(delivered) })
            .map_err(|_| anyhow!("Astation transport closed"))?;
        Ok(receipt)
    }

    /// An r9 channel envelope for the link (§R9.7a). `false` when the link
    /// is gone or already holds `CHANNEL_INFLIGHT_BYTES` of unwritten
    /// envelopes: the caller keeps it queued and tries again.
    /// Channel envelopes handed to the link and not written yet (bytes).
    pub(crate) fn channel_unwritten(&self) -> usize {
        self.channel_inflight.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn try_send_channel(&self, text: String) -> bool {
        use std::sync::atomic::Ordering;
        let Some(sender) = self.sender.as_ref() else { return false };
        let len = text.len();
        if self.channel_inflight.load(Ordering::Relaxed) + len > CHANNEL_INFLIGHT_BYTES
            && self.channel_inflight.load(Ordering::Relaxed) > 0
        {
            return false;
        }
        self.channel_inflight.fetch_add(len, Ordering::Relaxed);
        let outbound = OutboundMessage { message: AstationMessage::Channel(text), delivered: None };
        if sender.send(outbound).is_err() {
            self.channel_inflight.fetch_sub(len, Ordering::Relaxed);
            return false;
        }
        true
    }

    pub async fn send_message(&self, message: AstationMessage) -> Result<()> {
        if let Some(sender) = &self.sender {
            sender
                .send(OutboundMessage { message, delivered: None })
                .map_err(|e| anyhow!("Failed to send message: {}", e))?;
        } else {
            return Err(anyhow!("Not connected to Astation"));
        }
        Ok(())
    }

    /// Queues `message` and returns its delivery receipt, which resolves once
    /// the writer has written the frame (or failed to); the caller polls it
    /// instead of waiting (`send_message_flushed` waits).
    pub(crate) fn send_message_with_receipt(&self, message: AstationMessage) -> Result<DeliveryReceipt> {
        let sender = self.sender.as_ref().ok_or_else(|| anyhow!("Not connected to Astation"))?;
        let (delivered, receipt) = tokio::sync::oneshot::channel();
        sender.send(OutboundMessage { message, delivered: Some(delivered) })
            .map_err(|_| anyhow!("WebSocket writer closed before delivery"))?;
        Ok(receipt)
    }

    /// Sends and waits (at most 5 s) until the writer has written the frame,
    /// so a client dropped right after doesn't lose it.
    pub(crate) async fn send_message_flushed(&self, message: AstationMessage) -> Result<()> {
        let receipt = self.send_message_with_receipt(message)?;
        tokio::time::timeout(Duration::from_secs(5), receipt).await
            .map_err(|_| anyhow!("WebSocket delivery timed out; retry this command"))?
            .map_err(|_| anyhow!("WebSocket writer closed before delivery"))?
            .map_err(|error| anyhow!(error))
    }

    /// Non-blocking: returns a message if one is already queued, None otherwise.
    /// Sets `is_ws_closed()` to true when the WebSocket channel is dropped.
    pub fn recv_message(&mut self) -> Option<AstationMessage> {
        if let Some(receiver) = &mut self.receiver {
            match receiver.try_recv() {
                Ok(msg) => Some(msg),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => None,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    self.ws_closed = true;
                    None
                }
            }
        } else {
            None
        }
    }

    /// Returns true once the link is down and nothing it decoded is left to
    /// read: `recv_message()` found the channel closed, or a transport task
    /// (reader or writer) ended and its queue is empty. What the reader
    /// queued before the socket closed (a `deviceVerified` just before the
    /// Station's close) is still read, in order, before the link counts as
    /// down; a caller that reads at most so many a pass leaves the rest to
    /// its next pass.
    pub fn is_ws_closed(&self) -> bool {
        link_down(
            self.ws_closed,
            || self.transport_ended(),
            || self.receiver.as_ref().is_none_or(|r| r.is_empty()),
        )
    }

    /// The socket is gone: `recv_message()` found the channel closed, or a
    /// transport task (reader or writer) ended, whatever the reader queued
    /// before it.
    pub(crate) fn transport_ended(&self) -> bool {
        self.ws_closed || self.transport_tasks.iter().any(|task| task.is_finished())
    }

    /// Blocking: waits until a message arrives (for CLI use only, not the TUI loop).
    pub async fn recv_message_async(&mut self) -> Option<AstationMessage> {
        if let Some(receiver) = &mut self.receiver {
            receiver.recv().await
        } else {
            None
        }
    }

    /// `atem pair`'s room: registers with the Station (`POST /api/pair`) and
    /// joins the room of the code it hands out (no authentication there).
    /// Returns the code, which the caller shows.
    pub async fn open_pairing_room(&mut self, station_url: &str) -> Result<String> {
        // Register with relay → get pairing code (5s timeout)
        let code = tokio::time::timeout(
            Duration::from_secs(5),
            self.register_pair(station_url),
        )
        .await
        .map_err(|_| anyhow!("Relay registration timed out"))??;

        let ws_scheme = if station_url.starts_with("https://") {
            station_url.replace("https://", "wss://")
        } else {
            station_url.replace("http://", "ws://")
        };
        // The same stable atem_id as the identity link that follows: Astation
        // pins the room's host and matches it (token-free pairing v1).
        let hostname = hostname::get()
            .map(|h| h.to_string_lossy().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        let atem_id = self.resolved_atem_id(&hostname);
        let ws_url = relay_ws_url(&ws_scheme, &code, &atem_id);
        self.connect_raw(&ws_url).await?;
        Ok(code)
    }

    /// Connects to the paired Astation's identity room on the Station at
    /// `relay_url`: `hello`, then Astation's authentication with the saved
    /// session, or the relay's route ([`Self::authenticate_or_route`]). Only
    /// a client that continues a pairing attempt (`with_pairing_attempt`)
    /// pairs.
    pub async fn connect_relay_identity(
        &mut self,
        relay_url: &str,
        identity_code: &str,
    ) -> Result<()> {
        let ws_scheme = if relay_url.starts_with("https://") {
            relay_url.replace("https://", "wss://")
        } else {
            relay_url.replace("http://", "ws://")
        };

        // atem_id lets the relay distinguish multiple Atems in the same room.
        // Generated once from hostname + instance id and frozen in config.toml,
        // so it's stable across restarts (and hostname changes) and unique so two
        // machines that share a hostname don't collide. See build_atem_id.
        let (hostname, atem_id) = self.link_identity();

        let ws_url = relay_ws_url(&ws_scheme, identity_code, &atem_id);
        self.route_link = Some((identity_code.to_string(), atem_id.clone()));
        self.routed = None;
        self.connect_refusal = None;
        self.connect_raw(&ws_url).await?;

        // Send hello to announce ourselves and trigger Astation to send credentials
        let mut hello_data = std::collections::HashMap::new();
        hello_data.insert("hostname".to_string(), hostname.clone());
        hello_data.insert("display_name".to_string(), self.display_name());

        let result = async {
            self.send_message(AstationMessage::StatusUpdate {
                status: "hello".to_string(),
                data: hello_data,
            })
            .await?;

            self.authenticate_or_route(
                identity_code,
                Duration::from_secs(10),
                Duration::from_secs(300),
            )
            .await
        }
        .await;
        // The delegated host-work design III.5: a suspension read while
        // the link was being authenticated fails the connect, typed, with
        // its text (even if Astation accepted the link meanwhile: the
        // Station closes it).
        // Else the relay refused the route while Astation authenticated the
        // link, and the connect failed: with the refusal. The relay closes
        // the socket after it, so Astation's reply never came, and what the
        // authentication then says (no session, falling through to pairing)
        // isn't the cause.
        let refusal = self.connect_refusal.take();
        let result = match (self.connect_suspension.take(), refusal, result) {
            (Some(text), _, _) => Err(anyhow::Error::new(ServiceSuspendedError {
                text,
                origin: atem_client::station_route::normalize_relay(relay_url).ok(),
            })),
            (None, Some(code), Err(_)) => Err(anyhow::Error::new(RouteRefusedError::new(code))),
            (None, _, result) => result,
        };
        let result = match result.map_err(anyhow::Error::downcast::<RouteRefusedError>) {
            Ok(()) => Ok(()),
            Err(Ok(mut refused)) => {
                if refused.code == "unknown_host" {
                    refused.removal = self.read_removal(REMOVAL_READ).await;
                }
                Err(refused.into())
            }
            Err(Err(error)) => Err(error),
        };
        if result.is_err() {
            self.abort_transport();
        } else {
            self.relay_label = Some(relay_label(relay_url, &atem_id));
            self.relay_origin = Some(atem_client::station_route::normalize_relay(relay_url)
                .unwrap_or_else(|_| relay_url.trim_end_matches('/').to_owned()));
        }
        result
    }

    /// The device list after this host's head, on a link the Station
    /// refused `unknown_host` (designs/projects.md §10): the entries up to
    /// the one that removed this host, as many pages as it answers `within`.
    /// Nothing is judged here: the runtime applies them as any carriage.
    async fn read_removal(&mut self, within: Duration) -> Vec<Vec<atem_client::SignedObject>> {
        use crate::session_protocol::r9::route::RouteState;
        use atem_client::control::{MembershipFetch, MembershipFetchResult};
        use atem_client::membership::Entry;
        let head = self.host_route.as_ref().and_then(|handle| {
            match &*handle.lock().unwrap_or_else(|e| e.into_inner()) {
                RouteState::Ready { id, .. } => Some(id.head.seq),
                _ => None,
            }
        });
        let Some(mut after) = head else {
            return Vec::new();
        };
        let until = tokio::time::Instant::now() + within;
        let mut pages = Vec::new();
        // Each page goes further, and a list holds at most `MAX_ENTRIES`.
        while after < atem_client::membership::MAX_ENTRIES {
            let sent = MembershipFetch { after }
                .to_json()
                .is_ok_and(|fetch| self.try_send_wire(fetch.to_string()).is_ok());
            if !sent {
                break;
            }
            let answer = async {
                while let Some(message) = self.recv_message_async().await {
                    if let AstationMessage::Relay(text, _) = message
                        && let Ok(result) = MembershipFetchResult::decode(text.as_bytes())
                    {
                        return Some(result);
                    }
                }
                None
            };
            let Ok(Some(result)) = tokio::time::timeout_at(until, answer).await else {
                break;
            };
            let last = result.entries.last().and_then(|entry| Entry::parse(entry.clone()).ok());
            pages.push(result.entries);
            match last.map(|entry| entry.seq) {
                Some(seq) if seq > after && seq < result.head.seq => after = seq,
                _ => break,
            }
        }
        pages.retain(|page| !page.is_empty());
        pages
    }

    /// Register with the relay service and get a pairing code.
    async fn register_pair(&self, station_url: &str) -> Result<String> {
        let hostname = hostname::get()
            .map(|h| h.to_string_lossy().to_string())
            .unwrap_or_else(|_| "unknown".to_string());

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let resp = client
            .post(format!("{}/api/pair", station_url))
            .json(&serde_json::json!({"hostname": hostname, "display_name": self.display_name()}))
            .send()
            .await
            .map_err(|e| anyhow!("Failed to register with relay: {}", e))?;

        if !resp.status().is_success() {
            return Err(anyhow!(
                "Relay returned status {}",
                resp.status()
            ));
        }

        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| anyhow!("Failed to parse relay response: {}", e))?;

        body.get("code")
            .and_then(|c| c.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| anyhow!("Relay response missing 'code' field"))
    }
}

/// What `capture_sent_for_test` kept of the messages handed to the link.
#[cfg(test)]
pub(crate) struct SentForTest {
    rx: mpsc::UnboundedReceiver<OutboundMessage>,
}

#[cfg(test)]
impl SentForTest {
    /// The raw texts (`try_send_wire`'s) handed to the link
    /// since the last call, in order; other messages are skipped.
    pub(crate) fn texts(&mut self) -> Vec<String> {
        let mut texts = Vec::new();
        while let Ok(outbound) = self.rx.try_recv() {
            if let AstationMessage::SessionWire(text) = outbound.message {
                texts.push(text);
            }
        }
        texts
    }
}

impl Drop for AstationClient {
    fn drop(&mut self) {
        self.abort_transport();
    }
}

type HmacSha256 = Hmac<Sha256>;

/// [`AstationClient::is_ws_closed`]: down once the transport `ended` and
/// its queue is `drained`, read in that order. A reader task that finished
/// made all its sends first, so a queue read empty after it is empty for
/// good; read the other way, the reader could queue its last message and
/// finish between the two reads, and the link would be called down with it
/// still queued.
fn link_down(
    ws_closed: bool,
    ended: impl FnOnce() -> bool,
    drained: impl FnOnce() -> bool,
) -> bool {
    ws_closed || (ended() && drained())
}

pub(crate) fn device_auth_proof(
    token: &str,
    challenge: &str,
    astation_id: &str,
    atem_id: &str,
    session_id: &str,
) -> Result<String> {
    let canonical = format!(
        "astation-auth-v2\n{}\n{}\n{}\n{}",
        challenge, astation_id, atem_id, session_id
    );
    let mut mac = <HmacSha256 as Mac>::new_from_slice(token.as_bytes())
        .map_err(|_| anyhow!("Invalid device authentication key"))?;
    mac.update(canonical.as_bytes());
    Ok(mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{:02x}", byte))
        .collect())
}

/// Build the relay WebSocket URL. `relay_base` is the ws/wss scheme + host
/// (e.g. `wss://relay.example`); `identity_code` is ASCII, and so is
/// `atem_id` (`[A-Za-z0-9-]` only: `atem_client::identity::atem_id_ok`), so
/// both go into the query as they are.
fn relay_ws_url(relay_base: &str, identity_code: &str, atem_id: &str) -> String {
    debug_assert!(atem_id.is_ascii(), "{atem_id}");
    format!("{relay_base}/ws?role=atem&code={identity_code}&atem_id={atem_id}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// The longest a "wait until" helper waits. A passing run never gets near
    /// it; a slow runner (the Intel macOS CI one takes ~340 s for ~45 s of
    /// tests) needs the slack, and a hung test still ends.
    const WAIT: Duration = Duration::from_secs(60);

    /// §R9.9: the relay's `push_ack` (any `{"type":"relay",…}`) is kept
    /// raw for the runtime's r9 push; nothing else is taken for one.
    #[test]
    fn relay_messages_are_told_by_their_type() {
        assert!(is_relay_message(r#"{"type":"relay","op":"push_ack","acks":[]}"#, true));
        assert!(!is_relay_message(r#"{"type":"session","data":{"op":"relay"}}"#, true));
        assert!(!is_relay_message(r#"{"op":"push_ack"}"#, true));
        assert!(!is_relay_message("not json", true));
        // Task 33 review m2: nesting past serde's depth is still a relay
        // message (its top-level `type` read with no recursion), so a
        // Station page nested that deep reaches the Station link's reader.
        let deep = format!(
            r#"{{"type":"relay","op":"control_sync_result","records":{}1{}}}"#,
            "[".repeat(300),
            "]".repeat(300)
        );
        assert!(is_relay_message(&deep, true));
        // On the runtime's link (`runtime_link`), a Station page cut
        // short (or with a duplicate key) still goes to the Station link;
        // another relay message that doesn't read doesn't. On any other link
        // (ruling T33c, N1) neither does: dropped unread, taking no relay
        // slot.
        let cut = r#"{"type":"relay","op":"control_sync_result","records":[{"#;
        let twice = r#"{"type":"relay","type":"relay","op":"heads","feeds":[]}"#;
        let ack = r#"{"type":"relay","type":"relay","op":"push_ack","acks":[]}"#;
        assert!(is_relay_message(cut, true));
        assert!(is_relay_message(twice, true));
        assert!(!is_relay_message(ack, true));
        for text in [cut, twice, ack] {
            assert!(!is_relay_message(text, false), "{text}");
        }
        // A mailbox page and a custody answer that don't read reach the
        // Station link too (a Station fault there), on the runtime's link
        // only.
        let page = r#"{"type":"relay","type":"relay","op":"mailbox_sync_result","objects":[]}"#;
        let answer = r#"{"type":"relay","type":"relay","op":"custody_put_result","outcome":"stored"}"#;
        for text in [page, answer] {
            assert!(is_relay_message(text, true), "{text}");
            assert!(!is_relay_message(text, false), "{text}");
        }
        assert!(AstationClient::new().for_runtime().runtime_link);
        assert!(!AstationClient::new().runtime_link);
        assert!(!is_relay_message(&format!(r#"{{"type":"session","x":{}1{}}}"#, "[".repeat(300), "]".repeat(300)), true));
    }

    /// A test relay that sends a `host_challenge` for `room` first, then
    /// returns the challenge and the first `host_route` Atem sends (none
    /// within 1.5 s: `None`); it then closes the socket.
    async fn challenging_relay(
        room: &'static str,
    ) -> (String, tokio::task::JoinHandle<(atem_client::host_route::HostChallenge, Option<String>)>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let challenge = atem_client::host_route::HostChallenge::new(room);
            socket.send(Message::Text(challenge.to_json().to_string())).await.unwrap();
            let answer = tokio::time::timeout(Duration::from_millis(1_500), async {
                while let Some(Ok(frame)) = socket.next().await {
                    if let Message::Text(text) = frame
                        && text.contains("\"host_route\"")
                    {
                        return Some(text);
                    }
                }
                None
            })
            .await
            .ok()
            .flatten();
            let _ = socket.close(None).await;
            (challenge, answer)
        });
        (format!("http://{address}"), server)
    }

    /// A test relay that challenges for `room`, waits for Atem's proof,
    /// answers it with `reply` and closes the socket.
    async fn answering_relay(room: &'static str, reply: String) -> (String, tokio::task::JoinHandle<bool>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let challenge = atem_client::host_route::HostChallenge::new(room);
            socket.send(Message::Text(challenge.to_json().to_string())).await.unwrap();
            let proved = tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(Ok(frame)) = socket.next().await {
                    if let Message::Text(text) = frame
                        && text.contains("\"host_route\"")
                    {
                        return true;
                    }
                }
                false
            })
            .await
            .unwrap_or(false);
            let _ = socket.send(Message::Text(reply)).await;
            let _ = socket.close(None).await;
            proved
        });
        (format!("http://{address}"), server)
    }

    /// The route state of a pinned host (`host-1` at its list's head).
    fn ready_route() -> crate::session_protocol::r9::route::RouteHandle {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route::{self, RouteIdentity, RouteState};
        let mut log = TestLog::genesis("acct-1", &secret("ws astation"));
        log.add_host("host-1", 1, &secret("ws host"));
        let handle = route::new_handle();
        route::set(
            &handle,
            RouteState::Ready {
                held: false,
                id: RouteIdentity {
                    account_id: "acct-1".into(),
                    genesis_hash: log.log.genesis_hash(),
                    host_id: "host-1".into(),
                    head: log.log.head(),
                    chain: std::sync::Arc::new(log.log.entries().iter().map(|e| e.hash()).collect()),
                },
                key: std::sync::Arc::new(crate::session_protocol::r9::HostKey::new(&secret(
                    "ws host",
                ))),
            },
        );
        handle
    }

    /// designs/projects.md §10: on the link a Station refused
    /// `unknown_host`, the entries after this host's head come with the
    /// refusal, page by page; none from a Station that closes it at once.
    #[tokio::test]
    async fn a_removed_host_reads_its_removal_on_the_refused_link() {
        use crate::session_protocol::membership::r9log::{MAC, TestLog, secret};
        use atem_client::control::{MembershipFetch, MembershipFetchResult};
        use atem_client::host_route::HostChallenge;
        use atem_client::membership::entry::Action;
        let mut log = TestLog::genesis("acct-1", &secret("ws astation"));
        log.add_host("host-1", 1, &secret("ws host"));
        log.add_native("dev-phone", &["view"]);
        log.append(MAC, Action::RemoveHost { host_id: "host-1".into() });
        let page = |after: usize| {
            let entries = vec![log.entries[after].object().clone()];
            let result = MembershipFetchResult { head: log.log.head(), entries };
            (after as u64, result)
        };
        for pages in [vec![page(2), page(3)], vec![]] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let answers = pages.clone();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
                let challenge = HostChallenge::new("mac-room").to_json().to_string();
                socket.send(Message::Text(challenge)).await.unwrap();
                let mut answers = answers.into_iter();
                while let Some(Ok(frame)) = socket.next().await {
                    let Message::Text(text) = frame else { continue };
                    let reply = if text.contains("\"host_route\"") {
                        r#"{"type":"relay","op":"host_route_refused","v":1,"code":"unknown_host"}"#.to_string()
                    } else if text.contains("membership_fetch") {
                        let Some((after, result)) = answers.next() else { break };
                        assert_eq!(MembershipFetch::decode(text.as_bytes()).unwrap().after, after);
                        result.to_json().unwrap().to_string()
                    } else {
                        continue;
                    };
                    socket.send(Message::Text(reply)).await.unwrap();
                }
            });
            let (state, client) = isolated_client("hosta-0000000-1a2b3c4d");
            let _profile = crate::test_profile::use_dir(state.path());
            let mut client = client.with_host_route(ready_route());
            let error = client
                .connect_relay_identity(&base, "mac-room")
                .await
                .expect_err("refused");
            let refused = error.downcast_ref::<RouteRefusedError>().unwrap();
            assert_eq!(refused.code, "unknown_host");
            let told: Vec<_> = pages.into_iter().map(|(_, page)| page.entries).collect();
            assert_eq!(refused.removal, told);
            server.await.unwrap();
        }
    }

    /// The whole read has one bound, whatever each page takes: a host that
    /// is refused waits no longer for a slow Station than for a silent one.
    #[tokio::test]
    async fn a_slow_station_does_not_stretch_the_read_of_the_removal() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use atem_client::control::{MembershipFetch, MembershipFetchResult};
        use atem_client::host_route::{HostChallenge, RelayReply};
        const PAGES: usize = 6;
        const EACH: Duration = Duration::from_millis(200);
        let mut log = TestLog::genesis("acct-1", &secret("ws astation"));
        log.add_host("host-1", 1, &secret("ws host"));
        let handle = crate::session_protocol::r9::route::new_handle();
        crate::session_protocol::r9::route::set(&handle, route_ready(&log, "ws host"));
        let ok = RelayReply::Ok { host_id: "host-1".into(), head: log.log.head() };
        let ok = ok.to_json().to_string();
        for page in 0..PAGES {
            log.add_native(&format!("dev-phone-{page}"), &["view"]);
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let challenge = HostChallenge::new("mac-room").to_json().to_string();
            socket.send(Message::Text(challenge)).await.unwrap();
            while let Some(Ok(frame)) = socket.next().await {
                let Message::Text(text) = frame else { continue };
                let reply = if text.contains("\"host_route\"") {
                    ok.clone()
                } else if text.contains("membership_fetch") {
                    tokio::time::sleep(EACH).await;
                    let after = MembershipFetch::decode(text.as_bytes()).unwrap().after as usize;
                    let entries = vec![log.entries[after].object().clone()];
                    let page = MembershipFetchResult { head: log.log.head(), entries };
                    page.to_json().unwrap().to_string()
                } else {
                    continue;
                };
                if socket.send(Message::Text(reply)).await.is_err() {
                    break;
                }
            }
        });
        let (state, client) = isolated_client("hosta-0000000-1a2b3c4d");
        let _profile = crate::test_profile::use_dir(state.path());
        let mut client = client.with_host_route(handle);
        client.connect_relay_identity(&base, "mac-room").await.unwrap();
        // More than one page takes, and less than all of them.
        let pages = client.read_removal(EACH * 3).await;
        assert!(pages.len() < PAGES, "{}", pages.len());
        client.abort_transport();
        server.abort();
    }

    /// The delegated host-work design III.5 (Atem's proposal, #120 7207832274,
    /// agreed with Astation, #120 7212501350 and 7213560895): the Station's
    /// `service_suspended` refusal of the relay link's proof, or its notice
    /// before Astation authenticated the link, fails the connect typed, with
    /// the Station's text and origin; a verifier code's refusal and a malformed
    /// suspension (a blank text included) are no suspension: the connect fails
    /// as for any unreadable reply, with no text recorded.
    #[tokio::test]
    async fn a_suspended_route_fails_the_relay_connect_with_its_text() {
        use atem_client::host_route::{HostRouteRefusal, RelayReply};
        const TEXT: &str = "service suspended: account disabled at Agora.Build";
        let (state, client) = isolated_client("hosta-0000000-1a2b3c4d");
        let _profile = crate::test_profile::use_dir(state.path());
        let mut client = client.with_host_route(ready_route());
        let notice = atem_client::station_notice::ServiceSuspended::new(TEXT).unwrap();
        for reply in [
            RelayReply::suspended(TEXT).unwrap().to_json().to_string(),
            notice.to_json().to_string(),
        ] {
            let (base, server) = answering_relay("mac-room", reply.clone()).await;
            let error = client
                .connect_relay_identity(&base, "mac-room")
                .await
                .expect_err("refused");
            assert!(server.await.unwrap(), "the proof went out");
            let suspended = error
                .downcast_ref::<ServiceSuspendedError>()
                .unwrap_or_else(|| panic!("{reply}: {error:#}"));
            assert_eq!(suspended.text, TEXT);
            assert_eq!(
                suspended.origin,
                atem_client::station_route::normalize_relay(&base).ok()
            );
            assert!(!client.routed());
        }
        for reply in [
            RelayReply::refused(&HostRouteRefusal::UnknownHost).to_json().to_string(),
            r#"{"type":"relay","op":"host_route_refused","v":1,"code":"service_suspended"}"#.to_string(),
            r#"{"type":"relay","op":"service_suspended","v":1,"text":""}"#.to_string(),
            // A blank text (#120 7213560895 item 3), in both forms.
            r#"{"type":"relay","op":"host_route_refused","v":1,"code":"service_suspended","text":" "}"#.to_string(),
            r#"{"type":"relay","op":"service_suspended","v":1,"text":"\u3000\u00a0"}"#.to_string(),
        ] {
            let (base, server) = answering_relay("mac-room", reply.clone()).await;
            let error = client
                .connect_relay_identity(&base, "mac-room")
                .await
                .expect_err("not connected");
            server.await.unwrap();
            assert!(error.downcast_ref::<ServiceSuspendedError>().is_none(), "{reply}");
        }
    }

    /// A test relay that challenges for `room`, waits for Atem's proof,
    /// answers it with `reply`, then keeps the socket 500 ms and returns
    /// every `host_features` Atem sent after the proof (#120 7428460136).
    async fn announcement_relay(
        room: &'static str,
        reply: String,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let challenge = atem_client::host_route::HostChallenge::new(room);
            socket
                .send(Message::Text(challenge.to_json().to_string()))
                .await
                .unwrap();
            let mut announced = Vec::new();
            let proved = tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(Ok(frame)) = socket.next().await {
                    if let Message::Text(text) = frame {
                        if atem_client::host_features::is_host_features(&text) {
                            announced.push(text);
                        } else if text.contains("\"host_route\"") {
                            return true;
                        }
                    }
                }
                false
            })
            .await
            .unwrap_or(false);
            assert!(proved, "the proof went out");
            assert!(announced.is_empty(), "nothing before the verdict");
            let _ = socket.send(Message::Text(reply)).await;
            let _ = tokio::time::timeout(Duration::from_millis(500), async {
                while let Some(Ok(frame)) = socket.next().await {
                    if let Message::Text(text) = frame
                        && atem_client::host_features::is_host_features(&text)
                    {
                        announced.push(text);
                    }
                }
            })
            .await;
            let _ = socket.close(None).await;
            announced
        });
        (format!("http://{address}"), server)
    }

    /// #120 7428460136 on the relay: a relay identity link whose proof the
    /// relay verified (`host_route_ok`, the link routed) sends one
    /// `host_features` listing `host.senders` and `host.native_mail` on that
    /// socket; after a refusal or a `service_suspended` refusal nothing.
    #[tokio::test]
    async fn a_relay_link_announces_host_features_after_its_verified_proof() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route;
        use atem_client::host_features::{HOST_NATIVE_MAIL, HOST_SENDERS, HostFeatures};
        use atem_client::host_route::{HostRouteRefusal, RelayReply};
        let mut log = TestLog::genesis("acct-1", &secret("ws astation"));
        log.add_host("host-1", 1, &secret("ws host"));
        let handle = route::new_handle();
        route::set(&handle, route_ready(&log, "ws host"));
        let ok = RelayReply::Ok {
            host_id: "host-1".into(),
            head: log.log.head(),
        }
        .to_json()
        .to_string();
        let (state, client) = isolated_client("hosta-0000000-1a2b3c4d");
        let _profile = crate::test_profile::use_dir(state.path());
        let mut client = client.with_host_route(handle);
        // Verified: routed, and announced once on that socket.
        let (base, server) = announcement_relay("mac-room", ok.clone()).await;
        client
            .connect_relay_identity(&base, "mac-room")
            .await
            .unwrap();
        assert!(client.routed());
        let announced = server.await.unwrap();
        let both = HostFeatures::new(&[HOST_SENDERS, HOST_NATIVE_MAIL]).unwrap();
        assert_eq!(announced, vec![both.to_json()]);
        // What the Station link reads of the socket (designs/offline-
        // tasks.md §3.7): the proof, and one announcement.
        assert_eq!(
            client.route_contact(),
            route::RouteContact {
                proofs: 1,
                retirements: 1,
                announced: 1,
                announced_proof: 1,
                announced_retirements: 1
            }
        );
        // Refused, or suspended: nothing.
        for reply in [
            RelayReply::refused(&HostRouteRefusal::UnknownHost)
                .to_json()
                .to_string(),
            RelayReply::suspended("service suspended: account disabled at Agora.Build")
                .unwrap()
                .to_json()
                .to_string(),
        ] {
            let (base, server) = announcement_relay("mac-room", reply.clone()).await;
            assert!(
                client
                    .connect_relay_identity(&base, "mac-room")
                    .await
                    .is_err()
            );
            assert_eq!(server.await.unwrap(), Vec::<String>::new(), "{reply}");
            assert_eq!(client.route_contact().announced, 0, "{reply}");
        }
    }

    /// §R9.7b: a relay identity link answers the relay's `host_challenge` as
    /// it arrives, before (and without) any Astation authentication, with a
    /// proof the shared verifier accepts; with no device list, or on a link
    /// that isn't a relay identity link, nothing is sent.
    #[tokio::test]
    async fn a_relay_identity_link_answers_the_host_challenge_before_authentication() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route::{self, RouteIdentity, RouteState};
        use atem_client::host_route::verify_host_route_message;
        let mut log = TestLog::genesis("acct-1", &secret("ws astation"));
        log.add_host("host-1", 1, &secret("ws host"));
        let handle = route::new_handle();
        route::set(
            &handle,
            RouteState::Ready {
                held: false,
                id: RouteIdentity {
                    account_id: "acct-1".into(),
                    genesis_hash: log.log.genesis_hash(),
                    host_id: "host-1".into(),
                    head: log.log.head(),
                    chain: std::sync::Arc::new(log.log.entries().iter().map(|e| e.hash()).collect()),
                },
                key: std::sync::Arc::new(crate::session_protocol::r9::HostKey::new(&secret(
                    "ws host",
                ))),
            },
        );
        let (state, client) = isolated_client("hosta-0000000-1a2b3c4d");
        let _profile = crate::test_profile::use_dir(state.path());
        let mut client = client.with_host_route(handle.clone());
        let (base, server) = challenging_relay("mac-room").await;
        // No Astation answers: the connect fails, the proof went out.
        assert!(client.connect_relay_identity(&base, "mac-room").await.is_err());
        let (challenge, answer) = server.await.unwrap();
        let answer = answer.expect("the host answered the challenge");
        let route = verify_host_route_message(
            &log.log,
            answer.as_bytes(),
            &challenge.nonce,
            "mac-room",
            "hosta-0000000-1a2b3c4d",
        )
        .unwrap();
        assert_eq!(route.host_id, "host-1");
        assert_eq!(route.head, log.log.head());

        // Another room than the link's: no answer.
        let (base, server) = challenging_relay("another-room").await;
        assert!(client.connect_relay_identity(&base, "mac-room").await.is_err());
        assert_eq!(server.await.unwrap().1, None);

        // No device list: no answer.
        route::set(&handle, RouteState::Off("no device list"));
        let (base, server) = challenging_relay("mac-room").await;
        assert!(client.connect_relay_identity(&base, "mac-room").await.is_err());
        assert_eq!(server.await.unwrap().1, None);

        // A link that isn't a relay identity link (connect_raw alone) never
        // answers, even with a device list.
        route::set(
            &handle,
            RouteState::Ready {
                held: false,
                id: RouteIdentity {
                    account_id: "acct-1".into(),
                    genesis_hash: log.log.genesis_hash(),
                    host_id: "host-1".into(),
                    head: log.log.head(),
                    chain: std::sync::Arc::new(log.log.entries().iter().map(|e| e.hash()).collect()),
                },
                key: std::sync::Arc::new(crate::session_protocol::r9::HostKey::new(&secret(
                    "ws host",
                ))),
            },
        );
        let (base, server) = challenging_relay("mac-room").await;
        client.connect_raw(&base.replace("http://", "ws://")).await.unwrap();
        assert_eq!(server.await.unwrap().1, None);
        // And the challenge never reaches the App as a relay message.
        assert!(!matches!(
            client.recv_message_async().await,
            Some(AstationMessage::Relay(..))
        ));
    }

    /// The re-review's F4: a relay link's reader stamps each Station
    /// message with the route counts on its socket as it reads it, in order
    /// with the route events it counts itself: a `heads` read after this
    /// host's announcement carries it, one read after a fresh challenge
    /// carries the retirement, whenever the App and the broker get to them.
    #[tokio::test]
    async fn a_relay_links_reader_stamps_each_station_message_with_its_routes_counts() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route::{self, RouteContact};
        use atem_client::host_route::{HostChallenge, RelayReply};
        let mut log = TestLog::genesis("acct-1", &secret("ws astation"));
        log.add_host("host-1", 1, &secret("ws host"));
        let handle = route::new_handle();
        route::set(&handle, route_ready(&log, "ws host"));
        let ok = RelayReply::Ok {
            host_id: "host-1".into(),
            head: log.log.head(),
        }
        .to_json()
        .to_string();
        let (state, client) = isolated_client("hosta-0000000-1a2b3c4d");
        let _profile = crate::test_profile::use_dir(state.path());
        let mut client = client.with_host_route(handle);
        let heads = |n: u64| format!(r#"{{"type":"relay","op":"heads","v":1,"n":{n}}}"#);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let challenge = HostChallenge::new("mac-room").to_json().to_string();
            socket.send(Message::Text(challenge)).await.unwrap();
            // The proof, the ok, then this host's announcement.
            let mut waiting_for_proof = true;
            while let Some(Ok(frame)) = socket.next().await {
                let Message::Text(text) = frame else { continue };
                if waiting_for_proof && text.contains("\"host_route\"") {
                    waiting_for_proof = false;
                    socket.send(Message::Text(ok.clone())).await.unwrap();
                } else if atem_client::host_features::is_host_features(&text) {
                    break;
                }
            }
            // A `heads` after the announcement, a fresh challenge (too
            // early: ignored, its retirement counted), a `heads` after it.
            socket.send(Message::Text(heads(1))).await.unwrap();
            let fresh = HostChallenge::new("mac-room").to_json().to_string();
            socket.send(Message::Text(fresh)).await.unwrap();
            socket.send(Message::Text(heads(2))).await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
            let _ = socket.close(None).await;
        });
        client
            .connect_relay_identity(&format!("http://{address}"), "mac-room")
            .await
            .unwrap();
        assert!(client.routed());
        let announced = RouteContact {
            proofs: 1,
            retirements: 1,
            announced: 1,
            announced_proof: 1,
            announced_retirements: 1,
        };
        let mut stamps = Vec::new();
        while stamps.len() < 2 {
            let message = tokio::time::timeout(Duration::from_secs(5), client.recv_message_async())
                .await
                .expect("the Station's messages")
                .expect("the link still up");
            if let AstationMessage::Relay(text, stamp) = message {
                stamps.push((text, stamp));
            }
        }
        assert_eq!(stamps[0], (heads(1), Some(announced)));
        let retired = RouteContact {
            retirements: 2,
            ..announced
        };
        assert_eq!(stamps[1], (heads(2), Some(retired)));
        assert!(retired.retired());
        assert_eq!(client.route_contact(), retired);
        server.await.unwrap();
    }

    /// A host route state at `log`'s head for `host-1`.
    fn route_ready(
        log: &crate::session_protocol::membership::r9log::TestLog,
        seed: &str,
    ) -> crate::session_protocol::r9::route::RouteState {
        use crate::session_protocol::membership::r9log::secret;
        use crate::session_protocol::r9::route::{RouteIdentity, RouteState};
        RouteState::Ready {
            held: false,
            id: RouteIdentity {
                account_id: "acct-1".into(),
                genesis_hash: log.log.genesis_hash(),
                host_id: "host-1".into(),
                head: log.log.head(),
                chain: std::sync::Arc::new(log.log.entries().iter().map(|e| e.hash()).collect()),
            },
            key: std::sync::Arc::new(crate::session_protocol::r9::HostKey::new(&secret(seed))),
        }
    }

    /// §R9.7b (N1): the upgrade of a routed link saves a granted session
    /// only while the saved one is still the one its proof used, as the
    /// connect path checks; otherwise nothing is saved and the upgrade fails.
    #[test]
    fn a_routed_upgrade_saves_a_grant_only_over_the_session_its_proof_used() {
        let granted = |id: &str| AstationMessage::StatusUpdate {
            status: "auth".into(),
            data: std::collections::HashMap::from([
                ("status".to_string(), "granted".to_string()),
                ("session_id".to_string(), id.to_string()),
                ("token".to_string(), format!("{id}-token")),
            ]),
        };
        // The session the proof used is still saved: the grant is saved.
        let (state, mut client) = isolated_client("atem-test-routed-grant");
        let _profile = crate::test_profile::use_dir(state.path());
        crate::pairing::tests::bound_profile(state.path(), "mac-a");
        crate::pairing::tests::set_session(state.path(), "mac-a", "old-session", "old-token");
        client.route_for_test("mac-a");
        assert_eq!(client.routed_auth_response(&granted("granted-1")).unwrap(), Some(()));
        assert_eq!(
            crate::pairing::tests::session_id(state.path()).as_deref(),
            Some("granted-1")
        );
        assert!(!client.routed());
        drop(client);

        // The saved session changed meanwhile: nothing is saved.
        let (state, mut client) = isolated_client("atem-test-routed-changed");
        let _profile = crate::test_profile::use_dir(state.path());
        crate::pairing::tests::bound_profile(state.path(), "mac-a");
        crate::pairing::tests::set_session(state.path(), "mac-a", "old-session", "old-token");
        client.route_for_test("mac-a");
        crate::pairing::tests::set_session(state.path(), "mac-a", "other-session", "other-token");
        assert!(client.routed_auth_response(&granted("granted-2")).is_err());
        assert_eq!(
            crate::pairing::tests::session_id(state.path()).as_deref(),
            Some("other-session")
        );
        assert!(client.routed(), "still routed, not Astation's");
    }

    /// A delayed success for a connection whose pairing was replaced (atem
    /// unpair, then atem pair) while the proof was out is not adopted: no
    /// session refresh, no relay code, no connection.
    #[tokio::test]
    async fn delayed_authentication_cannot_adopt_a_later_binding() {
        let (state, mut client) = isolated_client("atem-test");
        crate::pairing::tests::bound_profile(state.path(), "mac-a");
        crate::pairing::tests::set_session(state.path(), "mac-a", "old-session", "old-token");
        let dir = state.path().to_path_buf();
        let (base, server) = room("mac-a", async move |mut socket| {
            // The proof is out; meanwhile the profile is unpaired and
            // paired again, with a new session.
            next_auth(&mut socket).await.expect("the proof");
            let src = crate::profile::Sources::in_dir(&dir);
            crate::pairing::unpair(&src).unwrap();
            let before = crate::pairing::capture(&src).unwrap();
            crate::pairing::bind_new(&src, &before, "mac-a").unwrap();
            crate::pairing::tests::set_session(&dir, "mac-a", "new-session", "new-token");
            send_status(&mut socket, "authenticated", &[]).await;
            let _ = socket.next().await;
        })
        .await;
        let error = client.connect_relay_identity(&base, "mac-a").await.unwrap_err();
        assert!(format!("{error:#}").contains(crate::pairing::CHANGED), "{error:#}");
        assert!(client.capture().is_none());
        assert_eq!(
            crate::pairing::tests::session_id(state.path()).as_deref(),
            Some("new-session")
        );
        server.await.unwrap();
    }

    /// N10 and the reader's cap: over the 2 MiB envelope bound nothing is
    /// parsed (a handle from the first bytes, anything else dropped), and a
    /// message over the link's cap ends the link instead of being buffered.
    #[tokio::test]
    async fn oversize_messages_are_never_parsed_and_the_reader_is_capped() {
        use crate::session_protocol::r9::envelope::MAX_ENVELOPE_BYTES;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let pad = |head: &str, total: usize| format!("{head}{}\"}}}}", "A".repeat(total - head.len() - 3));
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let config = super::link_ws_config();
            let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig { max_message_size: Some(64 << 20), max_frame_size: Some(64 << 20), ..config };
            let mut socket = tokio_tungstenite::accept_async_with_config(socket, Some(config)).await.unwrap();
            let big = MAX_ENVELOPE_BYTES + 1000;
            // A channel envelope with its handle in its first bytes.
            socket.send(Message::Text(pad(r#"{"type":"channel","event":"frame","channel":"h1","frame":{"ct":""#, big))).await.unwrap();
            // Its first 4 KiB end inside a nested value before any type.
            socket.send(Message::Text(pad(&format!(r#"{{"x":{{"y":"{}"#, "z".repeat(5000)), big))).await.unwrap();
            // Another type: dropped.
            socket.send(Message::Text(pad(r#"{"type":"statusUpdate","data":{"x":""#, big))).await.unwrap();
            socket.send(Message::Text(r#"{"type":"channel","event":"open","channel":"h2","transport":"relay"}"#.into())).await.unwrap();
            // Over the reader's cap: the link ends.
            let _ = socket.send(Message::Text(pad(r#"{"type":"channel","event":"frame","channel":"h3","frame":{"ct":""#, super::MAX_LINK_MESSAGE_BYTES + 1))).await;
            let _ = socket.next().await;
        });
        let mut client = AstationClient::new();
        client.connect_raw(&format!("ws://{address}")).await.unwrap();
        tokio::time::timeout(WAIT, async {
            while !client.transport_ended() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("the link ends at a message over its cap");
        let mut got = Vec::new();
        while let Some(message) = client.recv_message() {
            got.push(message);
        }
        assert!(matches!(&got[0], AstationMessage::ChannelTooLarge(h) if h == "h1"), "{got:?}");
        assert!(matches!(&got[1], AstationMessage::Channel(t) if t.contains("\"h2\"")), "{got:?}");
        assert_eq!(got.len(), 2, "nothing else was delivered: {got:?}");
        server.abort();
    }

    /// host-work-v1 §11.4 ("Matching a page to its call"): every socket any
    /// client of the process opens has its own id, also across clients (a
    /// reconnect makes a new client).
    #[tokio::test]
    async fn every_socket_has_its_own_id() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut open = Vec::new();
            for _ in 0..3 {
                let (socket, _) = listener.accept().await.unwrap();
                open.push(
                    tokio_tungstenite::accept_async_with_config(
                        socket,
                        Some(super::link_ws_config()),
                    )
                    .await
                    .unwrap(),
                );
            }
            std::future::pending::<()>().await;
        });
        let url = format!("ws://{address}");
        let mut a = AstationClient::new();
        assert_eq!(a.socket_id(), 0, "none opened");
        a.connect_raw(&url).await.unwrap();
        let mut b = AstationClient::new();
        b.connect_raw(&url).await.unwrap();
        assert_ne!(a.socket_id(), b.socket_id());
        let first = a.socket_id();
        a.connect_raw(&url).await.unwrap();
        assert!(a.socket_id() != first && a.socket_id() != b.socket_id());
        server.abort();
    }

    /// §R9.9, host-work-v1 §11.4: a relay message over 256 KiB is dropped
    /// by the reader before any other check reads it (its length, then its
    /// `type`), its size passed on for the count, never its text (no route
    /// reply check, no Station reader, not even `host_challenge`'s full
    /// parse: an oversize relay `host_challenge` is dropped the same way);
    /// one at the bound is passed on whole.
    #[tokio::test]
    async fn a_relay_message_over_256_kib_is_dropped_after_its_type_peek() {
        use crate::app::hosted::RELAY_MESSAGE_BYTES;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        // The builders' key order: `type` last, after the entries.
        let relay = |total: usize| {
            let head = r#"{"entries":[""#;
            let tail = r#""],"op":"membership_fetch_result","type":"relay"}"#;
            format!("{head}{}{tail}", "A".repeat(total - head.len() - tail.len()))
        };
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async_with_config(socket, Some(super::link_ws_config())).await.unwrap();
            socket.send(Message::Text(relay(RELAY_MESSAGE_BYTES + 1))).await.unwrap();
            socket.send(Message::Text(relay(RELAY_MESSAGE_BYTES))).await.unwrap();
            // A relay `host_challenge` over the bound: dropped as one, never
            // parsed as a challenge.
            let challenge = format!(r#"{{"nonce":"{}","op":"host_challenge","room":"r","type":"relay"}}"#, "A".repeat(RELAY_MESSAGE_BYTES));
            socket.send(Message::Text(challenge)).await.unwrap();
            socket.send(Message::Text(r#"{"type":"channel","event":"open","channel":"h2","transport":"relay"}"#.into())).await.unwrap();
            let _ = socket.next().await;
        });
        let mut client = AstationClient::new();
        client.connect_raw(&format!("ws://{address}")).await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(WAIT, async {
            while got.len() < 4 {
                match client.recv_message() {
                    Some(message) => got.push(message),
                    None => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        }).await.expect("four messages");
        assert!(matches!(&got[0], AstationMessage::RelayTooLarge(n) if *n == RELAY_MESSAGE_BYTES + 1), "{got:?}");
        assert!(matches!(&got[1], AstationMessage::Relay(t, _) if t.len() == RELAY_MESSAGE_BYTES), "{:?}", got[1..].iter().map(|m| format!("{m:?}").len()).collect::<Vec<_>>());
        assert!(matches!(&got[2], AstationMessage::RelayTooLarge(n) if *n > RELAY_MESSAGE_BYTES), "{:?}", got[2..].iter().map(|m| format!("{m:?}").len()).collect::<Vec<_>>());
        assert!(matches!(&got[3], AstationMessage::Channel(t) if t.contains("\"h2\"")), "{got:?}");
        server.abort();
    }

    /// host-work-v1 §11.5 rule 9, designs/offline-tasks.md §2.4: a
    /// mailbox page over 256 KiB is passed on whole (its 512 KiB bound),
    /// while a `heads` that size is still dropped.
    #[tokio::test]
    async fn a_mailbox_page_over_256_kib_is_passed_on() {
        use crate::app::hosted::RELAY_MESSAGE_BYTES;
        let relay = |op: &str, total: usize| {
            let head = r#"{"pad":""#;
            let tail = format!(r#"","op":"{op}","type":"relay"}}"#);
            format!("{head}{}{tail}", "A".repeat(total - head.len() - tail.len()))
        };
        let big = RELAY_MESSAGE_BYTES + 1024;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (page, heads) = (relay("mailbox_sync_result", big), relay("heads", big));
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async_with_config(socket, Some(super::link_ws_config())).await.unwrap();
            socket.send(Message::Text(page)).await.unwrap();
            socket.send(Message::Text(heads)).await.unwrap();
            let _ = socket.next().await;
        });
        let mut client = AstationClient::new().for_runtime();
        client.connect_raw(&format!("ws://{address}")).await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(WAIT, async {
            while got.len() < 2 {
                match client.recv_message() {
                    Some(message) => got.push(message),
                    None => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        }).await.expect("two messages");
        assert!(matches!(&got[0], AstationMessage::Relay(t, _) if t.len() == big), "{:?}", got.iter().map(|m| format!("{m:?}").len()).collect::<Vec<_>>());
        assert!(matches!(&got[1], AstationMessage::RelayTooLarge(n) if *n == big), "heads keep 256 KiB");
        server.abort();
    }

    /// The race at a close, pinned: the reader queues its last message and
    /// finishes right after the first of `is_ws_closed`'s two reads. The
    /// link isn't called down with that message queued: it is read at the
    /// next pass, and only then is the link down.
    #[test]
    fn a_message_queued_as_the_reader_ends_is_never_dropped() {
        use std::cell::Cell;
        let (finished, queued, raced) = (Cell::new(false), Cell::new(0), Cell::new(false));
        // The reader's last step: queue the message, then finish (once).
        let reader_ends = || {
            if !raced.replace(true) {
                queued.set(1);
                finished.set(true);
            }
        };
        let ended = || {
            let ended = finished.get();
            reader_ends();
            ended
        };
        let drained = || {
            let drained = queued.get() == 0;
            reader_ends();
            drained
        };
        let racing = super::link_down(false, ended, drained);
        assert!(!racing, "not down with it queued");
        let down = || super::link_down(false, || finished.get(), || queued.get() == 0);
        assert!(!down());
        // The next pass reads it: then the link is down.
        queued.set(0);
        assert!(down());
    }

    /// The socket closing ends the transport at once, but the link counts
    /// as down only once what the reader queued before the close was read:
    /// a message just before the close is never lost to it.
    #[tokio::test]
    async fn the_link_is_down_only_once_input_buffered_before_the_close_was_read() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(socket).await.unwrap();
            socket.send(Message::Text(r#"{"type":"verifyAbort","data":{"reason":"last"}}"#.into())).await.unwrap();
            socket.close(None).await.unwrap();
        });
        let mut client = AstationClient::new();
        client.connect_raw(&format!("ws://{address}")).await.unwrap();
        tokio::time::timeout(WAIT, async {
            while !client.transport_ended() {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        assert!(!client.is_ws_closed(), "a message is still queued");
        assert!(matches!(client.recv_message(), Some(AstationMessage::VerifyAbort { reason }) if reason == "last"));
        assert!(client.is_ws_closed(), "down once it was read");
        assert!(client.recv_message().is_none());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_flushed_message_is_delivered_before_an_ephemeral_client_disconnects() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let received = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let message = socket.next().await.unwrap().unwrap();
            match message { Message::Text(text) => serde_json::from_str::<serde_json::Value>(&text).unwrap(),
                _ => panic!("expected the completion frame") }
        });
        let mut client = AstationClient::new();
        client.connect_raw(&format!("ws://{address}")).await.unwrap();
        client.send_message_flushed(AstationMessage::VerifyAbort { reason: "flushed".into() }).await.unwrap();
        drop(client);
        let frame = tokio::time::timeout(WAIT, received).await.unwrap().unwrap();
        assert_eq!(frame["type"], "verifyAbort");
        assert_eq!(frame["data"]["reason"], "flushed");
    }

    #[tokio::test]
    async fn a_flushed_send_fails_when_the_writer_has_already_closed() {
        let mut client = AstationClient::new();
        let (sender, receiver) = mpsc::unbounded_channel();
        client.sender = Some(sender);
        drop(receiver);
        assert!(client.send_message_flushed(AstationMessage::VerifyAbort { reason: "closed".into() }).await.is_err());
    }

    fn isolated_client(atem_id: &str) -> (tempfile::TempDir, AstationClient) {
        let directory = tempfile::tempdir().unwrap();
        let client = AstationClient::new_with_test_state(atem_id, directory.path());
        (directory, client)
    }

    /// A test Astation that records the first frame Atem sends it.
    async fn recording_peer() -> (String, tokio::task::JoinHandle<Option<AstationMessage>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let frame = tokio::time::timeout(Duration::from_secs(2), socket.next()).await.ok()??;
            match frame.ok()? {
                Message::Text(text) => serde_json::from_str(&text).ok(),
                _ => None,
            }
        });
        (format!("ws://{address}"), server)
    }

    fn reauth_challenge(astation_id: &str) -> AstationMessage {
        AstationMessage::StatusUpdate {
            status: "auth_required".to_string(),
            data: std::collections::HashMap::from([
                ("astation_id".to_string(), astation_id.to_string()),
                ("challenge".to_string(), "d".repeat(64)),
                ("transport".to_string(), "relay".to_string()),
                ("protocol".to_string(), "2".to_string()),
            ]),
        }
    }

    type Socket = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

    /// A test Station with Astation `astation_id` in its room: the first
    /// connection gets Astation's challenge, then `serve` runs on it. The
    /// Station's base URL.
    async fn room<T: Send + 'static, F: Future<Output = T> + Send + 'static>(
        astation_id: &str,
        serve: impl FnOnce(Socket) -> F + Send + 'static,
    ) -> (String, tokio::task::JoinHandle<T>) {
        challenged_room(reauth_challenge(astation_id), serve).await
    }

    /// [`room`], with the challenge as given.
    async fn challenged_room<T: Send + 'static, F: Future<Output = T> + Send + 'static>(
        challenge: AstationMessage,
        serve: impl FnOnce(Socket) -> F + Send + 'static,
    ) -> (String, tokio::task::JoinHandle<T>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let challenge = serde_json::to_string(&challenge).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            socket.send(Message::Text(challenge)).await.unwrap();
            serve(socket).await
        });
        (format!("http://{address}"), server)
    }

    /// The next `auth` Atem sends (its `hello` skipped); `None` once it
    /// closed the socket.
    async fn next_auth(socket: &mut Socket) -> Option<std::collections::HashMap<String, String>> {
        let auth = async {
            while let Some(Ok(frame)) = socket.next().await {
                if let Message::Text(text) = frame
                    && let Ok(AstationMessage::StatusUpdate { status, data }) = serde_json::from_str(&text)
                    && status == "auth"
                {
                    return Some(data);
                }
            }
            None
        };
        tokio::time::timeout(WAIT, auth).await.expect("an auth, or the end of the link")
    }

    async fn send_status(socket: &mut Socket, status: &str, data: &[(&str, &str)]) {
        let message = AstationMessage::StatusUpdate {
            status: status.into(),
            data: data.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        };
        let text = serde_json::to_string(&message).unwrap();
        socket.send(Message::Text(text)).await.unwrap();
    }

    const GRANTED: &[(&str, &str)] = &[
        ("status", "granted"),
        ("session_id", "granted-session"),
        ("token", "granted-token"),
    ];

    /// A [`room`] that grants the session `granted-session` to the first
    /// `auth` it gets, then keeps the socket open until Atem closes it.
    async fn granting_room(astation_id: &str) -> (String, tokio::task::JoinHandle<()>) {
        room(astation_id, async |mut socket| {
            next_auth(&mut socket).await.expect("an auth");
            send_status(&mut socket, "auth", GRANTED).await;
            while let Some(Ok(_)) = socket.next().await {}
        })
        .await
    }

    /// The background reconnect of a pairing (bound) keeps the session
    /// Astation grants, in the existing record.
    #[tokio::test]
    async fn a_background_grant_updates_the_bound_pairings_session() {
        let (state, mut client) = isolated_client("atem-test-bound");
        let _profile = crate::test_profile::use_dir(state.path());
        crate::pairing::tests::bound_profile(state.path(), "mac-bound");
        let src = crate::profile::Sources::in_dir(state.path());
        let before = crate::pairing::load(&src).unwrap();
        let (base, server) = granting_room("mac-bound").await;
        client.connect_relay_identity(&base, "mac-bound").await.unwrap();
        assert_eq!(
            crate::pairing::tests::session_id(state.path()).as_deref(),
            Some("granted-session")
        );
        assert_eq!(crate::pairing::load(&src).unwrap(), before, "binding kept");
        // Later checks compare against the granted session.
        client.refresh_session().unwrap();
        drop(client);
        server.await.unwrap();
    }

    /// `atem pair`'s identity link starts the record with the granted
    /// session; `bind_new` then binds it.
    #[tokio::test]
    async fn a_pairing_connection_saves_the_granted_session_and_binds() {
        let (state, client) = isolated_client("atem-test-pair-grant");
        let _profile = crate::test_profile::use_dir(state.path());
        let mut client = client.with_pairing_attempt("PAIRCODE", "attempt-1");
        let src = crate::profile::Sources::in_dir(state.path());
        let before = crate::pairing::capture(&src).unwrap();
        let (base, server) = granting_room("mac-pair").await;
        client.connect_relay_identity(&base, "mac-pair").await.unwrap();
        assert_eq!(
            crate::pairing::tests::session_id(state.path()).as_deref(),
            Some("granted-session")
        );
        let after = crate::pairing::bind_new(&src, &before, "mac-pair").unwrap();
        client.adopt_binding(&before, &after).unwrap();
        client.refresh_session().unwrap();
        assert_eq!(crate::status::pairing(&src).unwrap().astation_id, "mac-pair");
        assert_ne!(crate::status::pair_start(&src).unwrap(), crate::status::PairStart::Pair);
        assert_eq!(
            crate::pairing::tests::session_id(state.path()).as_deref(),
            Some("granted-session")
        );
        drop(client);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn reauth_without_a_saved_session_never_starts_pairing() {
        let (_state, mut client) = isolated_client("atem-test-no-session");
        let (url, server) = recording_peer().await;
        client.connect_raw(&url).await.unwrap();
        client.pin_astation_for_test("astation-unknown");

        let error = client
            .answer_auth_required(&reauth_challenge("astation-unknown"))
            .await
            .expect_err("answered without a saved session");
        assert!(error.to_string().contains("atem pair"), "{error}");
        drop(client);
        assert!(server.await.unwrap().is_none(), "sent something without a session");
    }

    /// `dir`'s profile after an `atem unpair` that crashed after its commit:
    /// the pairing record with its saved session for `astation_id` is still
    /// on disk, but its binding is of an older generation.
    fn interrupted_unpair(dir: &std::path::Path, astation_id: &str) {
        crate::pairing::tests::bound_profile(dir, astation_id);
        crate::pairing::tests::set_session(dir, astation_id, "leftover-session", "leftover-token");
        crate::pairing::tests::interrupted_unpair(dir);
    }

    #[tokio::test]
    async fn an_interrupted_unpair_never_authenticates_with_the_leftover_session() {
        let (state, mut client) = isolated_client("atem-test-leftover");
        let _profile = crate::test_profile::use_dir(state.path());
        interrupted_unpair(state.path(), "astation-a");
        let (base, server) = room("astation-a", async |mut socket| next_auth(&mut socket).await).await;
        let error = client
            .connect_relay_identity(&base, "astation-a")
            .await
            .expect_err("authenticated with a leftover session");
        assert!(format!("{error:#}").contains(crate::pairing::NO_BINDING), "{error:#}");
        assert_eq!(server.await.unwrap(), None);
    }

    #[tokio::test]
    async fn reauth_after_an_interrupted_unpair_never_uses_the_leftover_session() {
        let (state, mut client) = isolated_client("atem-test-leftover-reauth");
        interrupted_unpair(state.path(), "astation-a");
        let (url, server) = recording_peer().await;
        client.connect_raw(&url).await.unwrap();
        client.pin_astation_for_test("astation-a");
        let error = client
            .answer_auth_required(&reauth_challenge("astation-a"))
            .await
            .expect_err("answered with a leftover session");
        assert!(error.to_string().contains(crate::pairing::NO_BINDING), "{error}");
        drop(client);
        assert!(server.await.unwrap().is_none(), "sent the leftover session");
    }

    #[tokio::test]
    async fn reauth_refuses_a_different_astation() {
        let (_state, mut client) = isolated_client("atem-test-pinned");
        let (url, server) = recording_peer().await;
        client.connect_raw(&url).await.unwrap();
        client.pin_astation_for_test("astation-pinned");

        let error = client
            .answer_auth_required(&reauth_challenge("astation-other"))
            .await
            .expect_err("answered a different Astation");
        assert!(error.to_string().contains("astation-other"), "{error}");
        drop(client);
        assert!(server.await.unwrap().is_none());
    }

    #[test]
    fn device_auth_proof_matches_protocol_vector() {
        let proof = device_auth_proof(
            "token-abc",
            "challenge-123",
            "astation-home",
            "atem-office",
            "session-456",
        )
        .unwrap();

        assert_eq!(
            proof,
            "9fde5ba861c1a159d377b89e6fb3f92d245795998af958f5db3ad343d589d0ba"
        );
    }

    /// `atem pair`'s identity link continues its attempt (the room's code,
    /// the hello's id), names this host, and ends at Astation's denial.
    #[tokio::test]
    async fn a_pairing_sends_its_attempt_and_identity_and_handles_denial() {
        let (base, server) = room("astation-denies", async |mut socket| {
            let auth = next_auth(&mut socket).await.expect("a pairing request");
            let denied = [("status", "denied"), ("message", "integration denial")];
            send_status(&mut socket, "auth", &denied).await;
            auth
        })
        .await;
        let (_state, client) = named_client("atem-test-denial", "私のパソコン 🚀");
        let error = client
            .with_pairing_attempt("PAIRCODE", "attempt-1")
            .connect_relay_identity(&base, "astation-denies")
            .await
            .expect_err("denied pairing unexpectedly authenticated");
        assert!(error.to_string().contains("Pairing denied: integration denial"), "{error}");
        let auth = server.await.unwrap();
        assert_eq!(auth["atem_id"], "atem-test-denial");
        assert!(!auth["hostname"].is_empty());
        assert_eq!(auth["display_name"], "私のパソコン 🚀");
        assert_eq!(auth["pairing_code"], "PAIRCODE");
        assert_eq!(auth["pairing_attempt_id"], "attempt-1");
        assert!(!auth.contains_key("session_id") && !auth.contains_key("proof"));
    }

    #[tokio::test]
    async fn a_pairing_fails_when_its_session_cannot_be_persisted() {
        let (state, client) = isolated_client("atem-test-persist-failure");
        // The record can't be written: a directory (not empty) is in its place.
        let record = crate::paths::ProfilePaths::in_dir(state.path()).pairing.record;
        let occupied = record.join("occupied");
        let in_the_way = occupied.clone();
        let (base, server) = room("astation-persist-failure", async move |mut socket| {
            next_auth(&mut socket).await.expect("a pairing request");
            fs::create_dir_all(in_the_way).unwrap();
            send_status(&mut socket, "auth", GRANTED).await;
        })
        .await;
        client
            .with_pairing_attempt("PAIRCODE", "attempt-1")
            .connect_relay_identity(&base, "astation-persist-failure")
            .await
            .expect_err("pairing unexpectedly ignored session persistence failure");
        assert!(occupied.is_dir(), "left alone");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_reconnect_fails_closed_when_the_session_cant_be_rechecked() {
        const ROOM: &str = "astation-refresh-failure";
        let (state, mut client) = isolated_client("atem-test-refresh-failure");
        crate::pairing::tests::bound_profile(state.path(), ROOM);
        crate::pairing::tests::set_session(state.path(), ROOM, "session-existing", "token-existing");
        let record = crate::paths::ProfilePaths::in_dir(state.path()).pairing.record;
        let target = state.path().join("protected-target");
        let link_to = target.clone();
        let (base, server) = room(ROOM, async move |mut socket| {
            next_auth(&mut socket).await.expect("the session proof");
            fs::remove_file(&record).unwrap();
            fs::write(&link_to, "must remain unchanged").unwrap();
            std::os::unix::fs::symlink(&link_to, &record).unwrap();
            send_status(&mut socket, "authenticated", &[("method", "session_proof")]).await;
        })
        .await;
        // The saved session the proof used can't be read back (a symlink is
        // refused), so the success can't be tied to it: nothing is adopted.
        let error = client
            .connect_relay_identity(&base, ROOM)
            .await
            .expect_err("an unverifiable session authorized the connection");
        assert!(format!("{error:#}").contains("could not read"), "{error:#}");
        assert!(client.sender.is_none());
        assert!(client.capture().is_none());
        assert_eq!(fs::read_to_string(target).unwrap(), "must remain unchanged");
        server.await.unwrap();
    }

    /// A challenge without `protocol: "2"`, or over another transport than
    /// the relay, is refused, and nothing answers it.
    #[tokio::test]
    async fn a_challenge_of_another_protocol_or_transport_gets_no_answer() {
        for (key, value, says) in [
            ("protocol", None, "protocol v2 is required"),
            ("protocol", Some("1"), "protocol v2 is required"),
            ("transport", Some("loopback"), "authentication transport"),
            ("transport", Some("lan"), "authentication transport"),
        ] {
            let mut challenge = reauth_challenge("astation-other");
            let AstationMessage::StatusUpdate { data, .. } = &mut challenge else { unreachable!() };
            match value {
                Some(value) => data.insert(key.into(), value.into()),
                None => data.remove(key),
            };
            let (base, server) =
                challenged_room(challenge, async |mut socket| next_auth(&mut socket).await).await;
            let (_state, client) = isolated_client("atem-test-downgrade");
            let error = client
                .with_pairing_attempt("PAIRCODE", "attempt-1")
                .connect_relay_identity(&base, "astation-other")
                .await
                .expect_err("another protocol or transport authenticated");
            assert!(error.to_string().contains(says), "{key} {value:?}: {error}");
            assert_eq!(server.await.unwrap(), None, "{key} {value:?}");
        }
    }

    /// A background connect never pairs: with no saved session it sends no
    /// `auth`, and no pairing record appears.
    #[tokio::test]
    async fn a_background_connect_never_starts_pairing() {
        let (base, server) = room("astation-x", async |mut socket| next_auth(&mut socket).await).await;
        let (state, mut client) = isolated_client("atem-test-proof-only");
        let error = client
            .connect_relay_identity(&base, "astation-x")
            .await
            .expect_err("proof-only connection unexpectedly started pairing");
        assert_eq!(error.to_string(), "Pairing required; run 'atem pair'");
        assert_eq!(server.await.unwrap(), None);
        assert!(!crate::paths::ProfilePaths::in_dir(state.path()).pairing.record.exists());
    }

    #[tokio::test]
    async fn a_paired_profile_without_a_usable_session_is_told_to_unpair_then_pair() {
        let (base, server) = room("astation-x", async |mut socket| next_auth(&mut socket).await).await;
        let (state, mut client) = isolated_client("atem-test-proof-only");
        // A pairing without a saved session in the client's profile (a temp dir).
        crate::pairing::tests::bound_profile(state.path(), "astation-x");
        crate::pairing::tests::edit(state.path(), |record| record.session = None);
        let error = client
            .connect_relay_identity(&base, "astation-x")
            .await
            .expect_err("proof-only connection unexpectedly started pairing");
        assert_eq!(
            error.to_string(),
            format!("Pairing required. {}", crate::status::SESSION_GONE)
        );
        let session = error.downcast_ref::<SessionError>().expect("typed session error");
        assert_eq!(session.problem, SessionProblem::PairingRequired);
        assert!(session.advised);
        assert_eq!(server.await.unwrap(), None);
    }

    #[tokio::test]
    async fn authentication_is_bounded_after_the_challenge() {
        let (base, server) = room("astation-silent", async |mut socket| {
            next_auth(&mut socket).await.expect("a pairing request");
            while let Some(Ok(_)) = socket.next().await {}
        })
        .await;
        let (_state, client) = isolated_client("atem-test-timeout");
        let mut client = client.with_pairing_attempt("PAIRCODE", "attempt-1");
        client.connect_raw(&base.replace("http://", "ws://")).await.unwrap();
        let error = client
            .authenticate_or_route("astation-silent", WAIT, Duration::from_millis(50))
            .await
            .expect_err("silent Astation unexpectedly authenticated");
        assert_eq!(error.to_string(), "Authentication timed out");
        drop(client);
        server.await.unwrap();
    }

    // --- Serialization round-trip tests ---

    #[test]
    fn status_update_roundtrip() {
        let mut data = std::collections::HashMap::new();
        data.insert("client_type".to_string(), "Atem".to_string());
        let msg = AstationMessage::StatusUpdate {
            status: "connected".into(),
            data,
        };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: AstationMessage = serde_json::from_str(&json).unwrap();
        if let AstationMessage::StatusUpdate { status, data } = parsed {
            assert_eq!(status, "connected");
            assert_eq!(data.get("client_type").unwrap(), "Atem");
        } else {
            panic!("expected StatusUpdate");
        }
    }

    // --- AstationClient unit tests ---

    #[test]
    fn new_client_is_not_connected() {
        let client = AstationClient::new();
        assert!(client.sender.is_none());
        assert!(client.receiver.is_none());
    }

    // --- Deserialization from raw JSON ---

    #[test]
    fn invalid_type_fails_deserialization() {
        let json = r#"{"type":"unknownMessageType","data":{}}"#;
        let result = serde_json::from_str::<AstationMessage>(json);
        assert!(result.is_err());
    }

    #[test]
    fn removed_volume_video_and_instance_messages_do_not_parse() {
        for json in [
            r#"{"type":"volume_update","data":{"level":0.5}}"#,
            r#"{"type":"video_toggle","data":{"active":true}}"#,
            r#"{"type":"atem_instance_list","data":{"instances":[]}}"#,
        ] {
            assert!(serde_json::from_str::<AstationMessage>(json).is_err(), "{json}");
        }
    }

    #[test]
    fn agent_chat_round_trips_through_astation_message() {
        let json = r#"{"type":"agentChat","data":{"v":1,"op":"open","conversationId":"c1","agentId":"claude","before":"m9"}}"#;
        let msg: AstationMessage = serde_json::from_str(json).unwrap();
        match &msg {
            AstationMessage::AgentChat(env) => {
                assert_eq!(env.op, "open");
                assert_eq!(env.conversation_id, "c1");
                assert_eq!(env.body["before"], "m9");
            }
            other => panic!("unexpected {other:?}"),
        }
        let back: serde_json::Value = serde_json::to_value(&msg).unwrap();
        assert_eq!(back, serde_json::from_str::<serde_json::Value>(json).unwrap());
    }

    /// `credentialSync` is retired (owner decision 2026-12-12, #234 item
    /// 3): an unknown message, dropped by the generic decoder.
    #[test]
    fn credential_sync_is_an_unknown_message() {
        let wire = r#"{"type":"credentialSync","data":{
            "access_token":"AT","refresh_token":"RT","expires_at":1700000000,
            "login_id":"u","astation_id":"ast-1","save_credentials":true
        }}"#;
        assert!(serde_json::from_str::<AstationMessage>(wire).is_err());
        assert!(!is_relay_message(wire, true));
    }

    /// The plaintext relay-only messages went with the host policy
    /// (no compatibility): unknown messages,
    /// read by no type, so the reader drops them.
    #[test]
    fn the_plaintext_transport_policy_is_an_unknown_message() {
        for wire in [
            r#"{"type":"transportPolicy","data":{"relay_only":true}}"#,
            r#"{"type":"transportPolicyAck","data":{"relay_only":true,"stored":true}}"#,
        ] {
            assert!(serde_json::from_str::<AstationMessage>(wire).is_err(), "{wire}");
        }
    }

    #[test]
    fn verify_messages_round_trip() {
        let message = AstationMessage::VerifyCommit { device_id: "d".into(), commitment: "c".into(), host_trust_gen: 3 };
        let json = serde_json::to_string(&message).unwrap();
        assert_eq!(json, r#"{"type":"verifyCommit","data":{"device_id":"d","commitment":"c","host_trust_gen":3}}"#);
        // As Astation must read it (§R9.2).
        assert_eq!(atem_client::ceremony::verify_commit_host_trust_gen(json.as_bytes()), Ok(3));
    }

    /// host-work-v1 §11.5: `verifyKeys.account_id` is taken whatever its
    /// JSON type, so a malformed one reaches the ceremony (which refuses
    /// it, `pair_verify::verify_keys_account`) instead of the whole message
    /// being dropped unread; a missing or `null` one reads as none.
    #[test]
    fn verify_keys_carries_its_account_whatever_its_type() {
        let keys = |account: &str| {
            format!(
                r#"{{"type":"verifyKeys","data":{{"sign_pub":"s","enc_pub":"e","recovery_sign_pub":"r","nonce":"n","genesis_hash":"g"{account}}}}}"#
            )
        };
        for (field, expected) in [
            (r#","account_id":"acct-test-1""#, Some(serde_json::json!("acct-test-1"))),
            (r#","account_id":7"#, Some(serde_json::json!(7))),
            (r#","account_id":["a"]"#, Some(serde_json::json!(["a"]))),
            (r#","account_id":null"#, None),
            ("", None),
        ] {
            let parsed: AstationMessage = serde_json::from_str(&keys(field)).unwrap();
            let AstationMessage::VerifyKeys { account_id, .. } = parsed else { panic!("{field}") };
            assert_eq!(account_id, expected, "{field}");
        }
        let sent = AstationMessage::VerifyKeys {
            sign_pub: "s".into(),
            enc_pub: "e".into(),
            recovery_sign_pub: "r".into(),
            nonce: "n".into(),
            genesis_hash: Some("g".into()),
            account_id: Some(serde_json::json!("acct-test-1")),
        };
        assert_eq!(serde_json::to_string(&sent).unwrap(), keys(r#","account_id":"acct-test-1""#));
    }

    #[test]
    fn unlock_denied_parses_with_and_without_revoked() {
        let old: AstationMessage =
            serde_json::from_str(r#"{"type":"unlockDenied","data":{"reason":"no"}}"#).unwrap();
        assert!(matches!(old, AstationMessage::UnlockDenied { ref reason, revoked: false, code: None, held: None, unlock_id: None } if reason == "no"));
        // An unlockRequest without its unlock_id isn't one.
        assert!(
            serde_json::from_str::<AstationMessage>(
                r#"{"type":"unlockRequest","data":{"request":"r","signature":"g"}}"#
            )
            .is_err()
        );
        let new: AstationMessage = serde_json::from_str(
            r#"{"type":"unlockDenied","data":{"reason":"no","revoked":true}}"#,
        )
        .unwrap();
        assert!(matches!(new, AstationMessage::UnlockDenied { revoked: true, .. }));
        assert_eq!(
            serde_json::to_string(&AstationMessage::UnlockDenied { reason: "no".into(), revoked: true, code: None, held: None, unlock_id: None }).unwrap(),
            r#"{"type":"unlockDenied","data":{"reason":"no","revoked":true}}"#
        );
    }

    /// Unlock custody (#234; Astation's answer on #234 7777373284, item 1):
    /// on the Astation link `unlockRequest` carries `unlock_id`, and
    /// `unlockDenied` `code` and `held`; `held` is kept as it came, for the
    /// core's strict reader (`HeldKid::from_json`), so a malformed one never
    /// drops the denial unread.
    #[test]
    fn the_custody_fields_of_the_unlock_messages_read_and_write() {
        let request = AstationMessage::UnlockRequest {
            request: "r".into(),
            signature: "g".into(),
            unlock_id: "6f1c2b0e-4d1a-4c2b-9f3e-2a1b0c9d8e7f".into(),
            ask: serde_json::json!({"by": "person"}),
        };
        let json = r#"{"type":"unlockRequest","data":{"request":"r","signature":"g","unlock_id":"6f1c2b0e-4d1a-4c2b-9f3e-2a1b0c9d8e7f","ask":{"by":"person"}}}"#;
        assert_eq!(serde_json::to_string(&request).unwrap(), json);
        let parsed: AstationMessage = serde_json::from_str(json).unwrap();
        assert!(matches!(parsed, AstationMessage::UnlockRequest { ref unlock_id, .. } if unlock_id == "6f1c2b0e-4d1a-4c2b-9f3e-2a1b0c9d8e7f"));
        let denied = AstationMessage::UnlockDenied {
            reason: "not current".into(),
            revoked: false,
            code: Some("storage_kid_not_current".into()),
            held: Some(serde_json::json!({"storage_kid": "4e5f6a7b", "epoch": 3})),
            unlock_id: Some("6f1c2b0e-4d1a-4c2b-9f3e-2a1b0c9d8e7f".into()),
        };
        let json = r#"{"type":"unlockDenied","data":{"reason":"not current","code":"storage_kid_not_current","held":{"epoch":3,"storage_kid":"4e5f6a7b"},"unlock_id":"6f1c2b0e-4d1a-4c2b-9f3e-2a1b0c9d8e7f"}}"#;
        assert_eq!(serde_json::to_string(&denied).unwrap(), json);
        let parsed: AstationMessage = serde_json::from_str(json).unwrap();
        assert_eq!(serde_json::to_string(&parsed).unwrap(), json);
        // A malformed `held`, an unknown code, or a code or `unlock_id` of
        // another type is still a denial, read.
        let odd: AstationMessage = serde_json::from_str(
            r#"{"type":"unlockDenied","data":{"reason":"x","revoked":true,"code":"later","held":7}}"#,
        )
        .unwrap();
        assert!(matches!(
            odd,
            AstationMessage::UnlockDenied { revoked: true, code: Some(ref code), held: Some(ref held), .. }
                if code == "later" && *held == serde_json::json!(7)
        ));
        let typed: AstationMessage = serde_json::from_str(
            r#"{"type":"unlockDenied","data":{"reason":"x","code":7,"unlock_id":[1]}}"#,
        )
        .unwrap();
        assert!(matches!(
            typed,
            AstationMessage::UnlockDenied { code: Some(ref code), unlock_id: Some(_), .. } if *code == serde_json::json!(7)
        ));
    }

    #[test]
    fn unlock_messages_round_trip() {
        use crate::memory::statements::SignedWire;
        let signed = SignedWire { statement: "s".into(), signature: "g".into() };
        let messages = vec![
            (
                AstationMessage::UnlockRequest { request: "r".into(), signature: "g".into(), unlock_id: "u".into(), ask: serde_json::json!({"by": "session", "session_id": "s-1"}) },
                r#"{"type":"unlockRequest","data":{"request":"r","signature":"g","unlock_id":"u","ask":{"by":"session","session_id":"s-1"}}}"#,
            ),
            (
                AstationMessage::UnlockGrant { grant: signed, encapped_key: "e".into(), ciphertext: "c".into() },
                r#"{"type":"unlockGrant","data":{"grant":{"statement":"s","signature":"g"},"encapped_key":"e","ciphertext":"c"}}"#,
            ),
            (
                AstationMessage::UnlockDenied { reason: "no".into(), revoked: false, code: None, held: None, unlock_id: None },
                r#"{"type":"unlockDenied","data":{"reason":"no"}}"#,
            ),
        ];
        for (message, json) in messages {
            assert_eq!(serde_json::to_string(&message).unwrap(), json);
            let parsed: AstationMessage = serde_json::from_str(json).unwrap();
            assert_eq!(serde_json::to_string(&parsed).unwrap(), json);
        }
    }

    /// A `storageKey*` message is an unknown message, read by no type, so
    /// the reader drops it.
    #[test]
    fn the_storage_key_messages_are_unknown() {
        for wire in [
            r#"{"type":"storageKeyRotate","data":{"rotate":{"statement":"s","signature":"g"},"encapped_key":"e","ciphertext":"c"}}"#,
            r#"{"type":"storageKeyAck","data":{"ack":{"statement":"s","signature":"g"}}}"#,
            r#"{"type":"storageKeyRejected","data":{"reason":"pending","pending_kid":"4e5f6a7b"}}"#,
            r#"{"type":"storageKeyConfirm","data":{"confirm":{"statement":"s","signature":"g"}}}"#,
            r#"{"type":"storageKeyAbandon","data":{"abandon":{"statement":"s","signature":"g"}}}"#,
        ] {
            assert!(serde_json::from_str::<AstationMessage>(wire).is_err(), "{wire}");
        }
    }

    // --- relay URL ---

    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    /// An `atem_id` is ASCII only (owner decision 2026-12-16): it goes into
    /// the relay URL as it is, which the WS client parses and the relay's
    /// query reader reads back unchanged.
    #[test]
    fn relay_url_carries_the_atem_id_as_it_is() {
        for (hostname, instance) in [
            ("Genie", "956631ec-dc16-49f2-b546-86ca45ce7926"),
            ("私のパソコン", "550e8400-e29b-41d4-a716-446655440000"),
            ("host-01.lan", "550e8400-e29b-41d4-a716-446655440000"),
        ] {
            let atem_id = crate::identity::build_atem_id(hostname, instance);
            let url = relay_ws_url("wss://relay.example", "astation-abc", &atem_id);
            assert_eq!(
                url,
                format!("wss://relay.example/ws?role=atem&code=astation-abc&atem_id={atem_id}")
            );
            assert!(url.is_ascii(), "{url}");
            assert!(url.as_str().into_client_request().is_ok(), "{url}");
            let query = url.split("atem_id=").nth(1).unwrap();
            assert_eq!(urlencoding::decode(query).unwrap(), atem_id);
        }
    }

    /// A test client whose profile's config.toml names the host `name`.
    fn named_client(atem_id: &str, name: &str) -> (tempfile::TempDir, AstationClient) {
        let directory = tempfile::tempdir().unwrap();
        crate::paths::write_test_file(
            &directory.path().join("config.toml"),
            format!("display_name = {}\n", toml::Value::String(name.into())),
        );
        let client = AstationClient::new_with_test_state(atem_id, directory.path());
        (directory, client)
    }

    /// The name the client sends: config.toml's, any script; a value that
    /// fails the rule is never sent (the default, a display name, instead).
    #[test]
    fn the_client_sends_the_configured_name_or_a_valid_default() {
        let (_dir, client) = named_client("atem-test-name", "私のパソコン 👨\u{200d}💻");
        assert_eq!(client.display_name(), "私のパソコン 👨\u{200d}💻");
        for bad in ["evil\u{202e}gpj", "Genie\u{200d}", "a\u{7}b", "   "] {
            let (_dir, client) = named_client("atem-test-name", bad);
            let sent = client.display_name();
            assert_ne!(sent, bad);
            assert_eq!(
                atem_client::identity::DisplayName::read(&sent).map(|n| n.into_string()),
                Some(sent.clone()),
                "{bad:?}"
            );
        }
    }

    /// The relay identity link's `hello` carries the display name beside
    /// the hostname (designs/atem-identity.md; Atem's proposal, for
    /// Astation's agreement).
    #[tokio::test]
    async fn the_relay_hello_carries_the_display_name() {
        let (_dir, mut client) = named_client("atem-test-hello", "私のパソコン 🚀");
        let (url, server) = recording_peer().await;
        let base = url.replace("ws://", "http://");
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            client.connect_relay_identity(&base, "mac-hello"),
        )
        .await;
        let Some(AstationMessage::StatusUpdate { status, data }) = server.await.unwrap() else {
            panic!("no hello reached the relay");
        };
        assert_eq!(status, "hello");
        assert_eq!(data["display_name"], "私のパソコン 🚀");
        assert!(!data["hostname"].is_empty());
    }

    /// The relay's `POST /api/pair` carries the display name beside the
    /// hostname.
    #[tokio::test]
    async fn the_pair_registration_carries_the_display_name() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (_dir, client) = named_client("atem-test-register", "我的电脑 🚀");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 4096];
            loop {
                let n = stream.read(&mut buffer).await.unwrap();
                request.extend_from_slice(&buffer[..n]);
                let text = String::from_utf8_lossy(&request).into_owned();
                if let Some(at) = text.find("\r\n\r\n") {
                    let length = text[..at]
                        .lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length: ").map(|v| v.trim().parse::<usize>().unwrap()))
                        .unwrap_or(0);
                    if request.len() >= at + 4 + length {
                        let body = request[at + 4..at + 4 + length].to_vec();
                        let reply = "{\"code\":\"12345678\"}";
                        let response = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                            reply.len()
                        );
                        stream.write_all(response.as_bytes()).await.unwrap();
                        return serde_json::from_slice::<serde_json::Value>(&body).unwrap();
                    }
                }
                if n == 0 {
                    panic!("the request ended early");
                }
            }
        });
        let code = client
            .register_pair(&format!("http://{address}"))
            .await
            .unwrap();
        assert_eq!(code, "12345678");
        let body = server.await.unwrap();
        assert_eq!(body["display_name"], "我的电脑 🚀");
        assert!(body["hostname"].is_string());
    }
}
