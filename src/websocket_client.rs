use anyhow::{Result, anyhow};
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::sync::mpsc;
use tokio::time::Duration;
use tokio_tungstenite::{connect_async_with_config, tungstenite::Message};

use crate::config::AtemConfig;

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

/// One runtime.log line per text an hour: the connect loop retries every
/// 30 s, so a local Astation other than the paired one would otherwise
/// write a line each time.
const OTHER_LOCAL_LINE_EVERY: Duration = Duration::from_secs(60 * 60);

/// The runtime.log line of a local Astation other than the paired one,
/// which the connect path refuses for the relay ([`OTHER_LOCAL_LINE_EVERY`]).
/// The local id is the peer's, so it is written bounded and escaped.
fn note_other_local_astation(local: &str, paired: &str) {
    static LAST: std::sync::Mutex<Option<(String, std::time::Instant)>> =
        std::sync::Mutex::new(None);
    let local: String = local.chars().take(128).collect();
    let line = format!(
        "atem runtime: the local Astation is {}, not the paired {}: using the relay",
        local.escape_debug(),
        paired.escape_debug()
    );
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if line_due(&mut last, &line, std::time::Instant::now()) {
        eprintln!("{line}");
    }
}

/// Whether `line` is due at `now` after `last` (the last line written and
/// when): another text at once, the same one again an hour later.
fn line_due(
    last: &mut Option<(String, std::time::Instant)>,
    line: &str,
    now: std::time::Instant,
) -> bool {
    if let Some((text, at)) = last.as_ref()
        && text == line
        && now.saturating_duration_since(*at) < OTHER_LOCAL_LINE_EVERY
    {
        return false;
    }
    *last = Some((line.to_owned(), now));
    true
}

/// A validated `auth_required` challenge (protocol v2).
struct AuthChallenge {
    astation_id: String,
    challenge: String,
    transport: String,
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
        let transport = data
            .get("transport")
            .filter(|value| matches!(value.as_str(), "loopback" | "lan" | "relay"))
            .ok_or_else(|| anyhow!("Invalid Astation authentication transport"))?
            .clone();
        Ok(Self { astation_id, challenge, transport })
    }
}

/// True for Astation's `auth_required` challenge.
pub(crate) fn is_auth_required(message: &AstationMessage) -> bool {
    matches!(message, AstationMessage::StatusUpdate { status, .. } if status == "auth_required")
}

/// The family of a message the session host decodes itself (`session`,
/// `terminal`, `agentChat`), from its `type`.
pub(crate) fn session_family(text: &str) -> Option<&'static str> {
    #[derive(Deserialize)]
    struct Peek {
        #[serde(rename = "type")]
        kind: Option<String>,
    }
    let peek: Peek = serde_json::from_str(text).ok()?;
    match peek.kind.as_deref()? {
        "session" => Some("session"),
        "terminal" => Some("terminal"),
        "agentChat" => Some("agentChat"),
        _ => None,
    }
}

/// A relay message for Atem (`{"type":"relay",…}`, atem-session-v1.md
/// §R9.9: the relay's `push_ack`), from its `type`.
#[cfg(test)]
fn is_relay_message(text: &str) -> bool {
    let features = crate::runtime::test_hooks::host_features();
    is_relay_message_with(
        text,
        features.controls || features.custody,
        features.mailboxes(),
        features.custody,
    )
}

/// Classify relay messages using this link's Station setting
/// (`station_messages`: the runtime's `HostFeatures::controls`, or unlock
/// custody's plumbing, which runs a Station link too), whether a mailbox of
/// the runtime's own runs (`mailboxes`: `HostFeatures::mailboxes`), and
/// whether custody's does (`custody`: `HostFeatures::custody`, #234).
fn is_relay_message_with(text: &str, station_messages: bool, mailboxes: bool, custody: bool) -> bool {
    #[derive(Deserialize)]
    struct Peek {
        #[serde(rename = "type")]
        kind: Option<String>,
    }
    match serde_json::from_str::<Peek>(text) {
        Ok(peek) => peek.kind.is_some_and(|kind| kind == "relay"),
        // One the peek can't read (a duplicate key, a message cut short) is
        // a relay message only with the control feeds on, and only when its
        // top-level names say it is a Station's to this host (with a mailbox
        // of the host's own running, a mailbox message to it too): it goes
        // to the Station link, whose strict reader answers it as a Station
        // fault (host-work-v1 §11.4, §11.5; Task 33 review m2). Otherwise,
        // and with the feeds off (as on main: ruling T33c, N1), it is
        // dropped unread.
        Err(_) => {
            station_messages
                && crate::session_protocol::r9::peek::relay_op(text, |op| {
                    crate::session_protocol::r9::is_station_message(op)
                        || (mailboxes
                            && crate::session_protocol::r9::is_mailbox_message_to_host(op))
                        || (custody
                            && crate::session_protocol::r9::is_custody_message_to_host(op))
                })
        }
    }
}

/// Message types removed in atem-session r6 (§0): no compatibility, but
/// still answered, so a sender learns they are gone.
pub(crate) const REMOVED_OPS: &[&str] = &[
    "agentInput",
    "agentPrompt",
    "voiceCommand",
    "voiceToggle",
    "voice_toggle",
    "voiceRequest",
    "userCommand",
    "codexTaskRequest",
    "agentListRequest",
];

/// The plaintext relay-only messages (§R9.8a: the policy is set inside an
/// r9 channel only; no compatibility, never a hint).
pub(crate) const REMOVED_POLICY_OPS: &[&str] = &["transportPolicy", "transportPolicyAck"];

/// The detail a removed op is refused with, when `text` is one.
pub(crate) fn removed_op_detail(text: &str) -> Option<&'static str> {
    #[derive(Deserialize)]
    struct Peek {
        #[serde(rename = "type")]
        kind: Option<String>,
    }
    let kind = serde_json::from_str::<Peek>(text).ok()?.kind?;
    if REMOVED_OPS.contains(&kind.as_str()) {
        Some(crate::app::hosted::REMOVED_OP)
    } else if REMOVED_POLICY_OPS.contains(&kind.as_str()) {
        Some(crate::app::hosted::REMOVED_POLICY_OP)
    } else {
        None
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

/// The `data.id` of a `session` message, when it has one (no other check).
fn session_message_id(text: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Data {
        id: Option<String>,
    }
    #[derive(Deserialize)]
    struct Outer {
        #[serde(rename = "type")]
        kind: String,
        data: Option<Data>,
    }
    let outer: Outer = serde_json::from_str(text).ok()?;
    (outer.kind == "session")
        .then_some(outer.data?.id?)
        .filter(|id| crate::session_protocol::wire::is_uuid_v4(id))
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
    /// A `session`, `terminal` or `agentChat` message as its raw JSON text:
    /// the session host decodes those strictly itself. Inbound messages of
    /// those families always arrive as this; outbound, the text is written
    /// as is.
    #[serde(skip)]
    SessionWire(String),

    /// A `session`, `terminal` or `agentChat` message over its size bound
    /// (not kept): answered with an `error` (`re` = its session `id`, when
    /// it had a readable one).
    #[serde(skip)]
    SessionOversize { id: Option<String>, family: String },

    /// An op removed in atem-session r6 (`REMOVED_OPS`) or the plaintext
    /// relay-only messages (`REMOVED_POLICY_OPS`): answered with an `error`
    /// `unsupported_version` (its `detail`, `removed_op_detail`) and no effect.
    #[serde(skip)]
    RemovedOp { detail: String },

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
    /// counts on its socket when the link's reader read it (a relay or
    /// routed link's, whose route lives in the reader; none for Astation's
    /// local link, whose route the App moves in its drain and which the App
    /// stamps as it queues it): the host's Station link judges a `heads` at
    /// its place on the socket (designs/offline-tasks.md §3.7).
    #[serde(skip)]
    Relay(String, Option<crate::session_protocol::r9::route::RouteContact>),
    /// A relay message over 256 KiB (§R9.9, host-work-v1 §11.4), dropped by
    /// the reader before anything else reads it: after the two scans every
    /// message gets (a channel envelope? a session family?), its length,
    /// then a scan of its `type` that builds no tree. Only its size is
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
    /// link's reader): its text. On a relay or routed link the Station
    /// closes the socket after it.
    #[serde(skip)]
    ServiceSuspended(String),

    /// A `host_challenge`, `host_route_ok` or `host_route_refused` the
    /// Station sent through Astation's local link (`:8080`), as its raw
    /// JSON text, and when the link's reader read it (`host.delegated`
    /// only; the delegated host-work design I.5.8, session-v1 §R9.7b): for
    /// the link's local route, in order with Astation's messages
    /// ([`AstationClient::local_route_message`]), its times the reader's.
    #[serde(skip)]
    LocalRoute(String, std::time::Instant),

    #[serde(rename = "terminal")]
    Terminal(crate::terminal_share::Envelope),

    #[serde(rename = "agentChat")]
    AgentChat(crate::chat::wire::ChatEnvelope),

    #[serde(rename = "projectListRequest")]
    ProjectListRequest,

    #[serde(rename = "projectListResponse")]
    ProjectListResponse {
        projects: Vec<AgoraProject>,
        timestamp: String,
    },

    #[serde(rename = "tokenRequest")]
    TokenRequest {
        channel: String,
        uid: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        project_id: Option<String>,
    },

    #[serde(rename = "tokenResponse")]
    TokenResponse {
        token: String,
        channel: String,
        uid: String,
        expires_in: String,
        timestamp: String,
    },

    #[serde(rename = "statusUpdate")]
    StatusUpdate {
        status: String,
        data: std::collections::HashMap<String, String>,
    },

    #[serde(rename = "systemStatusRequest")]
    SystemStatusRequest,

    #[serde(rename = "systemStatusResponse")]
    SystemStatusResponse {
        status: SystemStatus,
        timestamp: String,
    },

    #[serde(rename = "claudeLaunchRequest")]
    ClaudeLaunchRequest {
        #[serde(skip_serializing_if = "Option::is_none")]
        context: Option<String>,
    },

    #[serde(rename = "claudeLaunchResponse")]
    ClaudeLaunchResponse {
        success: bool,
        message: String,
        timestamp: String,
    },

    #[serde(rename = "heartbeat")]
    Heartbeat { timestamp: String },

    #[serde(rename = "pong")]
    Pong { timestamp: String },

    #[serde(rename = "markTaskAssignment")]
    MarkTaskAssignment {
        #[serde(rename = "taskId")]
        task_id: String,
        #[serde(default, rename = "receivedAtMs")]
        received_at_ms: u64,
    },

    #[serde(rename = "markTaskResult")]
    MarkTaskResult {
        #[serde(rename = "taskId")]
        task_id: String,
        success: bool,
        message: String,
    },

    // ── Agent hub messages ────────────────────────────────────────────────

    #[serde(rename = "credentialProjectListRequest")]
    CredentialProjectListRequest,

    #[serde(rename = "credentialProjectListResponse")]
    CredentialProjectListResponse { report: crate::memory::credential_projects::ProjectReportWire },

    /// Atem → Astation: a streaming event from an agent.
    ///
    /// `event_type` is one of: `"text_delta"`, `"tool_call"`,
    /// `"tool_result"`, `"done"`, `"error"`, `"disconnected"`.
    #[serde(rename = "agentEvent")]
    AgentEventMsg {
        agent_id: String,
        session_id: String,
        event_type: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        data: Option<serde_json::Value>,
    },

    /// Astation → Atem: SSO tokens to use for BFF calls + paired session
    /// resolution. Repurposed in 2026-05; previously carried customer_id/
    /// customer_secret. Identical payload to the now-removed SsoTokenSync.
    #[serde(rename = "credentialSync")]
    CredentialSync {
        access_token: String,
        refresh_token: String,
        expires_at: u64,
        #[serde(default)]
        login_id: Option<String>,
        astation_id: String,
        save_credentials: bool,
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

    /// Astation → Atem: the account's encryption mode, as a signed
    /// `atem-account-state-v1` statement. Messages without one are ignored.
    #[serde(rename = "encryptionMode")]
    EncryptionMode {
        #[serde(default)]
        account_state: Option<crate::memory::statements::SignedWire>,
    },

    /// Atem → Astation: a verified device asks for `K`; `public_key` is its
    /// base64 X25519 device key, which Astation checks against its pin.
    #[serde(rename = "keyRequest")]
    KeyRequest { public_key: String },

    /// Astation → Atem: `K` sealed to this device with a signed grant.
    #[serde(rename = "keyGrant")]
    KeyGrant {
        #[serde(default)]
        grant: Option<crate::memory::grant::GrantWire>,
    },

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
    },

    /// Astation → Atem: after Touch ID, the signed device certificate, the
    /// signed account state, and signed grants (`K` when it exists).
    #[serde(rename = "deviceVerified")]
    DeviceVerified {
        device_verified: crate::memory::statements::SignedWire,
        account_state: crate::memory::statements::SignedWire,
        #[serde(default)]
        grants: Vec<crate::memory::grant::GrantWire>,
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
    /// prompt for it and answers with `atem-unlock-grant-v2` as a custodian;
    /// without it, today's v1 unlock (until the cutover retires it).
    #[serde(rename = "unlockRequest")]
    UnlockRequest {
        request: String,
        signature: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unlock_id: Option<String>,
    },

    /// Astation → Atem: after Touch ID, the storage key sealed to the
    /// request's `e_pub`, with a signed `atem-unlock-grant-v1`, or, to a
    /// request with `unlock_id`, `atem-unlock-grant-v2` (the same shape).
    #[serde(rename = "unlockGrant")]
    UnlockGrant { grant: crate::memory::statements::SignedWire, encapped_key: String, ciphertext: String },

    /// Astation → Atem: the unlock was denied. `revoked` is set when the
    /// user chose Deny and revoke (older Astations only say so in `reason`).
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

    /// Atem → Astation: a storage key sealed to Astation's encryption key,
    /// with a device-signed `atem-storage-rotate-v1`.
    #[serde(rename = "storageKeyRotate")]
    StorageKeyRotate { rotate: crate::memory::statements::SignedWire, encapped_key: String, ciphertext: String },

    /// Astation → Atem: the storage key is stored as pending (`atem-storage-ack-v1`).
    #[serde(rename = "storageKeyAck")]
    StorageKeyAck { ack: crate::memory::statements::SignedWire },

    /// Astation → Atem: the rotate was refused. `pending_kid` names the
    /// pending key Astation is committed to when that is the reason; the
    /// device may give it up with `storageKeyAbandon` and send the rotate again.
    #[serde(rename = "storageKeyRejected")]
    StorageKeyRejected {
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pending_kid: Option<String>,
    },

    /// Atem → Astation: this device switched to the new storage key
    /// (device-signed `atem-storage-confirm-v1`); Astation drops the old one.
    #[serde(rename = "storageKeyConfirm")]
    StorageKeyConfirm { confirm: crate::memory::statements::SignedWire },

    /// Atem → Astation: a device-signed `atem-storage-abandon-v1`; Astation
    /// drops its pending key only if it is exactly the one named (the kid
    /// stays acked, so it is never reused). A replay is a no-op.
    #[serde(rename = "storageKeyAbandon")]
    StorageKeyAbandon { abandon: crate::memory::statements::SignedWire },

    #[serde(rename = "encryptionMigrationComplete")]
    EncryptionMigrationComplete { mode: String, kid: String, completion: crate::memory::statements::SignedWire },

}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgoraProject {
    pub id: String,
    pub name: String,
    pub description: String,
    pub created_at: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemStatus {
    pub connected_clients: i32,
    pub claude_running: bool,
    pub uptime_seconds: u64,
    pub projects: i32,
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
    terminal_sender: Option<mpsc::Sender<OutboundMessage>>,
    receiver: Option<mpsc::Receiver<AstationMessage>>,
    transport_tasks: Vec<tokio::task::JoinHandle<()>>,
    atem_id_override: Option<String>,
    #[cfg(test)]
    #[cfg(test)]
    local_token_path_override: Option<std::path::PathBuf>,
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
    /// Encryption messages held until they can be applied: ones that arrived
    /// before Astation said who it is (a pairing-code relay connection never
    /// authenticates), or during device verification.
    held_encryption: Vec<AstationMessage>,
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
    /// `pairing_attempt_id` instead of a new code (`with_pairing_attempt`).
    pairing_attempt: Option<(String, String)>,
    /// The cred agent encryption messages and reports use (`with_agent`);
    /// `None` is this user's agent.
    agent: Option<std::sync::Arc<dyn crate::memory::cred_agent::CredAgentApi>>,
    /// A handle for one runtime operation (`op_view`): it waits for a
    /// migration the link is finishing instead of skipping its own.
    is_op_view: bool,
    /// How this client reached Astation, once connected (`atem status`).
    via: Option<LinkVia>,
    relay_origin: Option<String>,
    /// The runtime's host route state (§R9.7b): a relay link answers the
    /// relay's `host_challenge` from it (`with_host_route`).
    host_route: Option<crate::session_protocol::r9::route::RouteHandle>,
    /// The carrier, room and `atem_id` of the link `connect_raw` opens next
    /// (taken by it): only a relay identity link answers the relay's
    /// challenges, and only a local link `with_local_host_route` the
    /// Station's that Astation's proxy forwards.
    route_link: Option<(crate::session_protocol::r9::route::Carrier, String, String)>,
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
    /// link that answers no challenge (local, LAN, or not the runtime's).
    route_ok: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// What the host's Station link reads of the link's route (a Station's
    /// sign, the proofs, the `host_features` announcements handed to the
    /// socket), shared with its reader's `LinkRoute` (designs/offline-
    /// tasks.md §3.7; a local link's is its own route's, `route_contact`).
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
    /// With the control feeds on (`with_local_host_route`): the relay room
    /// its local links answer the Station's challenge for (the pairing's
    /// Astation id, the room its relay link uses).
    local_room: Option<String>,
    /// The local link's route (§R9.7b through Astation's `:8080`, design
    /// I.5.8), made by `connect_raw` for each socket of a local link.
    local_route: Option<crate::session_protocol::r9::route::LinkRoute>,
    /// A Station's `service_suspended` (its proof's refusal, or the open
    /// link's notice) read while the connect path authenticated the link
    /// (the delegated host-work design III.5): its text. A relay link's
    /// connect then fails ([`ServiceSuspendedError`]); a local link keeps
    /// it for the App (`take_connect_suspension`).
    connect_suspension: Option<String>,
    /// The names the runtime announces (`HostFeatures::announced`, as its
    /// start decided them: `host.senders` with the `[host_senders]` opt-in
    /// or the debug hook, `host.native_mail` with `host.delegated`,
    /// designs/offline-tasks.md §3.1; set by `with_runtime_host_features`,
    /// none for any other client): its links announce them in one
    /// `host_features` after each verified route proof, on the same socket
    /// (#120 7428460136; `LinkRoute::announcement`).
    announce: Vec<&'static str>,
    /// A mailbox of the runtime's own runs (`HostFeatures::mailboxes`:
    /// `host.senders` or `host.native_mail`): a mailbox message keeps its
    /// own bound (host-work-v1 §11.5 rule 9; designs/offline-tasks.md §2.4).
    mailbox_bound: bool,
    /// The runtime's control feeds (`HostFeatures::controls`), or unlock
    /// custody's plumbing (`HostFeatures::custody`, which runs a Station
    /// link too): a Station's message to this host that the peek can't read
    /// still reaches the Station link (`is_relay_message_with`).
    station_messages: bool,
    /// Unlock custody's plumbing (`HostFeatures::custody`, #234): a
    /// custody answer the peek can't read reaches the Station link too.
    custody_messages: bool,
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

/// How a link reached Astation, for `atem status`: never a secret (no
/// session, token or relay room code).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkVia {
    Local,
    /// The relay's host and this Atem's id in the room.
    Relay { label: String },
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
    if atem_id.is_empty() {
        host.to_string()
    } else {
        format!("{host} as {atem_id}")
    }
}

/// One encryption migration at a time per profile: the runtime's link and
/// an operation on it may both be asked to finish one. Keyed by the
/// profile's cred directory (`CredPaths::dir`), so profiles that share a
/// process (one temp profile per test) never wait on or skip for each other.
/// A runtime serves one profile, so the map holds one entry there and is
/// never pruned.
pub(crate) fn migration_lock(cred: &crate::paths::CredPaths) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, OnceLock};
    static LOCKS: OnceLock<Mutex<HashMap<std::path::PathBuf, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    let mut locks = LOCKS.get_or_init(Default::default).lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    locks.entry(cred.dir.clone()).or_default().clone()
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

/// Shown when a signed account state or key grant changed this device's
/// encryption mode or key id and needed no migration.
pub const ENCRYPTION_STATE_UPDATED: &str = "Account encryption state updated";

/// Status of an encryption message held for later; internal, not shown.
pub const HOLDING_ENCRYPTION: &str = "Holding an encryption message until Astation's identity is known";

/// At most this many held encryption messages are kept (the newest).
const MAX_HELD_ENCRYPTION: usize = 16;

impl AstationClient {
    pub fn new() -> Self {
        Self {
            sender: None,
            channel_inflight: Default::default(),
            receiver: None,
            terminal_sender: None,
            transport_tasks: Vec::new(),
            atem_id_override: None,
            #[cfg(test)]
            #[cfg(test)]
            local_token_path_override: None,
            ws_closed: false,
            peer_close: None,
            socket_id: 0,
            connected_astation_id: None,
            answered_challenge: None,
            held_encryption: Vec::new(),
            profile: None,
            capture: None,
            pairing_notice: None,
            pairing_attempt: None,
            agent: None,
            is_op_view: false,
            via: None,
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
            local_room: None,
            local_route: None,
            connect_suspension: None,
            announce: Vec::new(),
            mailbox_bound: false,
            station_messages: false,
            custody_messages: false,
        }
    }

    pub(crate) fn with_runtime_host_features(
        mut self,
        features: crate::runtime::test_hooks::HostFeatures,
    ) -> Self {
        self.announce = features.announced();
        self.mailbox_bound = features.mailboxes();
        self.station_messages = features.controls || features.custody;
        self.custody_messages = features.custody;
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

    /// With the control feeds on: its local links (Astation's `:8080`)
    /// answer the Station's `host_challenge`, which Astation's proxy
    /// forwards, from `handle`, for `room`: the pairing's Astation id, the
    /// relay room its relay links answer for (§R9.7b; design I.5.8).
    pub(crate) fn with_local_host_route(
        mut self,
        handle: crate::session_protocol::r9::route::RouteHandle,
        room: &str,
    ) -> Self {
        self.host_route = Some(handle);
        self.local_room = Some(room.to_owned());
        self
    }

    /// A `host_challenge` or a verdict the Station sent through Astation's
    /// local link ([`AstationMessage::LocalRoute`]), read by the link's
    /// reader at `read_at`, in order with Astation's messages: a challenge
    /// is answered from the link's route while Astation has authenticated
    /// the link (one proof at a time: the authentication's first at once, a
    /// fresh one 30 s after the previous one's verdict), a verdict checked;
    /// a verified proof's `ok` followed on the link by `host_features`
    /// listing what the runtime announces (#120 7428460136;
    /// designs/offline-tasks.md §2.4).
    /// The verdict, when one counted.
    pub(crate) fn local_route_message(
        &mut self,
        text: &str,
        read_at: std::time::Instant,
    ) -> Option<crate::session_protocol::r9::route::RouteResult> {
        let trust_gen = self.capture_trust_gen();
        let route = self.local_route.as_mut()?;
        if crate::session_protocol::r9::route::is_host_challenge(text) {
            if let Some(answer) = route.answer_under_at(text, trust_gen, read_at) {
                let _ = self.try_send_wire(answer, false);
            }
            return None;
        }
        let verdict = route.on_reply_at(text, read_at);
        // #120 7428460136: after a verified proof, on the same socket, in
        // order with what the host sends next (Astation's proxy forwards it
        // unchanged). Counted for the Station link only once handed to the
        // socket (designs/offline-tasks.md §3.7).
        let contact = route.contact_cell();
        if let Some(features) = route.announcement(verdict.as_ref(), &self.announce)
            && self.try_send_wire(features, false).is_ok()
        {
            crate::session_protocol::r9::route::announced_on(&contact);
        }
        verdict
    }

    /// A `host_challenge` or a verdict the Station sent through Astation's
    /// local link before (or while) Astation authenticated it: ignored by
    /// the link's route with a runtime.log line within its bound, never
    /// answered.
    pub(crate) fn local_route_ignored(&mut self, text: &str) {
        if let Some(route) = self.local_route.as_mut() {
            route.ignore(text);
        }
    }

    /// The local route's latest proof, with no verdict 35 s after it went,
    /// counts as unanswered now (one runtime.log line; nothing goes on the
    /// link): asked each pass. The mark is provisional until every message
    /// the reader read before it was handled: a verdict read before the
    /// mark still counts, pacing the next proof from itself.
    pub(crate) fn check_local_route(&mut self) {
        if let Some(route) = self.local_route.as_mut() {
            route.check_unanswered();
        }
    }

    /// The host's identity changed on this socket (host-work-v1 §11.4): its
    /// route answers nothing more there (a local link's, and a relay link's
    /// fresh challenges, which its reader answers, §R9.7b).
    pub(crate) fn retire_route(&mut self) {
        if let Some(route) = self.local_route.as_mut() {
            route.retire();
        }
        if let Some(flag) = &self.route_retired {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// A `service_suspended` read while the connect path authenticated a
    /// link that connected anyway (Astation's local link, which the
    /// Station's suspension never closes; the delegated host-work design
    /// III.5), for the App to record; taken once.
    pub(crate) fn take_connect_suspension(&mut self) -> Option<String> {
        self.connect_suspension.take()
    }

    /// A local link (Astation's `:8080`) opened without a local route
    /// (`with_local_host_route`): it answers no challenge Astation's proxy
    /// forwards until a reconnect gives it one (unlock custody's plumbing
    /// once a list is pinned, #234: `App::route_reconnect_due`).
    pub(crate) fn local_route_missing(&self) -> bool {
        matches!(self.via, Some(LinkVia::Local)) && self.local_route.is_none()
    }

    /// A local link whose route has never proved on its socket (and isn't
    /// retired): the Station's challenge came while the host couldn't
    /// answer it (its list held or frozen, not pinned yet), and the proxy
    /// sends no fresh one unprompted. Unlock custody's plumbing reconnects
    /// it once the host can answer again (`App::route_reconnect_due`; row
    /// 7's review, M5).
    pub(crate) fn local_route_unproved(&self) -> bool {
        matches!(self.via, Some(LinkVia::Local))
            && self.local_route.as_ref().is_some_and(|route| {
                !route.retired()
                    && !route
                        .proved_flag()
                        .load(std::sync::atomic::Ordering::SeqCst)
            })
    }

    /// The local route answers nothing more on this socket (retired, or a
    /// challenge under another identity than the socket's).
    pub(crate) fn local_route_retired(&self) -> bool {
        self.local_route
            .as_ref()
            .is_some_and(crate::session_protocol::r9::route::LinkRoute::retired)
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
    /// relay link's URL and the route proof of both the relay link and a
    /// local link (one source).
    fn link_identity(&self) -> (String, String) {
        let hostname = hostname::get()
            .map(|h| h.to_string_lossy().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        let atem_id = self.resolved_atem_id(&hostname);
        (hostname, atem_id)
    }

    /// Encryption messages and reports use `agent` (not this user's).
    pub(crate) fn with_agent(
        mut self,
        agent: std::sync::Arc<dyn crate::memory::cred_agent::CredAgentApi>,
    ) -> Self {
        self.agent = Some(agent);
        self
    }

    /// The cred agent of this client (started on demand when it's the user's).
    fn cred_agent(&self) -> std::sync::Arc<dyn crate::memory::cred_agent::CredAgentApi> {
        match &self.agent {
            Some(agent) => agent.clone(),
            None => crate::memory::cred_agent::default_agent(),
        }
    }

    /// The running cred agent of this client, never started.
    fn running_cred_agent(&self) -> Option<std::sync::Arc<dyn crate::memory::cred_agent::CredAgentApi>> {
        match &self.agent {
            Some(agent) => Some(agent.clone()),
            None => crate::memory::cred_agent::running_agent().map(std::sync::Arc::from),
        }
    }

    /// This client's profile (`with_profile`, else this user's).
    pub(crate) fn profile(&self) -> Result<crate::profile::Sources> {
        self.profile_sources()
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
    /// `atem_id`, before it prompts the owner), never a second code.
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
        view.terminal_sender = self.terminal_sender.clone();
        view.receiver = Some(rx);
        view.atem_id_override = self.atem_id_override.clone();
        #[cfg(test)]
        {
            view.local_token_path_override = self.local_token_path_override.clone();
        }
        view.connected_astation_id = self.connected_astation_id.clone();
        view.profile = self.profile.clone();
        view.capture = self.capture.clone();
        view.agent = self.agent.clone();
        view.is_op_view = true;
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
    /// current pairing (credentials Astation sends, for example).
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

    #[cfg(test)]
    pub(crate) fn set_capture_for_test(&mut self, capture: crate::pairing::Captured) {
        self.capture = Some(capture);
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

    /// How this client reached Astation (`None`: not connected yet).
    pub fn via(&self) -> Option<&LinkVia> {
        self.via.as_ref()
    }

    pub(crate) fn relay_origin(&self) -> Option<&str> {
        self.relay_origin.as_deref()
    }

    /// The selected Station's origin (`station_route::destination`,
    /// normalized by `normalize_relay`), whatever the link: the host's own
    /// Station (the delegated host-work design I.5.8). `None` when the
    /// selection can't be read.
    pub(crate) fn selected_station_origin(&self) -> Option<String> {
        let src = self.profile_sources().ok()?;
        let (origin, _) = crate::station_route::destination(&src, &self.device_atem_id()).ok()?;
        atem_client::station_route::normalize_relay(&origin).ok()
    }

    pub(crate) fn selected_destination_current(&self) -> bool {
        self.profile_sources().and_then(|src| {
            let (origin, blocked) = crate::station_route::destination(&src, &self.device_atem_id())?;
            Ok(match self.via() {
                Some(LinkVia::Local) => !blocked && crate::session_protocol::r9::host_policy::local_allowed(&src.paths.pairing),
                Some(LinkVia::Relay { .. }) => self.relay_origin() == Some(
                    atem_client::station_route::normalize_relay(&origin).unwrap_or(origin).as_str()),
                None => false,
            })
        }).unwrap_or(false)
    }

    #[cfg(test)]
    pub(crate) fn new_with_test_state(atem_id: &str, profile: &std::path::Path) -> Self {
        let mut client = Self::new();
        client.atem_id_override = Some(atem_id.to_string());
        client.profile = Some(crate::profile::Sources::in_dir(profile));
        client
    }

    /// The connect-time challenge/response alone (no credential report).
    #[cfg(test)]
    pub(crate) async fn authenticate_for_test(&mut self) -> Result<()> {
        let auth_required = self
            .wait_for_message(is_auth_required)
            .await
            .ok_or_else(|| anyhow!("Connection closed before auth_required"))?;
        self.authenticate_after_challenge(auth_required, false).await
    }

    /// The runtime.log lines the local route wrote on this socket.
    #[cfg(test)]
    pub(crate) fn local_route_lines_for_test(&self) -> u32 {
        self.local_route.as_ref().map_or(0, crate::session_protocol::r9::route::LinkRoute::socket_lines)
    }

    /// Pretend this socket is a local link the paired Astation `room`
    /// authenticated, with a route for `room` from `handle`
    /// (`with_local_host_route`'s), taken as the connect path takes an
    /// authentication (`mark_route_authenticated`).
    #[cfg(test)]
    pub(crate) fn local_route_for_test(
        &mut self,
        handle: crate::session_protocol::r9::route::RouteHandle,
        room: &str,
    ) {
        self.local_room = Some(room.to_owned());
        self.connected_astation_id = Some(room.to_owned());
        self.local_route = Some(crate::session_protocol::r9::route::LinkRoute::local(handle, room, "atem-test"));
        self.mark_route_authenticated();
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

    /// Pretend the runtime announces `names` on this client's links (and
    /// runs a mailbox of its own when they name `host.senders` or
    /// `host.native_mail`), mid-test
    /// (`with_runtime_host_features` sets them when a client is built).
    #[cfg(test)]
    pub(crate) fn announce_for_test(&mut self, names: &[&'static str]) {
        self.announce = names.to_vec();
        self.mailbox_bound = names.iter().any(|name| {
            [
                atem_client::host_features::HOST_SENDERS,
                atem_client::host_features::HOST_NATIVE_MAIL,
            ]
            .contains(name)
        });
    }

    /// Pretend Astation began authenticating this local link again, as
    /// `answer_auth_required` takes its `auth_required`: its route answers
    /// nothing until Astation's reply (`upgrade_routed`, as the App's
    /// re-authentication takes it).
    #[cfg(test)]
    pub(crate) fn local_route_unauthenticated_for_test(&mut self) {
        if let Some(route) = self.local_route.as_mut() {
            route.unauthenticated();
        }
    }

    /// Pretend the client's socket is `socket_id` (a reconnect makes a new
    /// one).
    #[cfg(test)]
    pub(crate) fn socket_id_for_test(&mut self, socket_id: u64) {
        self.socket_id = socket_id;
    }

    /// Pretend this is a relay link that answered no challenge (an
    /// operation's link, §R9.7b).
    #[cfg(test)]
    pub(crate) fn relay_link_for_test(&mut self) {
        self.via = Some(LinkVia::Relay { label: "relay.test as atem-x".into() });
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

    /// Drops the injected profile: `profile()` then fails, as a runtime
    /// client's does when config.toml can't be loaded.
    #[cfg(test)]
    pub(crate) fn forget_profile_for_test(&mut self) {
        self.profile = None;
    }

    /// Holds back everything sent from now on until the returned handle's
    /// `resume`, which hands it to the real writer in order.
    #[cfg(test)]
    pub(crate) fn pause_writer_for_test(&mut self) -> PausedWriter {
        let (tx, rx) = mpsc::unbounded_channel::<OutboundMessage>();
        let writer = self.sender.replace(tx).expect("a connected client");
        PausedWriter { rx, writer }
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

    /// Pretend the link reached Astation `via`.
    #[cfg(test)]
    pub(crate) fn set_via_for_test(&mut self, via: LinkVia) {
        self.via = Some(via);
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
        self.terminal_sender = None;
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
        self.local_route = None;
    }

    /// Connect WebSocket and authenticate (local Astation connections).
    pub async fn connect(&mut self, url: &str) -> Result<()> {
        self.connect_with_auth_mode(url, true).await
    }

    /// Connect using an existing proof or same-user bootstrap without prompting.
    pub async fn connect_without_pairing(&mut self, url: &str) -> Result<()> {
        self.connect_with_auth_mode(url, false).await
    }

    async fn connect_with_auth_mode(&mut self, url: &str, allow_pairing: bool) -> Result<()> {
        // With the control feeds on, the link answers the Station's challenge
        // Astation's proxy forwards, for the relay link's room and `atem_id`
        // (§R9.7b; design I.5.8).
        if let Some(room) = self.local_room.clone() {
            let (_, atem_id) = self.link_identity();
            self.route_link = Some((crate::session_protocol::r9::route::Carrier::Local, room, atem_id));
        }
        self.connect_raw(url).await?;
        let result = self
            .authenticate(
                Duration::from_secs(5),
                Duration::from_secs(300),
                allow_pairing,
            )
            .await;
        if result.is_err() {
            self.abort_transport();
        } else {
            self.via = Some(LinkVia::Local);
            self.mark_route_authenticated();
        }
        result
    }

    /// Connect WebSocket transport only, without authentication.
    /// Used by relay flow where auth happens separately after code exchange.
    pub async fn connect_raw(&mut self, url: &str) -> Result<()> {
        // §R9.7b: a relay identity link answers the relay's challenge in its
        // reader, as it arrives (the authentication reads nothing else).
        // A local link (`with_local_host_route`) answers the Station's
        // challenge Astation's proxy forwards in its client instead, in
        // order with Astation's messages (`local_route_message`).
        use crate::session_protocol::r9::route::{Carrier, LinkRoute};
        let route_link = self.route_link.take();
        self.abort_transport();
        let (mut route, local_route) = match (&self.host_route, route_link) {
            (Some(handle), Some((Carrier::Relay, room, atem_id))) => {
                (Some(LinkRoute::new(handle.clone(), &room, &atem_id)), None)
            }
            (Some(handle), Some((Carrier::Local, room, atem_id))) => {
                (None, Some(LinkRoute::local(handle.clone(), &room, &atem_id)))
            }
            _ => (None, None),
        };
        let local_link = local_route.is_some();
        self.local_route = local_route;
        self.route_authenticated = route.as_ref().map(|route| route.authenticated_flag());
        self.route_proved = route.as_ref().map(|route| route.proved_flag());
        self.route_ok = route.as_ref().map(|route| route.routed_ok_flag());
        self.route_contact = route.as_ref().map(|route| route.contact_cell());
        self.route_retired = route.as_ref().map(|route| route.retired_flag());
        let (ws_stream, _) = tokio::time::timeout(Duration::from_secs(5), connect_async_with_config(url, Some(link_ws_config()), false))
            .await
            .map_err(|_| anyhow!("WebSocket connection timed out after 5s"))?
            .map_err(|e| anyhow!("Failed to connect to WebSocket: {}", e))?;

        let (mut write, mut read) = ws_stream.split();
        let (tx, rx) = mpsc::channel::<AstationMessage>(64);
        let (msg_tx, mut msg_rx) = mpsc::unbounded_channel::<OutboundMessage>();

        let (terminal_tx, mut terminal_rx) = mpsc::channel::<OutboundMessage>(32);
        // A new socket: nothing of the old one is in flight.
        self.channel_inflight = Default::default();
        let inflight = self.channel_inflight.clone();

        // Spawn task to handle outgoing messages
        let writer_task = tokio::spawn(async move {
            loop {
                let outbound = tokio::select! {
                    outbound = msg_rx.recv() => outbound,
                    outbound = terminal_rx.recv() => outbound,
                };
                let Some(outbound) = outbound else { break; };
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
        let announce = self.announce.clone();
        let mailbox_bound = self.mailbox_bound;
        let station_messages = self.station_messages;
        let custody_messages = self.custody_messages;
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
                                // Over every bound of its family too: answered
                                // as oversize, its id unread (never parsed).
                                Oversize::Other(family) if matches!(family.as_str(), "session" | "terminal" | "agentChat") => {
                                    if tx.send(AstationMessage::SessionOversize { id: None, family }).await.is_err() {
                                        break;
                                    }
                                    continue;
                                }
                                Oversize::Other(_) | Oversize::Unreadable => {
                                    eprintln!("atem: an oversize message whose type its first bytes don't name as a session family was dropped unread ({} bytes)", text.len());
                                    continue;
                                }
                            }
                        } else if crate::session_protocol::r9::envelope::is_envelope(&text) {
                            if tx.send(AstationMessage::Channel(text)).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        let astation_msg = match session_family(&text) {
                            Some(family) if text.len() > if family == "terminal" { 32 * 1024 } else { crate::session_protocol::wire::MAX_MESSAGE_BYTES } => {
                                Some(AstationMessage::SessionOversize { id: session_message_id(&text), family: family.to_string() })
                            }
                            Some(_) => Some(AstationMessage::SessionWire(text)),
                            // §R9.9, host-work-v1 §11.4: a relay message over
                            // 256 KiB is dropped before anything else reads it:
                            // the length first, then a scan of its `type` that
                            // builds no tree; only its size is passed on.
                            // While a mailbox of the host's own runs
                            // (`host.senders` or `host.native_mail`), a
                            // mailbox message keeps 512 KiB (host-work-v1
                            // §11.5 rule 9).
                            None if text.len() > crate::app::hosted::RELAY_MESSAGE_BYTES
                                && is_relay_message_with(&text, station_messages, mailbox_bound, custody_messages)
                                && text.len() > crate::app::hosted::relay_bound_with(&text, mailbox_bound) => {
                                Some(AstationMessage::RelayTooLarge(text.len()))
                            }
                            None if removed_op_detail(&text).is_some() => {
                                removed_op_detail(&text).map(|detail| AstationMessage::RemovedOp { detail: detail.into() })
                            }
                            // §R9.7b: answered here (one proof at a time: the
                            // first before Astation authenticated the link, a
                            // fresh one 30 s after its proof's verdict or
                            // unanswered mark, none once routed); never passed
                            // on. A local link's goes to its client, in order
                            // with Astation's messages (design I.5.8).
                            None if crate::session_protocol::r9::route::is_host_challenge(&text) => {
                                match route.as_mut() {
                                    Some(route) => {
                                        if let Some(answer) = route.answer_when_open(&text).await {
                                            let _ = route_tx.send(OutboundMessage { message: AstationMessage::SessionWire(answer), delivered: None });
                                        }
                                    }
                                    None if local_link => {
                                        if tx.send(AstationMessage::LocalRoute(text, std::time::Instant::now())).await.is_err() {
                                            break;
                                        }
                                    }
                                    None if !route_ignored => {
                                        route_ignored = true;
                                        eprintln!("atem: r9: a host_challenge on a link that isn't a relay identity link was ignored");
                                    }
                                    None => {}
                                }
                                None
                            }
                            // The Station's notice on the open link (the
                            // delegated host-work design III.5), read strictly
                            // here; one the reader refuses is dropped, counted.
                            // Told by its top-level names with no tree
                            // (`peek`, review L3).
                            None if crate::session_protocol::r9::peek::relay_op(&text, |op| {
                                op == atem_client::station_notice::OP_SERVICE_SUSPENDED
                            }) => {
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
                            }
                            // §R9.7b: the relay's reply to this link's proof,
                            // checked here (never passed on raw). After a
                            // verified proof, with names the runtime
                            // announces, `host_features` goes on this
                            // socket's own queue before anything the App
                            // sends once it hears of the verdict (#120
                            // 7428460136).
                            None if is_relay_message_with(&text, station_messages, mailbox_bound, custody_messages) => match route.as_mut().map(|route| {
                                let verdict = route.on_reply(&text);
                                if let Some(features) = route.announcement(verdict.as_ref(), &announce)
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
                                // The Station's verdict on a local link's proof:
                                // its client checks it, in order.
                                None if local_link && atem_client::host_route::RelayReply::parse(text.as_bytes()).is_some() => {
                                    Some(AstationMessage::LocalRoute(text, std::time::Instant::now()))
                                }
                                // Stamped with the route's counts now, in
                                // order with the route events this reader
                                // counted (designs/offline-tasks.md §3.7).
                                _ => {
                                    let stamp = route.as_ref().map(|route| route.contact());
                                    Some(AstationMessage::Relay(text, stamp))
                                }
                            },
                            // The pairing bootstrap: read strictly (bound,
                            // exact shapes), never through the generic decoder.
                            None if crate::pairing_wire::is_pairing(&text) => Some(match crate::pairing_wire::parse(&text) {
                                Ok(message) => message,
                                Err(reason) => AstationMessage::PairingInvalid { reason: reason.to_string() },
                            }),
                            None if serde_json::from_str::<serde_json::Value>(&text).ok()
                                .is_some_and(|v| v.get("type").and_then(|t| t.as_str()) == Some("stationRoute")) => {
                                (text.len() <= atem_client::station_route::MAX_BYTES)
                                    .then_some(AstationMessage::StationRoute(text))
                            }
                            None => serde_json::from_str::<AstationMessage>(&text).ok(),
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
        self.terminal_sender = Some(terminal_tx);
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

    /// Authenticate with Astation after WebSocket connection.
    /// Waits for auth_required, then sends session ID or pairing code.
    /// `challenge_timeout` controls how long to wait for `auth_required`.
    /// `completion_timeout` bounds everything after the challenge, including
    /// session proof and interactive pairing.
    async fn authenticate(
        &mut self,
        challenge_timeout: Duration,
        completion_timeout: Duration,
        allow_pairing: bool,
    ) -> Result<()> {
        // Wait for auth_required message (with timeout)
        let auth_required = tokio::time::timeout(
            challenge_timeout,
            self.wait_for_message(is_auth_required)
        )
        .await
        .map_err(|_| anyhow!("Timeout waiting for auth_required"))?
        .ok_or_else(|| anyhow!("Connection closed before auth_required"))?;

        let result = tokio::time::timeout(
            completion_timeout,
            self.authenticate_after_challenge(auth_required, allow_pairing),
        )
        .await
        .map_err(|_| anyhow!("Authentication timed out"))?;
        if result.is_ok() { let _ = self.report_credential_projects().await; }
        result
    }

    /// A relay identity link: Astation's `auth_required` (authenticated as
    /// [`Self::authenticate`] does), or the relay's verdict on this host's
    /// route proof (§R9.7b), whichever comes first within
    /// `challenge_timeout`. `host_route_ok` leaves the link routed for r9
    /// only (`routed`), pinned to the pairing's Astation `room` for a later
    /// `auth_required`; `host_route_refused` fails the connect.
    ///
    /// The verdict counts in either order: when `auth_required` comes
    /// first, an `ok` arriving while Astation authenticates (or, once
    /// Astation failed, within [`ROUTE_VERDICT_GRACE`] of a proof that went
    /// out) routes the link; Astation's reply then goes to the routed link
    /// (`RoutedAuth::Pending`), and a denial, expiry or timeout leaves it
    /// routed (`RoutedAuth::Failed`), as on a link routed first.
    async fn authenticate_or_route(
        &mut self,
        room: &str,
        challenge_timeout: Duration,
        completion_timeout: Duration,
        allow_pairing: bool,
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
            // is the connect's (`connect_relay_identity_with_mode`).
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
                Err(anyhow!("the relay refused this host's route ({code})"))
            }
            auth_required => {
                self.route_wait = Some(RouteWait {
                    hand_over: !allow_pairing,
                    verdict: None,
                });
                let result = tokio::time::timeout(
                    completion_timeout,
                    self.authenticate_after_challenge(auth_required, allow_pairing),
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
                        let _ = self.report_credential_projects().await;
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
    /// unanswered mark still, §R9.7b); a local link's route may answer one
    /// in this authentication, when it is the paired Astation's (the room
    /// it answers for), design I.5.8.
    fn mark_route_authenticated(&mut self) {
        if let Some(flag) = &self.route_authenticated {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        // Under the pairing's trust generation now: a local route retires
        // itself when it isn't its socket's (a rebind meanwhile).
        let trust_gen = self.capture_trust_gen();
        if let Some(route) = self.local_route.as_mut()
            && self.local_room.is_some()
            && self.connected_astation_id == self.local_room
        {
            route.authenticated_under(trust_gen);
        }
    }

    /// The pairing's host trust generation this connection runs under (its
    /// capture, which a rebind on it adopts), if it captured one.
    fn capture_trust_gen(&self) -> Option<u64> {
        self.capture
            .as_ref()
            .map(|capture| capture.state.host_trust_gen)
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
    /// proves, so it counts as unproved. `false` for a local or LAN link,
    /// which never answers a challenge.
    pub(crate) fn route_unproved(&self) -> bool {
        use std::sync::atomic::Ordering;
        if !matches!(self.via, Some(LinkVia::Relay { .. })) {
            return false;
        }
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
    /// `host_features` announcements handed to it; a local link's from its
    /// own route, a relay link's from its reader's cell, none for a link
    /// that answers no challenge.
    pub(crate) fn route_contact(&self) -> crate::session_protocol::r9::route::RouteContact {
        if let Some(route) = &self.local_route {
            return route.contact();
        }
        self.route_contact
            .as_ref()
            .map(|cell| *cell.lock().unwrap_or_else(|e| e.into_inner()))
            .unwrap_or_default()
    }

    /// The Station retired the announcement on the link's socket (its
    /// open-link `service_suspended` on Astation's local link, which stays:
    /// host-work-v1 §11.5 rule 6), counted in the route's cell in the order
    /// the App reads it with the announcements (designs/offline-tasks.md
    /// §3.7): the host's Station link reads the live count, never an older
    /// copy.
    pub(crate) fn note_route_retired(&self) {
        if let Some(route) = &self.local_route {
            route.note_retired();
        } else if let Some(cell) = &self.route_contact {
            crate::session_protocol::r9::route::retired_on(cell);
        }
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

    async fn authenticate_after_challenge(
        &mut self,
        auth_required: AstationMessage,
        allow_pairing: bool,
    ) -> Result<()> {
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
        // A loopback challenge is answered with the same-user bootstrap
        // proof, which names no pairing: a host paired with another Astation
        // (a phone's pairing, on a machine that runs the Mac app) takes no
        // local link from this one, before any proof goes out, so its
        // connect goes on to its paired Astation's relay room in the same
        // attempt (found answering Astation, #120 7808168234). First pairing
        // (no binding) is unchanged: `atem pair` needs the local Astation.
        if challenge.transport == "loopback"
            && let Some(paired) = self
                .capture
                .as_ref()
                .and_then(|capture| capture.state.binding.as_ref())
                .map(|binding| binding.astation_id.clone())
            && paired != astation_id
        {
            note_other_local_astation(&astation_id, &paired);
            return Err(anyhow!(
                "the local Astation is not the paired one ({paired}): using the relay"
            ));
        }

        if let Some((proof, session)) = self.auth_proof(&challenge)? {
            if let Some(capture) = self.capture.as_mut() {
                capture.session = session;
            }
            self.send_message(proof).await?;
            self.answered_challenge = Some((astation_id.clone(), challenge.challenge.clone()));
            let save = if allow_pairing { GrantSave::Pairing } else { GrantSave::UpdateBound };
            let response = self.wait_for_auth_response(&astation_id, save).await?;
            // §R9.7b: the relay routed the link meanwhile; Astation's reply
            // goes to the routed link (`authenticate_or_route`).
            if self.route_wait.as_ref().is_some_and(|w| w.hand_over && w.verdict == Some(true)) {
                return Ok(());
            }
            // III.5: the Station suspended this host's service meanwhile: a
            // relay link's connect fails (never a pairing on that socket).
            if self.route_wait.is_some()
                && let Some(text) = &self.connect_suspension
            {
                return Err(anyhow!("the Station suspended this host's service ({text})"));
            }
            if challenge.transport == "loopback" {
                return match response {
                    Some(AuthResponse::Authenticated) => self.guarded(|| Ok(())),
                    Some(AuthResponse::Denied(message)) => {
                        Err(anyhow!("Local authentication denied: {}", message))
                    }
                    Some(AuthResponse::SessionExpired) => {
                        Err(anyhow!("Unexpected local session expiry"))
                    }
                    None => Err(anyhow!("Connection closed during local authentication")),
                };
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

        let hostname = crate::auth::get_hostname();
        let atem_id = self.resolved_atem_id(&hostname);
        if !allow_pairing {
            return Err(self.no_session(
                SessionProblem::PairingRequired,
                "Pairing required",
                "Pairing required; run 'atem pair'",
            ));
        }

        // Session auth failed or no session - use explicit pairing.
        if let Some(capture) = self.capture.as_mut() {
            capture.session = None;
        }
        self.authenticate_with_pairing(&astation_id, &atem_id).await?;
        // Later checks compare against the session the grant saved.
        let granted = self
            .saved_session(&astation_id)?
            .map(|s| (s.session_id, s.token));
        if let Some(capture) = self.capture.as_mut() {
            capture.session = granted;
        }
        Ok(())
    }

    /// Authenticate using pairing code (fallback when session invalid/missing)
    async fn authenticate_with_pairing(&mut self, astation_id: &str, atem_id: &str) -> Result<()> {
        // The attempt `atem pair` started (its room code and hello id), else
        // a new code.
        let attempt = self.pairing_attempt.clone();
        let pairing_code = match &attempt {
            Some((code, _)) => code.clone(),
            None => crate::auth::generate_otp(),
        };
        let hostname = crate::auth::get_hostname();

        if attempt.is_none() {
            self.pairing_line("🔐 Pairing with Astation...");
            self.pairing_line(&format!("   Code: {}", pairing_code));
        }
        self.pairing_line("   Waiting for approval...");

        // Send pairing auth
        let mut auth_data = std::collections::HashMap::new();
        auth_data.insert("pairing_code".to_string(), pairing_code.clone());
        if let Some((_, attempt_id)) = &attempt {
            auth_data.insert("pairing_attempt_id".to_string(), attempt_id.clone());
        }
        auth_data.insert("hostname".to_string(), hostname.clone());
        auth_data.insert("display_name".to_string(), self.display_name());
        auth_data.insert("atem_id".to_string(), atem_id.to_string());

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

    /// Build the non-interactive proof answering `challenge`: the local
    /// bootstrap proof on loopback, else the saved session's proof. `None` when
    /// there is no saved session for that Astation. Shared by the connect path
    /// and re-authentication over an open socket so the two can't drift.
    /// Also returns the saved session the proof used (`None` on loopback).
    #[allow(clippy::type_complexity)]
    fn auth_proof(
        &self,
        challenge: &AuthChallenge,
    ) -> Result<Option<(AstationMessage, Option<(String, String)>)>> {
        let hostname = crate::auth::get_hostname();
        let atem_id = self.resolved_atem_id(&hostname);
        let astation_id = &challenge.astation_id;
        let mut auth_data = std::collections::HashMap::new();
        let mut used = None;
        if challenge.transport == "loopback" {
            let token = self
                .local_bootstrap_token()
                .ok_or_else(|| anyhow!("Astation local bootstrap token is unavailable"))?;
            auth_data.insert("method".to_string(), "local_proof".to_string());
            auth_data.insert("atem_id".to_string(), atem_id.clone());
            auth_data.insert("hostname".to_string(), hostname);
            auth_data.insert("display_name".to_string(), self.display_name());
            auth_data.insert(
                "proof".to_string(),
                device_auth_proof(&token, &challenge.challenge, astation_id, &atem_id, "local")?,
            );
        } else {
            if !self.session_usable(astation_id) {
                return Ok(None);
            }
            let Some(session) = self.saved_session(astation_id)? else {
                return Ok(None);
            };
            used = Some((session.session_id.clone(), session.token.clone()));
            auth_data.insert("session_id".to_string(), session.session_id.clone());
            auth_data.insert("atem_id".to_string(), atem_id.clone());
            auth_data.insert(
                "proof".to_string(),
                device_auth_proof(
                    &session.token,
                    &challenge.challenge,
                    astation_id,
                    &atem_id,
                    &session.session_id,
                )?,
            );
        }
        let proof = AstationMessage::StatusUpdate {
            status: "auth".to_string(),
            data: auth_data,
        };
        Ok(Some((proof, used)))
    }

    fn local_bootstrap_token(&self) -> Option<String> {
        #[cfg(all(test, unix))]
        if let Some(path) = self.local_token_path_override.as_deref() {
            return read_local_bootstrap_token_from(path);
        }
        read_local_bootstrap_token()
    }

    /// Refresh the saved session's activity after a successful session proof.
    fn refresh_saved_session(&self, astation_id: &str) {
        let result = self.profile_sources().and_then(|src| {
            crate::records::PairingRecord::update_locked(&src.paths.pairing, astation_id, |record| {
                if let Some(session) = record.session.as_mut().filter(|s| s.is_valid()) {
                    session.last_activity = crate::credentials::now_secs();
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
        // Not authenticated until Astation accepts the proof: a local link's
        // route answers no challenge meanwhile (design I.5.8).
        if let Some(route) = self.local_route.as_mut() {
            route.unauthenticated();
        }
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
            capture.session = used;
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
            // A Station's message through Astation's proxy before Astation
            // accepted this link: ignored, with a line (design I.5.8).
            if let AstationMessage::LocalRoute(text, _) = &msg {
                self.local_route_ignored(text);
                continue;
            }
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
                    AstationMessage::HostRouteRefused(_) => {
                        wait.verdict = Some(false);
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
            // ends a relay link's wait (Astation's local link stays).
            if let AstationMessage::ServiceSuspended(text) = &msg {
                self.connect_suspension = Some(text.clone());
                if self.route_wait.is_some() {
                    return Ok(None);
                }
                continue;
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
            // Only the authentication waits use this: a Station's message
            // through Astation's proxy before Astation accepted the link is
            // ignored, with a line (design I.5.8).
            if let AstationMessage::LocalRoute(text, _) = &msg {
                self.local_route_ignored(text);
            }
            // The Station's suspension (III.5) is the connect's, never
            // dropped with the waits' other messages.
            if let AstationMessage::HostRouteSuspended(text) | AstationMessage::ServiceSuspended(text) = &msg {
                self.connect_suspension = Some(text.clone());
            }
        }
        None
    }

    /// A separate bounded queue prevents a slow terminal viewer from growing
    /// the ordinary control-message queue or blocking the TUI loop.
    pub fn try_send_terminal(&self, envelope: crate::terminal_share::Envelope) -> Result<()> {
        self.terminal_sender.as_ref().ok_or_else(|| anyhow!("Not connected"))?
            .try_send(OutboundMessage { message: AstationMessage::Terminal(envelope), delivered: None })
            .map_err(|_| anyhow!("Terminal transport queue full or closed"))
    }

    /// A session-family message as raw JSON: terminal-v1 ones on the bounded
    /// terminal queue (in order with the frames), the rest on the control queue.
    pub fn try_send_wire(&self, text: String, terminal: bool) -> Result<()> {
        let outbound = OutboundMessage { message: AstationMessage::SessionWire(text), delivered: None };
        if terminal {
            return self.terminal_sender.as_ref().ok_or_else(|| anyhow!("Not connected"))?
                .try_send(outbound)
                .map_err(|_| anyhow!("Terminal transport queue full or closed"));
        }
        self.sender.as_ref().ok_or_else(|| anyhow!("Not connected to Astation"))?
            .send(outbound)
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
        self.try_send_channel_with(text, false).0
    }

    /// `try_send_channel`, with the write's delivery receipt when asked
    /// (a committed relay-only result: the local link closes after it).
    pub(crate) fn try_send_channel_with(&self, text: String, receipt: bool) -> (bool, Option<DeliveryReceipt>) {
        let (delivered, rx) = if receipt {
            let (tx, rx) = tokio::sync::oneshot::channel();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        (self.try_send_channel_delivered(text, delivered), rx)
    }

    fn try_send_channel_delivered(
        &self,
        text: String,
        delivered: Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
    ) -> bool {
        use std::sync::atomic::Ordering;
        let Some(sender) = self.sender.as_ref() else { return false };
        let len = text.len();
        if self.channel_inflight.load(Ordering::Relaxed) + len > CHANNEL_INFLIGHT_BYTES
            && self.channel_inflight.load(Ordering::Relaxed) > 0
        {
            return false;
        }
        self.channel_inflight.fetch_add(len, Ordering::Relaxed);
        let outbound = OutboundMessage { message: AstationMessage::Channel(text), delivered };
        if sender.send(outbound).is_err() {
            self.channel_inflight.fetch_sub(len, Ordering::Relaxed);
            return false;
        }
        true
    }

    pub async fn send_message(&self, message: AstationMessage) -> Result<()> {
        if let AstationMessage::Terminal(envelope) = message {
            return self.try_send_terminal(envelope);
        }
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

    /// Best effort metadata; failure never prevents the user's command.
    pub async fn report_credential_projects(&self) -> Result<()> {
        self.report_credential_projects_in(std::env::current_dir().ok()).await
    }

    /// `report_credential_projects` naming the Git project of `cwd`.
    pub(crate) async fn report_credential_projects_in(&self, cwd: Option<std::path::PathBuf>) -> Result<()> {
        // The binding first: nothing else is asked for a connection that has none.
        self.capture.as_ref().ok_or_else(|| anyhow!(crate::pairing::NO_BINDING))?.bound()?;
        crate::auth::pairing_session_in(&self.profile_sources()?)
            .map_err(|_| anyhow!("this machine isn't paired with an Astation"))?;
        let agent = match &self.agent {
            Some(agent) => agent.clone(),
            None => crate::memory::cred_agent::blocking(|| {
                crate::memory::cred_agent::running_agent().ok_or_else(|| anyhow!("cred agent is not running"))
            })
            .await
            .map(std::sync::Arc::from)?,
        };
        self.report_credential_projects_with(cwd, agent).await
    }

    /// The credential-project report signed by `agent` (`atem cred
    /// projects` runs in the runtime, for the CLI's directory).
    pub(crate) async fn report_credential_projects_with(
        &self,
        cwd: Option<std::path::PathBuf>,
        agent: std::sync::Arc<dyn crate::memory::cred_agent::CredAgentApi>,
    ) -> Result<()> {
        use crate::memory::cred_agent::{blocking, CredAgentApi};
        let astation_id = self.connected_astation_id.clone().ok_or_else(|| anyhow!("Astation identity is not known"))?;
        // Signed only under the pairing this connection authenticated with.
        let capture = self.capture.clone().ok_or_else(|| anyhow!(crate::pairing::NO_BINDING))?;
        capture.bound()?;
        let report = blocking(move || {
            let agent = crate::pairing::BoundAgent::new(capture, agent)?;
            if !agent.status()?.unlocked { return Err(anyhow!("cred agent is locked")); }
            let project = cwd.and_then(|cwd| crate::memory::project::detect_repo(&cwd)).map(|repo| repo.label);
            agent.credential_projects(&astation_id, project)
        }).await?;
        self.send_message_flushed(AstationMessage::CredentialProjectListResponse { report }).await
    }

    /// Persist encryption mode/key messages before application code handles
    /// ordinary Astation traffic. Returns a user-facing status when handled:
    /// `None` is "not an encryption message", the empty string is "handled,
    /// nothing to say" (callers show no line for it).
    pub async fn handle_encryption_message(
        &mut self,
        message: &AstationMessage,
    ) -> Result<Option<String>> {
        use crate::memory::cred_agent::{blocking, LOCKED};
        use crate::memory::verification::{apply_account_state, apply_grant, key_needed, Applied};

        if matches!(message, AstationMessage::CredentialProjectListRequest) {
            let _ = self.report_credential_projects().await;
            return Ok(Some(String::new()));
        }

        if !matches!(message, AstationMessage::EncryptionMode { .. } | AstationMessage::KeyGrant { .. }) {
            return Ok(None);
        }
        let Some(astation_id) = self.connected_astation_id.clone() else {
            // Applied once a connection knows the Astation (`apply_held_encryption`);
            // signatures are still checked against the pinned keys then.
            self.hold_encryption(message.clone());
            return Ok(Some(HOLDING_ENCRYPTION.into()));
        };
        // Applied only under the pairing this connection authenticated with
        // (never one removed or replaced since), under its lock. Before the
        // pairing has a binding (`atem pair` waiting for credentials), held
        // until it has one.
        let Some(capture) = self.capture.clone().filter(|c| c.state.binding.is_some()) else {
            self.hold_encryption(message.clone());
            return Ok(Some(HOLDING_ENCRYPTION.into()));
        };
        let paths = self.profile_sources()?.paths.cred;
        let agent = self.cred_agent();
        // What the device does before this message, to say only what changed:
        // its mode and key id for a state, the key id it holds for a grant.
        let mode_before = matches!(message, AstationMessage::EncryptionMode { .. })
            .then(|| Self::signed_mode_and_kid(&paths, &astation_id));
        let held_before = match message {
            AstationMessage::KeyGrant { .. } => {
                let (agent, astation_id) = (agent.clone(), astation_id.clone());
                blocking(move || Ok(agent.held_kid(&astation_id).ok().flatten())).await?
            }
            _ => None,
        };
        let applied = match message {
            AstationMessage::EncryptionMode { account_state } => {
                capture.apply(|| apply_account_state(&paths, &astation_id, account_state.as_ref()))?
            }
            AstationMessage::KeyGrant { grant } => {
                // Grants are opened only inside the cred agent (blocking socket I/O).
                let (paths, astation_id, grant) = (paths.clone(), astation_id.clone(), grant.clone());
                let (capture, agent) = (capture.clone(), agent.clone());
                blocking(move || capture.apply(|| apply_grant(&paths, agent.as_ref(), &astation_id, grant.as_ref()))).await?
            }
            _ => unreachable!("filtered above"),
        };
        let request_key = || async {
            // A grant can't be opened while the keys are locked: ask after `atem cred unlock`.
            let status = agent.clone();
            if !blocking(move || status.status().map(|status| status.unlocked)).await? {
                return Ok(Some(format!("Encryption key needed, but {LOCKED}")));
            }
            // Astation answers only for the device key it pinned, so ask with exactly that one.
            let trust = crate::memory::trust::TrustStore::load_from(&paths.trust)?;
            let public_key = trust
                .verified(&astation_id)
                .ok_or_else(|| anyhow!("this device isn't verified with this Astation"))?
                .device_pub
                .clone();
            self.send_message(AstationMessage::KeyRequest { public_key }).await?;
            Ok::<_, anyhow::Error>(Some("Encryption key requested from Astation".to_string()))
        };
        // Asks the agent whether K for the signed kid is held (blocking socket I/O).
        let needs_key = || {
            let (paths, astation_id, agent) = (paths.clone(), astation_id.clone(), agent.clone());
            blocking(move || key_needed(&paths, agent.as_ref(), &astation_id))
        };
        match applied {
            Applied::Ignored(reason) => Ok(Some(format!("Ignored {reason}"))),
            Applied::Locked => Ok(Some(format!("Ignored a key grant: {LOCKED}"))),
            Applied::Unchanged => {
                // A repeat of the stored state still asks for K if it is missing
                // (e.g. a keyRequest or grant was lost earlier).
                if needs_key().await? {
                    return request_key().await;
                }
                Ok(Some("Account encryption state unchanged".into()))
            }
            Applied::ModeChanged(state) | Applied::MigrationPending(state) => {
                if !state.mode.requires_key() {
                    // A running, unlocked agent drops the account's keys now; a
                    // locked one does at its next unlock.
                    let astation = astation_id.clone();
                    let running = self.running_cred_agent();
                    blocking(move || {
                        if let Some(agent) = running {
                            let _ = agent.held_kid(&astation);
                        }
                        Ok(())
                    })
                    .await?;
                }
                if needs_key().await? {
                    return request_key().await;
                }
                let changed = mode_before
                    .is_some_and(|before| Self::signed_mode_and_kid(&paths, &astation_id) != before);
                let migrated = self.finish_encryption_migration(&astation_id, state.kid).await?;
                Ok(Some(migrated.unwrap_or_else(|| Self::state_status(changed))))
            }
            Applied::KeyInstalled(kid) => {
                let changed = held_before.as_deref() != Some(kid.as_str());
                let migrated = self.finish_encryption_migration(&astation_id, Some(kid)).await?;
                Ok(Some(migrated.unwrap_or_else(|| Self::state_status(changed))))
            }
        }
    }

    /// The mode and key id of the newest signed account state governing
    /// `astation_id` (`effective_state`); the defaults (`off`, no key) before
    /// a verified device has one, as `account_mode` treats an unverified one.
    /// Unreadable trust state reads as the defaults too: it only decides
    /// whether a status line is shown.
    fn signed_mode_and_kid(
        paths: &crate::paths::CredPaths,
        astation_id: &str,
    ) -> (crate::memory::crypto::EncryptionMode, Option<String>) {
        crate::memory::trust::TrustStore::load_from(&paths.trust)
            .ok()
            .and_then(|trust| crate::memory::verification::effective_state(&trust, astation_id).ok().flatten())
            .and_then(|(_, state)| state)
            .map(|state| (state.mode, state.kid))
            .unwrap_or_default()
    }

    /// What a state that needed no migration says: the line only when this
    /// device's mode or key id changed, else nothing (an empty status).
    fn state_status(changed: bool) -> String {
        if changed { ENCRYPTION_STATE_UPDATED.into() } else { String::new() }
    }

    /// The migration's signed completion goes out only under the captured
    /// pairing.
    fn check_capture(&self) -> Result<()> {
        self.capture.as_ref().ok_or_else(|| anyhow!(crate::pairing::NO_BINDING))?.check()
    }

    /// Keeps an encryption message to apply later (`apply_held_encryption`).
    /// Anything else is not held.
    pub fn hold_encryption(&mut self, message: AstationMessage) {
        if !matches!(message, AstationMessage::EncryptionMode { .. } | AstationMessage::KeyGrant { .. }) {
            return;
        }
        if self.held_encryption.len() >= MAX_HELD_ENCRYPTION {
            self.held_encryption.remove(0);
        }
        self.held_encryption.push(message);
    }

    /// Takes the held encryption messages (`atem pair` replaces its
    /// pairing-code connection with an authenticated one, which holds them
    /// again with `hold_encryption`).
    pub fn take_held_encryption(&mut self) -> Vec<AstationMessage> {
        std::mem::take(&mut self.held_encryption)
    }

    /// Applies the held encryption messages, in arrival order, once this
    /// client knows its Astation; returns their status lines. Without an
    /// Astation id they stay held.
    pub async fn apply_held_encryption(&mut self) -> Vec<String> {
        let bound = self.capture.as_ref().is_some_and(|c| c.state.binding.is_some());
        if self.connected_astation_id.is_none() || !bound {
            return Vec::new();
        }
        let mut statuses = Vec::new();
        for message in std::mem::take(&mut self.held_encryption) {
            match self.handle_encryption_message(&message).await {
                Ok(Some(status)) if status.is_empty() => {}
                Ok(Some(status)) => statuses.push(status),
                Ok(None) => {}
                // Older than the state the verification just delivered: stale, not news.
                Err(error) if format!("{error:#}").contains(crate::memory::trust::STATE_OLDER_THAN_VERIFICATION) => {}
                Err(error) => statuses.push(format!("Ignored an encryption message: {error:#}")),
            }
        }
        statuses
    }

    /// Finishes this device's part of a pending migration of
    /// `astation_id`'s account under the newest signed state (`atem cred
    /// unlock` on an already unlocked device).
    pub(crate) async fn finish_pending_migration(&self, astation_id: &str) -> Result<Option<String>> {
        let trust = crate::memory::trust::TrustStore::load_from(&self.profile_sources()?.paths.cred.trust)?;
        let kid = crate::memory::verification::effective_state(&trust, astation_id)?
            .and_then(|(_, state)| state).and_then(|state| state.kid);
        self.finish_encryption_migration(astation_id, kid).await
    }

    /// Runs this device's part of a migration and reports it, one at a
    /// time: the runtime's link skips one an operation is running (that
    /// operation reports it); an operation waits for the link's. `None`: no
    /// migration was pending, so there was nothing to run or report.
    async fn finish_encryption_migration(&self, astation_id: &str, kid: Option<String>) -> Result<Option<String>> {
        self.check_capture()?;
        let src = self.profile_sources()?;
        let lock = migration_lock(&src.paths.cred);
        let _one = if self.is_op_view {
            lock.lock_owned().await
        } else {
            match lock.try_lock_owned() {
                Ok(guard) => guard,
                Err(_) => return Ok(Some("An encryption migration is already running".into())),
            }
        };
        let agent = self.cred_agent();
        let trust = crate::memory::trust::TrustStore::load_from(&src.paths.cred.trust)?;
        let epoch = crate::memory::verification::effective_state(&trust, astation_id)?
            .and_then(|(_, state)| state).map(|state| state.epoch);
        if let Some(target) = crate::memory::crypto::migrate_account_in(astation_id, &src, agent.clone()).await? {
            let kid = kid.ok_or_else(|| anyhow!("encryption migration has no key id"))?;
            let (account, proof_kid) = (astation_id.to_string(), kid.clone());
            let epoch = epoch.ok_or_else(|| anyhow!("the signed migration state is missing"))?;
            let completion = crate::memory::cred_agent::blocking(move ||
                agent.migration_completion(&account, epoch, target, &proof_kid)).await?;
            self.send_message_flushed(AstationMessage::EncryptionMigrationComplete { mode: target.to_string(), kid, completion }).await?;
            return Ok(Some(format!("Encryption migration complete; requesting {target}")));
        }
        Ok(None)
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

    pub async fn send_mark_result(
        &self,
        task_id: &str,
        success: bool,
        message: &str,
    ) -> Result<()> {
        // A link routed for r9 only carries nothing of Astation's.
        if self.routed() {
            return Err(anyhow!("the link is routed for r9 only; no Astation"));
        }
        let msg = AstationMessage::MarkTaskResult {
            task_id: task_id.to_string(),
            success,
            message: message.to_string(),
        };
        self.send_message(msg).await
    }



    /// Connect to Astation for pairing.
    ///
    /// Flow:
    /// 1. Try local Astation (`astation_ws`, default ws://127.0.0.1:8080/ws)
    /// 2. If local fails → POST to relay /api/pair → get pairing code
    /// 3. Connect the relay WebSocket with that code (no auth yet)
    ///
    /// Returns the pairing code on success ("local" for a local connection).
    pub async fn connect_with_pairing(&mut self, config: &AtemConfig) -> Result<String> {
        // 1. Try local Astation first (fast, no relay needed)
        let local_url = config.astation_ws().to_string();
        if self.connect(&local_url).await.is_ok() {
            return Ok("local".to_string());
        }

        // 2. Local failed - fall back to relay
        let station_url = config.astation_relay_url().to_string();

        // Register with relay → get pairing code (5s timeout)
        let code = tokio::time::timeout(
            Duration::from_secs(5),
            self.register_pair(&station_url),
        )
        .await
        .map_err(|_| anyhow!("Relay registration timed out"))??;

        // Connect WebSocket to relay (raw, no auth yet)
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
        // A pairing room: its code is a secret until the pairing ends.
        self.via = Some(LinkVia::Relay {
            label: relay_label(&station_url, ""),
        });

        // Return the code — caller is responsible for any UI (println!, open_browser, etc.)
        // so this function stays silent and TUI-safe.
        Ok(code)
    }

    /// Connect to Astation's persistent identity relay room for TUI auto-reconnect.
    ///
    /// Astation registers its identity UUID as a permanent relay room on startup.
    /// After `atem pair`, the pairing names the identity (`PairingRecord::astation_id`).
    /// The TUI calls this to auto-connect without a new `atem pair`.
    ///
    /// Flow: connect_raw → hello → challenge/response authentication.
    pub async fn connect_relay_identity(
        &mut self,
        relay_url: &str,
        identity_code: &str,
    ) -> Result<()> {
        self.connect_relay_identity_with_mode(relay_url, identity_code, true)
            .await
    }

    /// Reconnect to an identity room using existing credentials only.
    pub async fn connect_relay_identity_without_pairing(
        &mut self,
        relay_url: &str,
        identity_code: &str,
    ) -> Result<()> {
        self.connect_relay_identity_with_mode(relay_url, identity_code, false)
            .await
    }

    async fn connect_relay_identity_with_mode(
        &mut self,
        relay_url: &str,
        identity_code: &str,
        allow_pairing: bool,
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
        self.route_link = Some((
            crate::session_protocol::r9::route::Carrier::Relay,
            identity_code.to_string(),
            atem_id.clone(),
        ));
        self.routed = None;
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
                allow_pairing,
            )
            .await
        }
        .await;
        // The delegated host-work design III.5: a suspension read while
        // the link was being authenticated fails the connect, typed, with
        // its text (even if Astation accepted the link meanwhile: the
        // Station closes it).
        let result = match self.connect_suspension.take() {
            Some(text) => Err(anyhow::Error::new(ServiceSuspendedError {
                text,
                origin: atem_client::station_route::normalize_relay(relay_url).ok(),
            })),
            None => result,
        };
        if result.is_err() {
            self.abort_transport();
        } else {
            self.via = Some(LinkVia::Relay {
                label: relay_label(relay_url, &atem_id),
            });
            self.relay_origin = Some(atem_client::station_route::normalize_relay(relay_url)
                .unwrap_or_else(|_| relay_url.trim_end_matches('/').to_owned()));
        }
        result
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
    /// The raw session-family texts (`try_send_wire`'s) handed to the link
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

/// A writer `pause_writer_for_test` held back.
#[cfg(test)]
pub(crate) struct PausedWriter {
    rx: mpsc::UnboundedReceiver<OutboundMessage>,
    writer: mpsc::UnboundedSender<OutboundMessage>,
}

#[cfg(test)]
impl PausedWriter {
    /// Hands what was held back (and what comes later) to the real writer.
    pub(crate) fn resume(mut self) {
        tokio::spawn(async move {
            while let Some(outbound) = self.rx.recv().await {
                if self.writer.send(outbound).is_err() { break; }
            }
        });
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

fn read_local_bootstrap_token() -> Option<String> {
    #[cfg(target_os = "macos")]
    let path = dirs::data_dir()?
        .join("Astation")
        .join("local-bootstrap-token");

    #[cfg(not(target_os = "macos"))]
    return None;

    #[cfg(target_os = "macos")]
    read_local_bootstrap_token_from(&path)
}

/// Used on macOS (the only Astation platform) and by tests.
#[cfg(all(unix, any(target_os = "macos", test)))]
fn read_local_bootstrap_token_from(path: &std::path::Path) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        return None;
    }
    let mut token = String::new();
    file.read_to_string(&mut token).ok()?;
    let token = token.trim().to_string();
    (!token.is_empty()).then_some(token)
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
        assert!(is_relay_message(r#"{"type":"relay","op":"push_ack","acks":[]}"#));
        assert!(!is_relay_message(r#"{"type":"session","data":{"op":"relay"}}"#));
        assert!(!is_relay_message(r#"{"op":"push_ack"}"#));
        assert!(!is_relay_message("not json"));
        // Task 33 review m2: nesting past serde's depth is still a relay
        // message (its top-level `type` read with no recursion), so a
        // Station page nested that deep reaches the Station link's reader.
        let deep = format!(
            r#"{{"type":"relay","op":"control_sync_result","records":{}1{}}}"#,
            "[".repeat(300),
            "]".repeat(300)
        );
        assert!(is_relay_message(&deep));
        // With the control feeds on (`station_messages`), a Station page cut
        // short (or with a duplicate key) still goes to the Station link;
        // another relay message that doesn't read doesn't. With them off (as
        // on main, and on a host that isn't opted in and keeps nothing:
        // ruling T33c, N1) neither does: dropped unread, as main drops them,
        // taking no relay slot.
        let cut = r#"{"type":"relay","op":"control_sync_result","records":[{"#;
        let twice = r#"{"type":"relay","type":"relay","op":"heads","feeds":[]}"#;
        let ack = r#"{"type":"relay","type":"relay","op":"push_ack","acks":[]}"#;
        assert!(is_relay_message_with(cut, true, false, false));
        assert!(is_relay_message_with(twice, true, false, false));
        assert!(!is_relay_message_with(ack, true, false, false));
        for text in [cut, twice, ack] {
            assert!(!is_relay_message_with(text, false, false, false), "{text}");
        }
        // A mailbox page that doesn't read reaches the Station link (a
        // Station fault there) only while a mailbox of the host's own runs
        // (host senders' or the native one: offline-tasks.md §3.2).
        let page = r#"{"type":"relay","type":"relay","op":"mailbox_sync_result","objects":[]}"#;
        assert!(is_relay_message_with(page, true, true, false));
        assert!(!is_relay_message_with(page, true, false, false));
        assert!(!is_relay_message_with(page, false, true, false));
        // Unlock custody (#234; row 7's review, M4): its answer that
        // doesn't read reaches the Station link only with custody's
        // plumbing on, which also runs that link (so a Station message that
        // doesn't read does too, feeds or not: `with_runtime_host_features`).
        let answer = r#"{"type":"relay","type":"relay","op":"custody_put_result","outcome":"stored"}"#;
        assert!(is_relay_message_with(answer, true, false, true));
        assert!(!is_relay_message_with(answer, true, false, false));
        assert!(!is_relay_message_with(answer, false, false, false));
        let custody = AstationClient::new().with_runtime_host_features(
            crate::runtime::test_hooks::HostFeatures {
                custody: true,
                ..Default::default()
            },
        );
        assert!(custody.station_messages && custody.custody_messages);
        let plain = AstationClient::new()
            .with_runtime_host_features(crate::runtime::test_hooks::HostFeatures::default());
        assert!(!plain.station_messages && !plain.custody_messages);
        assert!(!crate::runtime::test_hooks::host_features().delegated);
        assert!(!is_relay_message(cut), "the hook off in tests");
        assert!(!is_relay_message(&format!(r#"{{"type":"session","x":{}1{}}}"#, "[".repeat(300), "]".repeat(300))));
        assert_eq!(session_family(r#"{"type":"relay","op":"push_ack"}"#), None);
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

    /// The delegated host-work design III.5 (Atem's proposal, #120 7207832274,
    /// agreed with Astation, #120 7212501350 and 7213560895): the Station's
    /// `service_suspended` refusal of the relay link's proof, or its notice
    /// before Astation authenticated the link, fails the connect typed, with
    /// the Station's text and origin; a verifier code's refusal and a malformed
    /// suspension (a blank text included) are no suspension: the connect fails
    /// as for any unreadable reply, with no text recorded.
    #[cfg(unix)]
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
                .connect_relay_identity_without_pairing(&base, "mac-room")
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
                .connect_relay_identity_without_pairing(&base, "mac-room")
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

    /// The announcement follows the runtime's own host features
    /// (`with_runtime_host_features`, as `host_work::startup_features`
    /// decided them): after a verified proof, a link of a runtime that runs
    /// `host.delegated` announces `host.native_mail` (designs/offline-tasks.md
    /// §3.1), with `host.senders` in the same message when it runs that
    /// too (the `[host_senders] enabled = true` opt-in, or the debug hook),
    /// and `host.senders` alone with the hook's `-host.native_mail`; one
    /// that runs only the control feeds, or nothing, never announces, and
    /// neither does any other client. Driven through the local route, so it
    /// fails if announcing ignores them.
    #[test]
    fn links_announce_what_the_runtime_runs() {
        use crate::runtime::test_hooks::HostFeatures;
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route::{self, RouteResult};
        use atem_client::host_route::{HostChallenge, RelayReply};
        let mut log = TestLog::genesis("acct-1", &secret("ws astation"));
        log.add_host("host-1", 1, &secret("ws host"));
        let challenge = HostChallenge::new("mac-local").to_json().to_string();
        let ok = RelayReply::Ok {
            host_id: "host-1".into(),
            head: log.log.head(),
        }
        .to_json()
        .to_string();
        let hook = |value: &str| HostFeatures::parse(value).unwrap();
        let controls_only = HostFeatures {
            controls: true,
            ..HostFeatures::default()
        };
        for (features, announces) in [
            (
                Some(hook("host.delegated,host.senders")),
                &["host.senders", "host.native_mail"][..],
            ),
            (Some(hook("host.delegated")), &["host.native_mail"][..]),
            (
                Some(hook("host.delegated,host.senders,-host.native_mail")),
                &["host.senders"][..],
            ),
            (Some(hook("host.delegated,-host.native_mail")), &[][..]),
            (Some(controls_only), &[][..]),
            (Some(HostFeatures::default()), &[][..]),
            (None, &[][..]),
        ] {
            let handle = route::new_handle();
            route::set(&handle, route_ready(&log, "ws host"));
            let state = tempfile::tempdir().unwrap();
            let _profile = crate::test_profile::use_dir(state.path());
            let mut client = local_client(state.path());
            if let Some(features) = features {
                client = client.with_runtime_host_features(features);
            }
            client.local_route_for_test(handle, "mac-local");
            let mut sent = client.capture_sent_for_test();
            let t0 = std::time::Instant::now();
            assert_eq!(client.route_contact(), route::RouteContact::default());
            assert_eq!(client.local_route_message(&challenge, t0), None);
            assert_eq!(sent.texts().len(), 1, "the proof: {features:?}");
            // designs/offline-tasks.md §3.7: the Station link reads the
            // proof and the announcements on the socket.
            assert_eq!(
                client.route_contact(),
                route::RouteContact {
                    station_seen: true,
                    proofs: 1,
                    retirements: 1,
                    announced: 0,
                    announced_proof: 0,
                    announced_retirements: 0
                }
            );
            assert!(matches!(
                client.local_route_message(&ok, t0 + Duration::from_secs(1)),
                Some(RouteResult::Routed { .. })
            ));
            let announced = match announces {
                [] => Vec::new(),
                names => vec![
                    atem_client::host_features::HostFeatures::new(names)
                        .unwrap()
                        .to_json(),
                ],
            };
            assert_eq!(
                client.route_contact().announced,
                announced.len() as u64,
                "{features:?}"
            );
            assert_eq!(sent.texts(), announced, "{features:?}");
        }
    }

    /// designs/offline-tasks.md §3.7 (the review's M2): an announcement is
    /// counted for the host's Station link only once it was handed to the
    /// socket; one whose send failed (the link's writer gone) never is, so
    /// no `heads` read after it can tell "no native mailbox".
    #[test]
    fn an_announcement_whose_send_failed_is_never_counted() {
        use crate::runtime::test_hooks::HostFeatures;
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route::{self, RouteResult};
        use atem_client::host_route::{HostChallenge, RelayReply};
        let mut log = TestLog::genesis("acct-1", &secret("ws astation"));
        log.add_host("host-1", 1, &secret("ws host"));
        let challenge = HostChallenge::new("mac-local").to_json().to_string();
        let ok = RelayReply::Ok { host_id: "host-1".into(), head: log.log.head() }.to_json().to_string();
        let handle = route::new_handle();
        route::set(&handle, route_ready(&log, "ws host"));
        let state = tempfile::tempdir().unwrap();
        let _profile = crate::test_profile::use_dir(state.path());
        // No writer: every send fails.
        let mut client = local_client(state.path())
            .with_runtime_host_features(HostFeatures::parse("host.delegated").unwrap());
        client.local_route_for_test(handle, "mac-local");
        let t0 = std::time::Instant::now();
        assert_eq!(client.local_route_message(&challenge, t0), None);
        assert!(matches!(
            client.local_route_message(&ok, t0 + Duration::from_secs(1)),
            Some(RouteResult::Routed { .. })
        ));
        assert_eq!(
            client.route_contact(),
            route::RouteContact { station_seen: true, proofs: 1, retirements: 1, announced: 0, announced_proof: 0, announced_retirements: 0 }
        );
    }

    /// #120 7428460136 on the relay: with the runtime's `host.senders` on, a
    /// relay identity link whose proof the relay verified (`host_route_ok`,
    /// the link routed) sends `host_features` listing `host.senders` on that
    /// socket, once; after a refusal or a `service_suspended` refusal
    /// nothing; with the hook off nothing.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_relay_link_announces_host_features_after_its_verified_proof() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route;
        use atem_client::host_features::{HOST_SENDERS, HostFeatures};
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
        client.announce_for_test(&[HOST_SENDERS]);
        // Verified: routed, and announced once on that socket.
        let (base, server) = announcement_relay("mac-room", ok.clone()).await;
        client
            .connect_relay_identity_without_pairing(&base, "mac-room")
            .await
            .unwrap();
        assert!(client.routed());
        let announced = server.await.unwrap();
        assert_eq!(announced, vec![HostFeatures::senders().to_json()]);
        // What the Station link reads of the socket (designs/offline-
        // tasks.md §3.7): the proof, and one announcement.
        assert_eq!(
            client.route_contact(),
            route::RouteContact {
                station_seen: true,
                proofs: 1,
                retirements: 1,
                announced: 1,
                announced_proof: 1,
                announced_retirements: 1
            }
        );
        assert!(
            HostFeatures::parse(announced[0].as_bytes())
                .unwrap()
                .lists_senders()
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
                    .connect_relay_identity_without_pairing(&base, "mac-room")
                    .await
                    .is_err()
            );
            assert_eq!(server.await.unwrap(), Vec::<String>::new(), "{reply}");
            assert_eq!(client.route_contact().announced, 0, "{reply}");
        }
        // The hook off: routed, nothing announced.
        client.announce_for_test(&[]);
        let (base, server) = announcement_relay("mac-room", ok).await;
        client
            .connect_relay_identity_without_pairing(&base, "mac-room")
            .await
            .unwrap();
        assert!(client.routed());
        assert_eq!(server.await.unwrap(), Vec::<String>::new());
    }

    /// §R9.7b: a relay identity link answers the relay's `host_challenge` as
    /// it arrives, before (and without) any Astation authentication, with a
    /// proof the shared verifier accepts; with no device list, or on a link
    /// that isn't a relay identity link, nothing is sent.
    #[cfg(unix)]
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
        assert!(client.connect_relay_identity_without_pairing(&base, "mac-room").await.is_err());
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
        assert!(client.connect_relay_identity_without_pairing(&base, "mac-room").await.is_err());
        assert_eq!(server.await.unwrap().1, None);

        // No device list: no answer.
        route::set(&handle, RouteState::Off("no device list"));
        let (base, server) = challenging_relay("mac-room").await;
        assert!(client.connect_relay_identity_without_pairing(&base, "mac-room").await.is_err());
        assert_eq!(server.await.unwrap().1, None);

        // A link that isn't a relay identity link (connect_raw alone) never
        // answers, even with a device list.
        route::set(
            &handle,
            RouteState::Ready {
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
    #[cfg(unix)]
    #[tokio::test]
    async fn a_relay_links_reader_stamps_each_station_message_with_its_routes_counts() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route::{self, RouteContact};
        use atem_client::host_features::HOST_NATIVE_MAIL;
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
        client.announce_for_test(&[HOST_NATIVE_MAIL]);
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
            .connect_relay_identity_without_pairing(&format!("http://{address}"), "mac-room")
            .await
            .unwrap();
        assert!(client.routed());
        let announced = RouteContact {
            station_seen: true,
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

    /// What the test local Astation does, in order ([`proxying_astation`]).
    enum Step {
        /// Sends this text.
        Send(String),
        /// Waits for Atem's `auth`.
        Auth,
        /// Waits for Atem's next `host_route`.
        Route,
        /// Waits until the test says (it did its part first).
        Await(tokio::sync::oneshot::Receiver<()>),
    }

    /// A test local Astation (`:8080`) whose proxy forwards the Station's
    /// messages unchanged (design I.5.8): it runs `steps`, then waits
    /// 300 ms more, and returns every `host_route` Atem sent, in order (it
    /// then closes the socket).
    async fn proxying_astation(
        steps: Vec<Step>,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let mut routes = Vec::new();
            use serde_json::Value;
            // The next frame Atem sent (a `host_route` kept), or `None`.
            async fn next(
                socket: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
                routes: &mut Vec<String>,
                within: Duration,
            ) -> Option<Value> {
                let frame = tokio::time::timeout(within, socket.next()).await.ok()??;
                let Ok(Message::Text(text)) = frame else { return Some(Value::Null) };
                let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                if value["op"] == "host_route" {
                    routes.push(text);
                }
                Some(value)
            }
            for step in steps {
                match step {
                    Step::Send(text) => socket.send(Message::Text(text)).await.unwrap(),
                    Step::Auth => loop {
                        let value = next(&mut socket, &mut routes, WAIT).await.expect("an auth");
                        if value["type"] == "statusUpdate" && value["data"]["status"] == "auth" {
                            break;
                        }
                    },
                    Step::Route => {
                        let before = routes.len();
                        while routes.len() == before {
                            next(&mut socket, &mut routes, WAIT).await.expect("a host_route");
                        }
                    }
                    Step::Await(ready) => {
                        let _ = tokio::time::timeout(WAIT, ready).await;
                    }
                }
            }
            while next(&mut socket, &mut routes, Duration::from_millis(300)).await.is_some() {}
            let _ = socket.close(None).await;
            routes
        });
        (format!("ws://{address}"), server)
    }

    fn auth_required_text(astation_id: &str, challenge: &str) -> String {
        auth_required_over(astation_id, challenge, "lan")
    }

    /// Astation's `auth_required` over `transport` (`loopback`: answered
    /// with the local bootstrap proof, which any Astation id may ask for).
    fn auth_required_over(astation_id: &str, challenge: &str, transport: &str) -> String {
        serde_json::json!({"type": "statusUpdate", "data": {"status": "auth_required",
            "data": {"astation_id": astation_id, "challenge": challenge,
                     "transport": transport, "protocol": "2"}}})
        .to_string()
    }

    fn authenticated_text() -> String {
        serde_json::json!({"type": "statusUpdate", "data": {"status": "authenticated", "data": {}}})
            .to_string()
    }

    /// A host route state at `log`'s head for `host-1`.
    fn route_ready(
        log: &crate::session_protocol::membership::r9log::TestLog,
        seed: &str,
    ) -> crate::session_protocol::r9::route::RouteState {
        use crate::session_protocol::membership::r9log::secret;
        use crate::session_protocol::r9::route::{RouteIdentity, RouteState};
        RouteState::Ready {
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

    /// A test client of the profile in `state`, paired with `mac-local`
    /// (a saved session), its cred agent a locked one of that profile.
    fn local_client(state: &std::path::Path) -> AstationClient {
        crate::pairing::tests::write_bound(state, "mac-local", 1, "binding-1", ("session-1", "token-1"));
        let paths = crate::paths::ProfilePaths::in_dir(state).cred;
        AstationClient::new_with_test_state("hosta-0000000-1a2b3c4d", state)
            .with_agent(std::sync::Arc::new(crate::memory::cred_agent::test_agent(&paths)))
    }

    /// The client's next message, until `server` ended and nothing it sent
    /// before is left unread (`None`): a slow client still handles all of
    /// it, never only what it read in time.
    async fn next_message(
        client: &mut AstationClient,
        server: &tokio::task::JoinHandle<Vec<String>>,
    ) -> Option<AstationMessage> {
        loop {
            let finished = server.is_finished();
            let next = tokio::time::timeout(Duration::from_millis(50), client.recv_message_async()).await;
            if let Ok(Some(message)) = next {
                return Some(message);
            }
            if finished {
                return None;
            }
            if matches!(next, Ok(None)) {
                // The socket closed: the server ends soon.
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    /// Plays the App's part on `client`'s link until `server` ends and
    /// every message it sent was handled: the local route's messages to
    /// `local_route_message` (the verdicts that counted returned),
    /// Astation's `auth_required` answered and its `authenticated` taken as
    /// the App's re-authentication does (`upgrade_routed`); every other
    /// message the client read too.
    async fn play_app(
        client: &mut AstationClient,
        server: &tokio::task::JoinHandle<Vec<String>>,
    ) -> (Vec<crate::session_protocol::r9::route::RouteResult>, Vec<AstationMessage>) {
        let mut verdicts = Vec::new();
        let mut others = Vec::new();
        while let Some(message) = next_message(client, server).await {
            match &message {
                AstationMessage::LocalRoute(text, read_at) => {
                    verdicts.extend(client.local_route_message(text, *read_at));
                    continue;
                }
                AstationMessage::StatusUpdate { status, .. } if status == "auth_required" => {
                    client.answer_auth_required(&message).await.unwrap();
                }
                AstationMessage::StatusUpdate { status, .. } if status == "authenticated" => {
                    client.upgrade_routed();
                }
                _ => {}
            }
            others.push(message);
        }
        (verdicts, others)
    }

    /// Design I.5.8 through Astation's `:8080` proxy (session-v1 R9.7b,
    /// Atem's reading for a local link; the control feeds on only): the
    /// Station's challenge is answered on the authenticated local link with
    /// the relay link's proof (the shared verifier takes it for the relay
    /// room, the pairing's Astation id, and this host's `atem_id`), in order
    /// with Astation's messages: one before Astation authenticated the link
    /// is ignored, and so are one for another room and a second one in the
    /// same authentication before its proof's verdict (a fresh one 30 s
    /// after the verdict: `route.rs`); while Astation authenticates the link
    /// again none is answered, after it a fresh one is, at once. A refused
    /// verdict for the link's proof is the Station's code, and the link
    /// stays.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_local_link_answers_the_stations_challenge_at_once_in_each_authentication() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route::{self, RouteResult};
        use atem_client::host_route::{
            HostChallenge, HostRouteRefusal, RelayReply, RouteKind, verify_host_route_message,
            verify_host_route_message_as,
        };
        let mut log = TestLog::genesis("acct-1", &secret("ws astation"));
        log.add_host("host-1", 1, &secret("ws host"));
        let handle = route::new_handle();
        route::set(&handle, route_ready(&log, "ws host"));
        let state = tempfile::tempdir().unwrap();
        let _profile = crate::test_profile::use_dir(state.path());
        let mut client = local_client(state.path()).with_local_host_route(handle.clone(), "mac-local");
        let challenge = |room: &str| {
            let challenge = HostChallenge::new(room);
            let text = challenge.to_json().to_string();
            (challenge, text)
        };
        let (_, before) = challenge("mac-local");
        let (_, other_room) = challenge("another-room");
        let (first, first_text) = challenge("mac-local");
        let (_, second) = challenge("mac-local");
        let (_, during) = challenge("mac-local");
        let (fresh, fresh_text) = challenge("mac-local");
        let refused = RelayReply::refused(&HostRouteRefusal::BadSignature).to_json().to_string();
        let (url, server) = proxying_astation(vec![
            Step::Send(before),
            Step::Send(auth_required_text("mac-local", &"a".repeat(64))),
            Step::Auth,
            Step::Send(authenticated_text()),
            Step::Send(other_room),
            Step::Send(first_text),
            Step::Send(second),
            Step::Route,
            // Astation authenticates the link again.
            Step::Send(auth_required_text("mac-local", &"b".repeat(64))),
            Step::Auth,
            Step::Send(during),
            Step::Send(authenticated_text()),
            Step::Send(fresh_text),
            Step::Route,
            Step::Send(refused),
        ])
        .await;
        client.connect_without_pairing(&url).await.unwrap();
        // The challenge before Astation's `auth_required`, taken by the
        // connect path's wait: ignored with a runtime.log line.
        assert_eq!(client.local_route_lines_for_test(), 1, "the early one logged");
        let (verdicts, _) = play_app(&mut client, &server).await;
        let routes = server.await.unwrap();
        assert_eq!(routes.len(), 2, "{routes:?}");
        for (route, challenge) in routes.iter().zip([&first, &fresh]) {
            // A proxy proof: the relay's verifier refuses it, so whoever
            // holds the host's local link can't route a relay connection as
            // this host with it (Atem doesn't authenticate its local peer).
            assert_eq!(
                verify_host_route_message(
                    &log.log,
                    route.as_bytes(),
                    &challenge.nonce,
                    "mac-local",
                    "hosta-0000000-1a2b3c4d",
                ),
                Err(HostRouteRefusal::Malformed("type")),
                "never a relay route"
            );
            let verified = verify_host_route_message_as(
                RouteKind::Proxy,
                &log.log,
                route.as_bytes(),
                &challenge.nonce,
                "mac-local",
                "hosta-0000000-1a2b3c4d",
            )
            .unwrap();
            assert_eq!(verified.host_id, "host-1");
            assert_eq!(verified.head, log.log.head());
        }
        assert_eq!(verdicts, vec![RouteResult::Refused("bad_signature".into())]);
        assert!(!client.routed(), "never routed");
        assert!(!client.local_route_retired());
    }

    /// With the hook off (no local route, as on main) a local link ignores
    /// the challenge: nothing is sent, and it never reaches the App.
    #[cfg(unix)]
    #[tokio::test]
    async fn without_the_hook_a_local_link_ignores_the_challenge() {
        let state = tempfile::tempdir().unwrap();
        let _profile = crate::test_profile::use_dir(state.path());
        let mut client = local_client(state.path());
        let challenge = atem_client::host_route::HostChallenge::new("mac-local")
            .to_json()
            .to_string();
        let (url, server) = proxying_astation(vec![
            Step::Send(auth_required_text("mac-local", &"a".repeat(64))),
            Step::Auth,
            Step::Send(authenticated_text()),
            Step::Send(challenge),
        ])
        .await;
        client.connect_without_pairing(&url).await.unwrap();
        let (verdicts, others) = play_app(&mut client, &server).await;
        assert_eq!(server.await.unwrap(), Vec::<String>::new(), "no answer");
        assert!(verdicts.is_empty());
        assert!(
            !others
                .iter()
                .any(|m| matches!(m, AstationMessage::LocalRoute(..) | AstationMessage::Relay(..))),
            "never passed on"
        );
    }

    /// A test local Astation that sends `texts`, then returns every frame
    /// Atem sent (JSON, `null` for one that isn't) until the socket closed.
    async fn frames_peer(
        texts: Vec<String>,
    ) -> (String, tokio::task::JoinHandle<Vec<serde_json::Value>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            for text in texts {
                if socket.send(Message::Text(text)).await.is_err() {
                    break;
                }
            }
            let mut frames = Vec::new();
            while let Ok(Some(Ok(frame))) = tokio::time::timeout(WAIT, socket.next()).await {
                match frame {
                    Message::Text(text) => {
                        frames.push(serde_json::from_str(&text).unwrap_or_default())
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            frames
        });
        (format!("ws://{address}"), server)
    }

    /// A paired host's local step takes only its paired Astation (found
    /// answering Astation, #120 7808168234): a loopback challenge from
    /// another one (the Mac app, on a host a phone paired) is refused before
    /// any proof, though the loopback bootstrap proof names any Astation id
    /// and a token is there, so the connect loop goes on to the paired
    /// Astation's relay room; the error carries no session advice. Nothing
    /// is answered on that socket: no `auth`, and no route proof for the
    /// pairing's room (the control feeds on). A background connect and a
    /// pairing one alike.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_paired_hosts_local_step_refuses_another_astation() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route;
        for pairing in [false, true] {
            let mut log = TestLog::genesis("acct-1", &secret("ws astation"));
            log.add_host("host-1", 1, &secret("ws host"));
            let handle = route::new_handle();
            route::set(&handle, route_ready(&log, "ws host"));
            let state = tempfile::tempdir().unwrap();
            let _profile = crate::test_profile::use_dir(state.path());
            let mut client = local_client(state.path()).with_local_host_route(handle, "mac-local");
            with_bootstrap_token(state.path(), &mut client);
            let challenge = atem_client::host_route::HostChallenge::new("mac-local")
                .to_json()
                .to_string();
            let (url, server) = frames_peer(vec![
                auth_required_over("mac-other", &"a".repeat(64), "loopback"),
                authenticated_text(),
                challenge,
            ])
            .await;
            let result = if pairing {
                client.connect(&url).await
            } else {
                client.connect_without_pairing(&url).await
            };
            let error = result.expect_err("refused");
            assert!(error.to_string().contains("mac-local"), "{error}");
            assert!(
                error.downcast_ref::<SessionError>().is_none(),
                "no advice: {error}"
            );
            let frames = server.await.unwrap();
            assert!(
                frames
                    .iter()
                    .all(|f| f["data"]["status"] != "auth" && f["op"] != "host_route"),
                "pairing {pairing}: {frames:?}"
            );
        }
    }

    /// The paired Astation's loopback challenge is answered as before, and
    /// a profile with no binding (first pairing, an unfinished one) still
    /// takes any local Astation: `atem pair` needs it.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_local_step_takes_the_paired_astation_or_any_before_pairing() {
        let (state, mut client) = isolated_client("atem-test-local-paired");
        let _profile = crate::test_profile::use_dir(state.path());
        with_bootstrap_token(state.path(), &mut client);
        crate::pairing::tests::bound_profile(state.path(), "mac-local");
        let (url, server) = granting_peer("mac-local", "loopback").await;
        client.connect_without_pairing(&url).await.unwrap();
        assert_eq!(client.connected_astation_id(), Some("mac-local"));
        drop(client);
        server.await.unwrap();
        for unbound in [false, true] {
            let (state, mut client) = isolated_client("atem-test-local-unpaired");
            let _profile = crate::test_profile::use_dir(state.path());
            with_bootstrap_token(state.path(), &mut client);
            if unbound {
                crate::pairing::tests::set_session(
                    state.path(),
                    "mac-local",
                    "stale",
                    "stale-token",
                );
            }
            let (url, server) = granting_peer("mac-other", "loopback").await;
            client.connect_without_pairing(&url).await.unwrap();
            assert_eq!(
                client.connected_astation_id(),
                Some("mac-other"),
                "unbound {unbound}"
            );
            drop(client);
            server.await.unwrap();
        }
    }

    /// The refusal's runtime.log line: once per text an hour (the connect
    /// loop retries every 30 s), another text at once.
    #[test]
    fn the_other_local_astation_line_is_rate_limited() {
        let start = std::time::Instant::now();
        let mut last = None;
        assert!(line_due(&mut last, "a", start));
        assert!(!line_due(&mut last, "a", start + Duration::from_secs(30)));
        assert!(!line_due(
            &mut last,
            "a",
            start + OTHER_LOCAL_LINE_EVERY - Duration::from_secs(1)
        ));
        assert!(line_due(&mut last, "b", start + Duration::from_secs(60)));
        assert!(line_due(&mut last, "a", start + Duration::from_secs(90)));
        assert!(!line_due(&mut last, "a", start + Duration::from_secs(120)));
        assert!(line_due(
            &mut last,
            "a",
            start + Duration::from_secs(90) + OTHER_LOCAL_LINE_EVERY
        ));
    }

    /// host-work-v1 §11.4 "An identity change" on a local link: once the
    /// host's identity changed on its socket (`retire_route`, the
    /// bridge's rules), nothing more is answered there, a later
    /// authentication on it included; a new socket (a new connect) answers.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_retired_local_link_answers_nothing_more() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route;
        let mut log = TestLog::genesis("acct-1", &secret("ws astation"));
        log.add_host("host-1", 1, &secret("ws host"));
        let handle = route::new_handle();
        route::set(&handle, route_ready(&log, "ws host"));
        let state = tempfile::tempdir().unwrap();
        let _profile = crate::test_profile::use_dir(state.path());
        let mut client = local_client(state.path()).with_local_host_route(handle.clone(), "mac-local");
        let challenge = || {
            atem_client::host_route::HostChallenge::new("mac-local")
                .to_json()
                .to_string()
        };
        let (url, server) = proxying_astation(vec![
            Step::Send(auth_required_text("mac-local", &"a".repeat(64))),
            Step::Auth,
            Step::Send(authenticated_text()),
            Step::Send(challenge()),
            Step::Send(auth_required_text("mac-local", &"b".repeat(64))),
            Step::Auth,
            Step::Send(authenticated_text()),
            Step::Send(challenge()),
        ])
        .await;
        client.connect_without_pairing(&url).await.unwrap();
        client.retire_route();
        assert!(client.local_route_retired());
        play_app(&mut client, &server).await;
        assert_eq!(server.await.unwrap(), Vec::<String>::new(), "nothing answered");
        // A new socket of the same client: answered.
        let (url, server) = proxying_astation(vec![
            Step::Send(auth_required_text("mac-local", &"c".repeat(64))),
            Step::Auth,
            Step::Send(authenticated_text()),
            Step::Send(challenge()),
            Step::Route,
        ])
        .await;
        client.connect_without_pairing(&url).await.unwrap();
        assert!(!client.local_route_retired());
        play_app(&mut client, &server).await;
        assert_eq!(server.await.unwrap().len(), 1);
    }

    /// #120 7428460136 through Astation's `:8080` proxy: with the runtime's
    /// `host.senders` on, each verified proof's `ok` the local route
    /// counts is followed on the link by `host_features` listing
    /// `host.senders` (a fresh proof's on the same socket too); a duplicate
    /// `ok`, a refusal and a `service_suspended` refusal send nothing, and
    /// nothing goes with the hook off.
    #[test]
    fn a_local_link_announces_host_features_after_each_verified_proof() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route::{self, RouteResult};
        use atem_client::host_features::{HOST_SENDERS, HostFeatures, is_host_features};
        use atem_client::host_route::{HostChallenge, HostRouteRefusal, RelayReply};
        let mut log = TestLog::genesis("acct-1", &secret("ws astation"));
        log.add_host("host-1", 1, &secret("ws host"));
        let handle = route::new_handle();
        route::set(&handle, route_ready(&log, "ws host"));
        let state = tempfile::tempdir().unwrap();
        let _profile = crate::test_profile::use_dir(state.path());
        let mut client = local_client(state.path());
        client.local_route_for_test(handle, "mac-local");
        client.announce_for_test(&[HOST_SENDERS]);
        let mut sent = client.capture_sent_for_test();
        let challenge = || HostChallenge::new("mac-local").to_json().to_string();
        let ok = RelayReply::Ok {
            host_id: "host-1".into(),
            head: log.log.head(),
        }
        .to_json()
        .to_string();
        let refused = RelayReply::refused(&HostRouteRefusal::StaleLog)
            .to_json()
            .to_string();
        let suspended = RelayReply::suspended("service suspended: account disabled at Agora.Build")
            .unwrap()
            .to_json()
            .to_string();
        let announced = vec![HostFeatures::senders().to_json()];
        let t0 = std::time::Instant::now();
        let at = |ms| t0 + Duration::from_millis(ms);
        // A proof, its `ok`: announced, after the proof.
        assert_eq!(client.local_route_message(&challenge(), at(0)), None);
        let proof = sent.texts();
        assert_eq!(proof.len(), 1);
        assert!(!is_host_features(&proof[0]), "the proof");
        assert!(matches!(
            client.local_route_message(&ok, at(1_000)),
            Some(RouteResult::Routed { .. })
        ));
        assert_eq!(sent.texts(), announced);
        // A duplicate `ok`: not counted, nothing sent.
        assert_eq!(client.local_route_message(&ok, at(2_000)), None);
        assert!(sent.texts().is_empty());
        // A fresh proof refused, then one suspended: nothing.
        assert_eq!(client.local_route_message(&challenge(), at(31_000)), None);
        assert_eq!(sent.texts().len(), 1, "a fresh proof");
        assert_eq!(
            client.local_route_message(&refused, at(32_000)),
            Some(RouteResult::Refused("stale_log".into()))
        );
        assert!(sent.texts().is_empty(), "refused");
        assert_eq!(client.local_route_message(&challenge(), at(62_000)), None);
        assert_eq!(sent.texts().len(), 1, "a fresh proof");
        assert!(matches!(
            client.local_route_message(&suspended, at(63_000)),
            Some(RouteResult::Suspended(_))
        ));
        assert!(sent.texts().is_empty(), "suspended");
        // A fresh proof's `ok` on the same socket: announced again.
        assert_eq!(client.local_route_message(&challenge(), at(93_000)), None);
        assert_eq!(sent.texts().len(), 1, "a fresh proof");
        assert!(matches!(
            client.local_route_message(&ok, at(94_000)),
            Some(RouteResult::Routed { .. })
        ));
        assert_eq!(sent.texts(), announced, "again");
        // The hook off: the `ok` counts, nothing is announced.
        client.announce_for_test(&[]);
        assert_eq!(client.local_route_message(&challenge(), at(124_000)), None);
        assert_eq!(sent.texts().len(), 1, "a fresh proof");
        assert!(matches!(
            client.local_route_message(&ok, at(125_000)),
            Some(RouteResult::Routed { .. })
        ));
        assert!(sent.texts().is_empty(), "hook off");
    }

    /// The local route's times are its link reader's (#215's review L2): a
    /// verdict a pass handles later counts from when the reader read it, so
    /// a fresh challenge read exactly 30 s after that is answered
    /// (Astation's forwarder starts its 30 s when it wrote the verdict) and
    /// one read a millisecond earlier isn't; a verdict read before its
    /// proof's 35 s mark counts even when a pass found the mark first.
    #[test]
    fn the_local_routes_times_are_its_readers() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route::{self, RouteResult};
        use atem_client::host_route::{HostChallenge, RelayReply};
        let mut log = TestLog::genesis("acct-1", &secret("ws astation"));
        log.add_host("host-1", 1, &secret("ws host"));
        let handle = route::new_handle();
        route::set(&handle, route_ready(&log, "ws host"));
        let state = tempfile::tempdir().unwrap();
        let _profile = crate::test_profile::use_dir(state.path());
        let mut client = local_client(state.path());
        client.local_route_for_test(handle, "mac-local");
        let mut sent = client.capture_sent_for_test();
        let challenge = || HostChallenge::new("mac-local").to_json().to_string();
        let suspended = RelayReply::suspended("service suspended: account disabled at Agora.Build")
            .unwrap()
            .to_json()
            .to_string();
        // The first challenge read 40 s ago, so its proof's 35 s mark has
        // passed by the pass's check now; every read time is the reader's,
        // whenever the client handles it.
        let read = std::time::Instant::now()
            .checked_sub(Duration::from_secs(40))
            .expect("40 s of uptime");
        let at = |ms| read + Duration::from_millis(ms);
        assert_eq!(client.local_route_message(&challenge(), at(0)), None);
        assert_eq!(sent.texts().len(), 1, "the authentication's first proof");
        // A pass finds the proof's 35 s mark before its verdict, read at
        // 34 s.
        client.check_local_route();
        assert!(matches!(
            client.local_route_message(&suspended, at(34_000)),
            Some(RouteResult::Suspended(_))
        ));
        // 30 s after the verdict's read, not before.
        assert_eq!(client.local_route_message(&challenge(), at(63_999)), None);
        assert!(sent.texts().is_empty(), "29.999 s after the verdict's read");
        assert_eq!(client.local_route_message(&challenge(), at(64_000)), None);
        assert_eq!(sent.texts().len(), 1, "30 s after the verdict's read");
    }

    /// host-work-v1 §11.4 "An identity change" on a local link, the trust
    /// generation alone: a route proof names no trust generation, so the
    /// route's own identity (account, genesis, host and key) can't tell. The
    /// local route is bound to the pairing's host trust generation at the
    /// socket's first authentication (the client's capture) and retires
    /// itself when a later authentication, or a challenge, is under another
    /// one: `atem pair verify` rebinding the pairing (`OpCall::Rebind`, the
    /// capture adopting it) before Astation authenticates the link again,
    /// or on the live link before a challenge. Nothing more is answered on
    /// that socket.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_local_link_retires_itself_when_its_pairing_trust_generation_moves() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route;
        let mut log = TestLog::genesis("acct-1", &secret("ws astation"));
        log.add_host("host-1", 1, &secret("ws host"));
        let handle = route::new_handle();
        route::set(&handle, route_ready(&log, "ws host"));
        let state = tempfile::tempdir().unwrap();
        let _profile = crate::test_profile::use_dir(state.path());
        let mut client = local_client(state.path()).with_local_host_route(handle.clone(), "mac-local");
        let challenge = || {
            atem_client::host_route::HostChallenge::new("mac-local")
                .to_json()
                .to_string()
        };
        // `atem pair verify`'s rebind, as `App::rebind_for_verification`.
        let rebind = |client: &mut AstationClient| {
            let capture = client.capture().unwrap().clone();
            let before = capture.state.clone();
            let after =
                crate::pairing::rebind_for_verification(capture.sources(), &before, "mac-local")
                    .unwrap();
            client.adopt_binding(&before, &after).unwrap();
            after.host_trust_gen
        };
        // The rebind lands before Astation authenticates the link again.
        let (url, server) = proxying_astation(vec![
            Step::Send(auth_required_text("mac-local", &"a".repeat(64))),
            Step::Auth,
            Step::Send(authenticated_text()),
            Step::Send(challenge()),
            Step::Route,
            Step::Send(auth_required_text("mac-local", &"b".repeat(64))),
            Step::Auth,
            Step::Send(authenticated_text()),
            Step::Send(challenge()),
        ])
        .await;
        client.connect_without_pairing(&url).await.unwrap();
        let mut rebound = None;
        while let Some(message) = next_message(&mut client, &server).await {
            match &message {
                AstationMessage::LocalRoute(text, read_at) => {
                    client.local_route_message(text, *read_at);
                }
                AstationMessage::StatusUpdate { status, .. } if status == "auth_required" => {
                    // The connect path answered the first one.
                    if rebound.is_none() {
                        rebound = Some(rebind(&mut client));
                    }
                    client.answer_auth_required(&message).await.unwrap();
                }
                AstationMessage::StatusUpdate { status, .. } if status == "authenticated" => {
                    client.upgrade_routed();
                }
                _ => {}
            }
        }
        assert_eq!(rebound, Some(2));
        assert_eq!(server.await.unwrap().len(), 1, "only the first authentication's");
        assert!(client.local_route_retired(), "retired at the authentication");
        // On the live link: the rebind lands between Astation's
        // authentication and the socket's first challenge.
        let (rebound, ready) = tokio::sync::oneshot::channel();
        let (url, server) = proxying_astation(vec![
            Step::Send(auth_required_text("mac-local", &"c".repeat(64))),
            Step::Auth,
            Step::Send(authenticated_text()),
            Step::Await(ready),
            Step::Send(challenge()),
        ])
        .await;
        client.connect_without_pairing(&url).await.unwrap();
        assert!(!client.local_route_retired(), "a new socket");
        assert_eq!(rebind(&mut client), 3);
        rebound.send(()).unwrap();
        play_app(&mut client, &server).await;
        assert_eq!(server.await.unwrap(), Vec::<String>::new(), "not answered");
        assert!(client.local_route_retired());
    }

    /// §R9.7b (N1): the upgrade of a routed link saves a granted session
    /// only while the saved one is still the one its proof used, as the
    /// connect path checks; otherwise nothing is saved and the upgrade fails.
    #[cfg(unix)]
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
    #[cfg(unix)]
    #[tokio::test]
    async fn delayed_authentication_cannot_adopt_a_later_binding() {
        use std::os::unix::fs::PermissionsExt;
        for transport in ["relay", "loopback"] {
            let state = tempfile::tempdir().unwrap();
            crate::pairing::tests::bound_profile(state.path(), "mac-a");
            crate::pairing::tests::set_session(state.path(), "mac-a", "old-session", "old-token");
            let token_path = state.path().join("local-bootstrap-token");
            fs::write(&token_path, "bootstrap-secret\n").unwrap();
            fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let dir = state.path().to_path_buf();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
                let challenge = reauth_challenge("mac-a", transport);
                socket
                    .send(Message::Text(serde_json::to_string(&challenge).unwrap()))
                    .await
                    .unwrap();
                // The proof is out; meanwhile the profile is unpaired and
                // paired again, with a new session.
                socket.next().await.unwrap().unwrap();
                let src = crate::profile::Sources::in_dir(&dir);
                crate::pairing::unpair(&src).unwrap();
                let before = crate::pairing::capture(&src).unwrap();
                crate::pairing::bind_new(&src, &before, "mac-a").unwrap();
                crate::pairing::tests::set_session(&dir, "mac-a", "new-session", "new-token");
                let reply = AstationMessage::StatusUpdate {
                    status: "authenticated".into(),
                    data: std::collections::HashMap::new(),
                };
                socket
                    .send(Message::Text(serde_json::to_string(&reply).unwrap()))
                    .await
                    .unwrap();
                let _ = socket.next().await;
            });
            let mut client = AstationClient::new_with_test_state("atem-test", state.path());
            client.local_token_path_override = Some(token_path);
            let error = client
                .connect_without_pairing(&format!("ws://{address}"))
                .await
                .unwrap_err();
            assert!(
                format!("{error:#}").contains(crate::pairing::CHANGED),
                "{transport}: {error:#}"
            );
            assert!(client.capture().is_none());
            assert_eq!(
                crate::pairing::tests::session_id(state.path()).as_deref(),
                Some("new-session")
            );
            server.await.unwrap();
        }
    }

    /// N10 and the reader's cap: over the 2 MiB envelope bound nothing is
    /// parsed (a handle from the first bytes, a session family answered
    /// as oversize, anything else dropped), and a message over the link's
    /// cap ends the link instead of being buffered.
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
            // A session message over every bound: answered, never parsed.
            socket.send(Message::Text(pad(r#"{"type":"session","data":{"x":""#, big))).await.unwrap();
            // Another type: dropped.
            socket.send(Message::Text(pad(r#"{"type":"heartbeat","data":{"x":""#, big))).await.unwrap();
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
        assert!(matches!(&got[1], AstationMessage::SessionOversize { id: None, family } if family == "session"), "{got:?}");
        assert!(matches!(&got[2], AstationMessage::Channel(t) if t.contains("\"h2\"")), "{got:?}");
        assert_eq!(got.len(), 3, "nothing else was delivered: {got:?}");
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

    /// host-work-v1 §11.5 rule 9, designs/offline-tasks.md §2.4: with only
    /// `host.native_mail` running (`[delegated]` alone), a mailbox page
    /// over 256 KiB is passed on whole (its 512 KiB bound), while a `heads`
    /// that size is still dropped; with no mailbox of the host's own, the
    /// page is dropped too, as on main.
    #[tokio::test]
    async fn a_native_mailbox_page_over_256_kib_is_passed_on_with_native_mail_alone() {
        use crate::app::hosted::RELAY_MESSAGE_BYTES;
        let relay = |op: &str, total: usize| {
            let head = r#"{"pad":""#;
            let tail = format!(r#"","op":"{op}","type":"relay"}}"#);
            format!("{head}{}{tail}", "A".repeat(total - head.len() - tail.len()))
        };
        let big = RELAY_MESSAGE_BYTES + 1024;
        for (features, kept) in [("host.delegated", true), ("host.delegated,-host.native_mail", false)] {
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
            let features = crate::runtime::test_hooks::HostFeatures::parse(features).unwrap();
            let mut client = AstationClient::new().with_runtime_host_features(features);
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
            if kept {
                assert!(matches!(&got[0], AstationMessage::Relay(t, _) if t.len() == big), "{:?}", got.iter().map(|m| format!("{m:?}").len()).collect::<Vec<_>>());
            } else {
                assert!(matches!(&got[0], AstationMessage::RelayTooLarge(n) if *n == big), "{:?}", got.iter().map(|m| format!("{m:?}").len()).collect::<Vec<_>>());
            }
            assert!(matches!(&got[1], AstationMessage::RelayTooLarge(n) if *n == big), "heads keep 256 KiB");
            server.abort();
        }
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
            socket.send(Message::Text(r#"{"type":"terminal","data":{"v":1,"op":"subscribe","terminal_id":"ses-aaaaaaaaaaaa","generation":"g"}}"#.into())).await.unwrap();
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
        assert!(matches!(client.recv_message(), Some(AstationMessage::SessionWire(text)) if text.contains("subscribe")));
        assert!(client.is_ws_closed(), "down once it was read");
        assert!(client.recv_message().is_none());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn migration_flush_delivers_before_an_ephemeral_client_disconnects() {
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
        client.send_message_flushed(AstationMessage::EncryptionMigrationComplete {
            mode: "on".into(), kid: "0123abcd".into(),
            completion: crate::memory::statements::SignedWire { statement: "c3RhdGVtZW50".into(), signature: "c2lnbmF0dXJl".into() },
        }).await.unwrap();
        drop(client);
        let frame = tokio::time::timeout(WAIT, received).await.unwrap().unwrap();
        assert_eq!(frame["type"], "encryptionMigrationComplete");
        assert_eq!(frame["data"]["completion"]["statement"], "c3RhdGVtZW50");
    }

    #[tokio::test]
    async fn migration_flush_fails_when_the_writer_has_already_closed() {
        let mut client = AstationClient::new();
        let (sender, receiver) = mpsc::unbounded_channel();
        client.sender = Some(sender);
        drop(receiver);
        assert!(client.send_message_flushed(AstationMessage::ProjectListRequest).await.is_err());
    }

    #[tokio::test]
    async fn encryption_messages_before_the_astation_identity_are_held_then_applied() {
        let _profile = crate::test_profile::temp();
        // A pairing-code relay connection: no Astation identity yet.
        let mut pairing = AstationClient::new();
        let unsigned = AstationMessage::EncryptionMode { account_state: None };
        let status = pairing.handle_encryption_message(&unsigned).await.unwrap().unwrap();
        assert!(status.contains("Holding"), "{status}");
        assert!(pairing.apply_held_encryption().await.is_empty(), "still no identity");
        // Other traffic is never held.
        pairing.hold_encryption(AstationMessage::Heartbeat { timestamp: "1".into() });

        // The authenticated connection takes them over and applies them,
        // through the same signature checks (unsigned here: ignored).
        let profile = tempfile::tempdir().unwrap();
        let capture = crate::pairing::tests::bound_profile(profile.path(), "astation-1");
        let paths = capture.sources().paths.cred.clone();
        let mut authenticated = AstationClient::new()
            .with_profile(capture.sources().clone())
            .with_agent(std::sync::Arc::new(crate::memory::cred_agent::test_agent(&paths)));
        authenticated.connected_astation_id = Some("astation-1".into());
        authenticated.set_capture_for_test(capture.clone());
        let held = pairing.take_held_encryption();
        for message in held.clone() {
            authenticated.hold_encryption(message);
        }
        assert_eq!(
            authenticated.apply_held_encryption().await,
            vec!["Ignored an unsigned encryption mode from the relay".to_string()]
        );
        assert!(authenticated.apply_held_encryption().await.is_empty());

        // After `atem unpair`, nothing reaches the keys or the trust state.
        crate::pairing::unpair(capture.sources()).unwrap();
        for message in held {
            authenticated.hold_encryption(message);
        }
        assert_eq!(
            authenticated.apply_held_encryption().await,
            vec![format!("Ignored an encryption message: {}", crate::pairing::CHANGED)]
        );
        // Without a pairing binding yet (`atem pair` waiting for its
        // credentials), they are held, not applied.
        let mut unbound = AstationClient::new();
        unbound.connected_astation_id = Some("astation-1".into());
        let status = unbound
            .handle_encryption_message(&AstationMessage::KeyGrant { grant: None })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status, HOLDING_ENCRYPTION);
        assert!(unbound.apply_held_encryption().await.is_empty());
        assert_eq!(unbound.take_held_encryption().len(), 1);
    }

    /// A client of the verified, unlocked `device` (its profile bound to the
    /// pairing), as the runtime's link is after `atem pair`.
    fn client_of(
        device: &crate::memory::fake_astation::UnlockedDevice,
        dir: &std::path::Path,
    ) -> AstationClient {
        let capture = crate::pairing::tests::bound_profile(dir, crate::memory::fake_astation::ASTATION_ID);
        let mut client = AstationClient::new()
            .with_profile(capture.sources().clone())
            .with_agent(device.agent.clone());
        client.connected_astation_id = Some(crate::memory::fake_astation::ASTATION_ID.into());
        client.set_capture_for_test(capture);
        client
    }

    /// Astation's signed `encryptionMode`.
    fn signed_mode(
        device: &crate::memory::fake_astation::UnlockedDevice,
        mode: crate::memory::crypto::EncryptionMode,
        kid: Option<&str>,
        epoch: u64,
    ) -> AstationMessage {
        let state = crate::memory::statements::AccountState {
            account: crate::memory::fake_astation::ACCOUNT.into(),
            sign_gen: 1,
            mode,
            kid: kid.map(str::to_string),
            epoch,
        };
        AstationMessage::EncryptionMode {
            account_state: Some(device.server.astation.sign(&state.encode())),
        }
    }

    /// "Account encryption state updated" only says something when a signed
    /// state changed this device's mode or key id: a newer epoch of what it
    /// already does is handled with no line (an empty status, never `None`,
    /// which means "not an encryption message").
    #[tokio::test]
    async fn a_signed_state_is_reported_only_when_the_mode_or_key_id_changed() {
        use crate::memory::crypto::EncryptionMode::{Off, On};
        let _profile = crate::test_profile::temp();
        let dir = tempfile::tempdir().unwrap();
        let mut device = crate::memory::fake_astation::UnlockedDevice::new(dir.path());
        // Epoch 2: on with a key held.
        device.set_key(On, "0123abcd", [7; 32]);
        let mut client = client_of(&device, dir.path());

        // The same mode and key id at a newer epoch: nothing to say.
        let same = signed_mode(&device, On, Some("0123abcd"), 3);
        assert_eq!(client.handle_encryption_message(&same).await.unwrap(), Some(String::new()));
        // The same message again is a repeat the state already holds.
        assert_eq!(
            client.handle_encryption_message(&same).await.unwrap(),
            Some("Account encryption state unchanged".to_string())
        );
        // Held and applied later: no status lines either.
        client.hold_encryption(signed_mode(&device, On, Some("0123abcd"), 4));
        assert!(client.apply_held_encryption().await.is_empty());

        // The mode changed: reported, held and applied later as well.
        client.hold_encryption(signed_mode(&device, Off, None, 5));
        assert_eq!(client.apply_held_encryption().await, [ENCRYPTION_STATE_UPDATED.to_string()]);
        // Off at a newer epoch: nothing changed.
        let off = signed_mode(&device, Off, None, 6);
        assert_eq!(client.handle_encryption_message(&off).await.unwrap(), Some(String::new()));
    }

    /// A first signed `off` for a device with no state says nothing: it
    /// already behaves that way.
    #[tokio::test]
    async fn a_first_signed_off_state_is_not_reported() {
        let _profile = crate::test_profile::temp();
        let dir = tempfile::tempdir().unwrap();
        let device = crate::memory::fake_astation::UnlockedDevice::new(dir.path());
        let mut client = client_of(&device, dir.path());
        let off = signed_mode(&device, crate::memory::crypto::EncryptionMode::Off, None, 5);
        assert_eq!(client.handle_encryption_message(&off).await.unwrap(), Some(String::new()));
    }

    /// Another profile's migration holding the lock must not make this
    /// profile's link skip (the process-wide lock did: parallel tests failed
    /// on each other).
    #[tokio::test]
    async fn another_profiles_migration_does_not_hold_this_profiles_link() {
        let _profile = crate::test_profile::temp();
        let dir = tempfile::tempdir().unwrap();
        let device = crate::memory::fake_astation::UnlockedDevice::new(dir.path());
        let mut client = client_of(&device, dir.path());
        let other = tempfile::tempdir().unwrap();
        let _elsewhere = migration_lock(&crate::paths::ProfilePaths::in_dir(other.path()).cred).lock_owned().await;
        let off = signed_mode(&device, crate::memory::crypto::EncryptionMode::Off, None, 5);
        assert_eq!(client.handle_encryption_message(&off).await.unwrap(), Some(String::new()));
    }

    /// A key grant is reported only when it brings a key id the device didn't
    /// hold.
    #[tokio::test]
    async fn a_key_grant_is_reported_only_when_it_brings_a_new_key_id() {
        use crate::memory::crypto::EncryptionMode::On;
        let _profile = crate::test_profile::temp();
        let dir = tempfile::tempdir().unwrap();
        let mut device = crate::memory::fake_astation::UnlockedDevice::new(dir.path());
        // On, naming a key this device doesn't hold yet.
        device.state(On, Some("0123abcd"));
        let mut client = client_of(&device, dir.path());
        let grant = || AstationMessage::KeyGrant { grant: Some(device.grant("0123abcd", [7; 32])) };
        assert_eq!(
            client.handle_encryption_message(&grant()).await.unwrap(),
            Some(ENCRYPTION_STATE_UPDATED.to_string())
        );
        // The same key again: held already.
        assert_eq!(client.handle_encryption_message(&grant()).await.unwrap(), Some(String::new()));
    }

    #[test]
    fn only_the_newest_held_encryption_messages_are_kept() {
        let mut client = AstationClient::new();
        for _ in 0..MAX_HELD_ENCRYPTION + 3 {
            client.hold_encryption(AstationMessage::KeyGrant { grant: None });
        }
        assert_eq!(client.take_held_encryption().len(), MAX_HELD_ENCRYPTION);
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

    fn reauth_challenge(astation_id: &str, transport: &str) -> AstationMessage {
        AstationMessage::StatusUpdate {
            status: "auth_required".to_string(),
            data: std::collections::HashMap::from([
                ("astation_id".to_string(), astation_id.to_string()),
                ("challenge".to_string(), "d".repeat(64)),
                ("transport".to_string(), transport.to_string()),
                ("protocol".to_string(), "2".to_string()),
            ]),
        }
    }

    /// A test Astation that challenges over `transport`, grants the session
    /// `granted-session` to the first `auth` it gets, then keeps the socket
    /// open until Atem closes it.
    async fn granting_peer(astation_id: &str, transport: &str) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let challenge = reauth_challenge(astation_id, transport);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            socket
                .send(Message::Text(serde_json::to_string(&challenge).unwrap()))
                .await
                .unwrap();
            while let Some(Ok(frame)) = socket.next().await {
                let Message::Text(text) = frame else { continue };
                let Ok(AstationMessage::StatusUpdate { status, .. }) = serde_json::from_str(&text) else {
                    continue;
                };
                if status != "auth" {
                    continue;
                }
                let granted = AstationMessage::StatusUpdate {
                    status: "auth".into(),
                    data: std::collections::HashMap::from([
                        ("status".to_string(), "granted".to_string()),
                        ("session_id".to_string(), "granted-session".to_string()),
                        ("token".to_string(), "granted-token".to_string()),
                    ]),
                };
                socket
                    .send(Message::Text(serde_json::to_string(&granted).unwrap()))
                    .await
                    .unwrap();
                break;
            }
            while let Some(Ok(_)) = socket.next().await {}
        });
        (format!("ws://{address}"), server)
    }

    #[cfg(unix)]
    fn with_bootstrap_token(state: &std::path::Path, client: &mut AstationClient) {
        use std::os::unix::fs::PermissionsExt;
        let token_path = state.join("local-bootstrap-token");
        fs::write(&token_path, "bootstrap-secret\n").unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
        client.local_token_path_override = Some(token_path);
    }

    /// After `atem unpair` (or on a profile never paired), the runtime's
    /// background reconnect to the local Astation authenticates with the
    /// loopback proof; the session Astation grants stays in memory: no
    /// pairing record appears, and the profile stays not paired.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_background_local_grant_never_creates_a_pairing() {
        for unpaired in [true, false] {
            let (state, mut client) = isolated_client("atem-test-local-grant");
            let _profile = crate::test_profile::use_dir(state.path());
            with_bootstrap_token(state.path(), &mut client);
            let src = crate::profile::Sources::in_dir(state.path());
            if unpaired {
                crate::pairing::tests::bound_profile(state.path(), "mac-local");
                crate::pairing::unpair(&src).unwrap();
            }
            let (url, server) = granting_peer("mac-local", "loopback").await;
            client.connect_without_pairing(&url).await.unwrap();
            assert_eq!(client.connected_astation_id(), Some("mac-local"));
            assert!(!src.paths.pairing.record.exists(), "unpaired {unpaired}: a record appeared");
            assert!(!crate::status::profile_paired(&src));
            assert_eq!(crate::status::already_paired(&src), None);
            let report = crate::status::gather_with(&src, None);
            assert_eq!(report.pairing.value, "not paired");
            // Still usable: the guard compares against no saved session.
            client.refresh_session().unwrap();
            assert!(!src.paths.pairing.record.exists());
            drop(client);
            server.await.unwrap();
        }
    }

    /// The background reconnect of a pairing (bound) still keeps the session
    /// Astation grants on the loopback, in the existing record.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_background_local_grant_updates_the_bound_pairings_session() {
        let (state, mut client) = isolated_client("atem-test-local-bound");
        let _profile = crate::test_profile::use_dir(state.path());
        with_bootstrap_token(state.path(), &mut client);
        crate::pairing::tests::bound_profile(state.path(), "mac-local");
        let src = crate::profile::Sources::in_dir(state.path());
        let before = crate::pairing::load(&src).unwrap();
        let (url, server) = granting_peer("mac-local", "loopback").await;
        client.connect_without_pairing(&url).await.unwrap();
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

    /// A leftover record without a binding (from v0.7.2) is not updated by
    /// a background grant, and is not a pairing.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_background_local_grant_leaves_a_record_without_a_binding_alone() {
        let (state, mut client) = isolated_client("atem-test-local-unbound");
        let _profile = crate::test_profile::use_dir(state.path());
        with_bootstrap_token(state.path(), &mut client);
        crate::pairing::tests::set_session(state.path(), "mac-local", "stale", "stale-token");
        let src = crate::profile::Sources::in_dir(state.path());
        let (url, server) = granting_peer("mac-local", "loopback").await;
        client.connect_without_pairing(&url).await.unwrap();
        assert_eq!(crate::pairing::tests::session_id(state.path()).as_deref(), Some("stale"));
        assert_eq!(crate::status::already_paired(&src), None);
        drop(client);
        server.await.unwrap();
    }

    /// `atem pair`'s connections (local and relay) still start the record
    /// with the granted session; `bind_new` then binds it.
    #[cfg(unix)]
    #[tokio::test]
    async fn pairing_connections_save_the_granted_session_and_bind() {
        for transport in ["loopback", "relay"] {
            let (state, mut client) = isolated_client("atem-test-pair-grant");
            let _profile = crate::test_profile::use_dir(state.path());
            with_bootstrap_token(state.path(), &mut client);
            let src = crate::profile::Sources::in_dir(state.path());
            let before = crate::pairing::capture(&src).unwrap();
            let (url, server) = granting_peer("mac-pair", transport).await;
            if transport == "relay" {
                let base = url.replace("ws://", "http://");
                client.connect_relay_identity(&base, "mac-pair").await.unwrap();
            } else {
                client.connect(&url).await.unwrap();
            }
            assert_eq!(
                crate::pairing::tests::session_id(state.path()).as_deref(),
                Some("granted-session"),
                "{transport}"
            );
            let after = crate::pairing::bind_new(&src, &before, "mac-pair").unwrap();
            client.adopt_binding(&before, &after).unwrap();
            client.refresh_session().unwrap();
            assert_eq!(crate::status::pairing(&src).unwrap().astation_id, "mac-pair");
            assert!(crate::status::already_paired(&src).is_some(), "{transport}");
            assert_eq!(
                crate::pairing::tests::session_id(state.path()).as_deref(),
                Some("granted-session")
            );
            drop(client);
            server.await.unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reauth_over_loopback_answers_with_the_local_proof() {
        use std::os::unix::fs::PermissionsExt;
        let (state, mut client) = isolated_client("atem-test-loopback");
        let token_path = state.path().join("local-bootstrap-token");
        fs::write(&token_path, "bootstrap-secret\n").unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
        client.local_token_path_override = Some(token_path);
        let (url, server) = recording_peer().await;
        client.connect_raw(&url).await.unwrap();
        client.pin_astation_for_test("astation-local");

        let challenge = reauth_challenge("astation-local", "loopback");
        client.answer_auth_required(&challenge).await.unwrap();
        assert!(client.is_answered_challenge(&challenge));
        let Some(AstationMessage::StatusUpdate { status, data }) = server.await.unwrap() else {
            panic!("no proof reached Astation");
        };
        assert_eq!(status, "auth");
        assert_eq!(data["method"], "local_proof");
        assert_eq!(data["atem_id"], "atem-test-loopback");
        assert_eq!(data["display_name"], client.display_name());
        assert_eq!(
            data["proof"],
            device_auth_proof("bootstrap-secret", &"d".repeat(64), "astation-local", "atem-test-loopback", "local").unwrap()
        );
        assert!(!data.contains_key("session_id"));
    }

    #[tokio::test]
    async fn reauth_without_a_saved_session_never_starts_pairing() {
        let (_state, mut client) = isolated_client("atem-test-no-session");
        let (url, server) = recording_peer().await;
        client.connect_raw(&url).await.unwrap();
        client.pin_astation_for_test("astation-unknown");

        let error = client
            .answer_auth_required(&reauth_challenge("astation-unknown", "relay"))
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
        interrupted_unpair(state.path(), "astation-a");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let challenge = reauth_challenge("astation-a", "relay");
            socket
                .send(Message::Text(serde_json::to_string(&challenge).unwrap()))
                .await
                .unwrap();
            // Whatever Atem sends before it gives up (nothing, it should be).
            let mut frames = Vec::new();
            while let Ok(Some(Ok(Message::Text(text)))) =
                tokio::time::timeout(Duration::from_secs(2), socket.next()).await
            {
                frames.push(text);
            }
            frames
        });
        let error = client
            .connect_without_pairing(&format!("ws://{address}"))
            .await
            .expect_err("authenticated with a leftover session");
        assert!(format!("{error:#}").contains(crate::pairing::NO_BINDING), "{error:#}");
        let frames = server.await.unwrap();
        assert!(
            !frames.iter().any(|frame| frame.contains("leftover-session")),
            "{frames:?}"
        );
    }

    #[tokio::test]
    async fn reauth_after_an_interrupted_unpair_never_uses_the_leftover_session() {
        let (state, mut client) = isolated_client("atem-test-leftover-reauth");
        interrupted_unpair(state.path(), "astation-a");
        let (url, server) = recording_peer().await;
        client.connect_raw(&url).await.unwrap();
        client.pin_astation_for_test("astation-a");
        let error = client
            .answer_auth_required(&reauth_challenge("astation-a", "relay"))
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
            .answer_auth_required(&reauth_challenge("astation-other", "relay"))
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

    #[cfg(unix)]
    #[test]
    fn local_bootstrap_token_requires_private_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("local-bootstrap-token");
        fs::write(&path, "bootstrap-secret\n").unwrap();

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_local_bootstrap_token_from(&path).as_deref(),
            Some("bootstrap-secret")
        );

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_local_bootstrap_token_from(&path), None);
    }

    #[cfg(unix)]
    #[test]
    fn local_bootstrap_token_refuses_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("bootstrap-target");
        let link = directory.path().join("local-bootstrap-token");
        fs::write(&target, "bootstrap-secret\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, &link).unwrap();

        assert_eq!(read_local_bootstrap_token_from(&link), None);
        assert_eq!(fs::read_to_string(&target).unwrap(), "bootstrap-secret\n");
    }

    #[tokio::test]
    async fn practical_websocket_v2_pairing_sends_identity_and_handles_denial() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to bind test Astation");
        let address = listener.local_addr().unwrap();
        let astation_id = format!("astation-integration-{}", uuid::Uuid::new_v4());
        let expected_astation_id = astation_id.clone();

        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("test Astation did not accept");
            let mut socket = tokio_tungstenite::accept_async(stream)
                .await
                .expect("WebSocket handshake failed");
            let auth_required = AstationMessage::StatusUpdate {
                status: "auth_required".to_string(),
                data: std::collections::HashMap::from([
                    ("astation_id".to_string(), expected_astation_id),
                    ("challenge".to_string(), "a".repeat(64)),
                    ("transport".to_string(), "lan".to_string()),
                    ("protocol".to_string(), "2".to_string()),
                ]),
            };
            socket
                .send(Message::Text(
                    serde_json::to_string(&auth_required).unwrap(),
                ))
                .await
                .unwrap();

            let frame = tokio::time::timeout(WAIT, socket.next())
                .await
                .expect("timed out waiting for pairing request")
                .expect("Atem closed before pairing request")
                .expect("failed to read pairing request");
            let Message::Text(text) = frame else {
                panic!("expected text pairing request");
            };
            let request: AstationMessage = serde_json::from_str(&text).unwrap();
            let AstationMessage::StatusUpdate { status, data } = request else {
                panic!("expected authentication status update");
            };
            assert_eq!(status, "auth");
            assert!(!data["atem_id"].is_empty());
            assert!(!data["hostname"].is_empty());
            assert_eq!(data["display_name"], "私のパソコン 🚀");
            assert_eq!(data["pairing_code"].len(), 8);
            assert!(
                data["pairing_code"]
                    .chars()
                    .all(|value| value.is_ascii_digit())
            );
            assert!(!data.contains_key("session_id"));
            assert!(!data.contains_key("proof"));

            let denied = AstationMessage::StatusUpdate {
                status: "auth".to_string(),
                data: std::collections::HashMap::from([
                    ("status".to_string(), "denied".to_string()),
                    ("message".to_string(), "integration denial".to_string()),
                ]),
            };
            socket
                .send(Message::Text(serde_json::to_string(&denied).unwrap()))
                .await
                .unwrap();
        });

        let (_state, mut client) = named_client("atem-test-denial", "私のパソコン 🚀");
        let error = client
            .connect(&format!("ws://{address}"))
            .await
            .expect_err("denied pairing unexpectedly authenticated");
        assert!(
            error
                .to_string()
                .contains("Pairing denied: integration denial")
        );
        server.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn practical_websocket_pairing_fails_when_session_cannot_be_persisted() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to bind test Astation");
        let address = listener.local_addr().unwrap();
        let directory = tempfile::tempdir().unwrap();
        // The record can't be written: a directory (not empty) is in its place.
        let record = crate::paths::ProfilePaths::in_dir(directory.path()).pairing.record;
        let server_record = record.clone();

        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("test Astation did not accept");
            let mut socket = tokio_tungstenite::accept_async(stream)
                .await
                .expect("WebSocket handshake failed");
            let auth_required = AstationMessage::StatusUpdate {
                status: "auth_required".to_string(),
                data: std::collections::HashMap::from([
                    (
                        "astation_id".to_string(),
                        "astation-persist-failure".to_string(),
                    ),
                    ("challenge".to_string(), "e".repeat(64)),
                    ("transport".to_string(), "lan".to_string()),
                    ("protocol".to_string(), "2".to_string()),
                ]),
            };
            socket
                .send(Message::Text(
                    serde_json::to_string(&auth_required).unwrap(),
                ))
                .await
                .unwrap();

            tokio::time::timeout(WAIT, socket.next())
                .await
                .expect("timed out waiting for pairing request")
                .expect("Atem closed before pairing request")
                .expect("failed to read pairing request");

            fs::create_dir_all(server_record.join("occupied")).unwrap();
            let granted = AstationMessage::StatusUpdate {
                status: "auth".to_string(),
                data: std::collections::HashMap::from([
                    ("status".to_string(), "granted".to_string()),
                    ("session_id".to_string(), "session-new".to_string()),
                    ("token".to_string(), "token-new".to_string()),
                ]),
            };
            socket
                .send(Message::Text(serde_json::to_string(&granted).unwrap()))
                .await
                .unwrap();
        });

        let mut client =
            AstationClient::new_with_test_state("atem-test-persist-failure", directory.path());
        client
            .connect(&format!("ws://{address}"))
            .await
            .expect_err("pairing unexpectedly ignored session persistence failure");
        assert!(record.join("occupied").is_dir(), "left alone");
        server.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn practical_websocket_reconnect_fails_closed_when_the_session_cant_be_rechecked() {
        use std::os::unix::fs::symlink;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to bind test Astation");
        let address = listener.local_addr().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let target_path = directory.path().join("protected-target");
        let astation_id = "astation-refresh-failure".to_string();

        crate::pairing::tests::bound_profile(directory.path(), &astation_id);
        crate::pairing::tests::set_session(directory.path(), &astation_id, "session-existing", "token-existing");
        let session_path = crate::paths::ProfilePaths::in_dir(directory.path()).pairing.record;

        let server_session_path = session_path.clone();
        let server_target_path = target_path.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("test Astation did not accept");
            let mut socket = tokio_tungstenite::accept_async(stream)
                .await
                .expect("WebSocket handshake failed");
            let auth_required = AstationMessage::StatusUpdate {
                status: "auth_required".to_string(),
                data: std::collections::HashMap::from([
                    ("astation_id".to_string(), astation_id),
                    ("challenge".to_string(), "f".repeat(64)),
                    ("transport".to_string(), "lan".to_string()),
                    ("protocol".to_string(), "2".to_string()),
                ]),
            };
            socket
                .send(Message::Text(
                    serde_json::to_string(&auth_required).unwrap(),
                ))
                .await
                .unwrap();

            let request = tokio::time::timeout(WAIT, socket.next())
                .await
                .expect("timed out waiting for session proof")
                .expect("Atem closed before session proof")
                .expect("failed to read session proof");
            assert!(matches!(request, Message::Text(_)));

            fs::remove_file(&server_session_path).unwrap();
            fs::write(&server_target_path, "must remain unchanged").unwrap();
            symlink(&server_target_path, &server_session_path).unwrap();
            let authenticated = AstationMessage::StatusUpdate {
                status: "authenticated".to_string(),
                data: std::collections::HashMap::from([(
                    "method".to_string(),
                    "session_proof".to_string(),
                )]),
            };
            socket
                .send(Message::Text(
                    serde_json::to_string(&authenticated).unwrap(),
                ))
                .await
                .unwrap();
        });

        let mut client =
            AstationClient::new_with_test_state("atem-test-refresh-failure", directory.path());
        // The saved session the proof used can't be read back (a symlink is
        // refused), so the success can't be tied to it: nothing is adopted.
        let error = client
            .connect_without_pairing(&format!("ws://{address}"))
            .await
            .expect_err("an unverifiable session authorized the connection");
        assert!(format!("{error:#}").contains("could not read"), "{error:#}");
        assert!(client.sender.is_none());
        assert!(client.capture().is_none());
        assert_eq!(
            fs::read_to_string(target_path).unwrap(),
            "must remain unchanged"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn practical_websocket_rejects_protocol_downgrade_without_credentials() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to bind test Astation");
        let address = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("test Astation did not accept");
            let mut socket = tokio_tungstenite::accept_async(stream)
                .await
                .expect("WebSocket handshake failed");
            let auth_required = AstationMessage::StatusUpdate {
                status: "auth_required".to_string(),
                data: std::collections::HashMap::from([
                    ("astation_id".to_string(), "astation-downgrade".to_string()),
                    ("challenge".to_string(), "b".repeat(64)),
                    ("transport".to_string(), "lan".to_string()),
                ]),
            };
            socket
                .send(Message::Text(
                    serde_json::to_string(&auth_required).unwrap(),
                ))
                .await
                .unwrap();

            match tokio::time::timeout(Duration::from_millis(250), socket.next()).await {
                Err(_) | Ok(None) | Ok(Some(Err(_))) | Ok(Some(Ok(Message::Close(_)))) => {}
                Ok(Some(Ok(Message::Text(text)))) => {
                    panic!("Atem leaked an authentication message after downgrade: {text}")
                }
                Ok(Some(other)) => panic!("unexpected WebSocket frame: {other:?}"),
            }
        });

        let (_state, mut client) = isolated_client("atem-test-downgrade");
        client
            .connect_raw(&format!("ws://{address}"))
            .await
            .unwrap();
        let error = client
            .authenticate(Duration::from_secs(1), Duration::from_secs(1), true)
            .await
            .expect_err("protocol downgrade unexpectedly authenticated");
        assert!(error.to_string().contains("protocol v2 is required"));
        drop(client);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn practical_websocket_background_connect_never_starts_pairing() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to bind test Astation");
        let address = listener.local_addr().unwrap();
        let astation_id = format!("astation-proof-only-{}", uuid::Uuid::new_v4());

        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("test Astation did not accept");
            let mut socket = tokio_tungstenite::accept_async(stream)
                .await
                .expect("WebSocket handshake failed");
            let auth_required = AstationMessage::StatusUpdate {
                status: "auth_required".to_string(),
                data: std::collections::HashMap::from([
                    ("astation_id".to_string(), astation_id),
                    ("challenge".to_string(), "d".repeat(64)),
                    ("transport".to_string(), "lan".to_string()),
                    ("protocol".to_string(), "2".to_string()),
                ]),
            };
            socket
                .send(Message::Text(
                    serde_json::to_string(&auth_required).unwrap(),
                ))
                .await
                .unwrap();

            match tokio::time::timeout(Duration::from_millis(250), socket.next()).await {
                Err(_) | Ok(None) | Ok(Some(Err(_))) | Ok(Some(Ok(Message::Close(_)))) => {}
                Ok(Some(Ok(Message::Text(text)))) => {
                    panic!("background reconnect unexpectedly sent pairing data: {text}")
                }
                Ok(Some(other)) => panic!("unexpected WebSocket frame: {other:?}"),
            }
        });

        let (_state, mut client) = isolated_client("atem-test-proof-only");
        let error = client
            .connect_without_pairing(&format!("ws://{address}"))
            .await
            .expect_err("proof-only connection unexpectedly started pairing");
        assert_eq!(error.to_string(), "Pairing required; run 'atem pair'");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_paired_profile_without_a_usable_session_is_told_to_unpair_then_pair() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to bind test Astation");
        let address = listener.local_addr().unwrap();
        let astation_id = format!("astation-proof-only-{}", uuid::Uuid::new_v4());

        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("test Astation did not accept");
            let mut socket = tokio_tungstenite::accept_async(stream)
                .await
                .expect("WebSocket handshake failed");
            let auth_required = AstationMessage::StatusUpdate {
                status: "auth_required".to_string(),
                data: std::collections::HashMap::from([
                    ("astation_id".to_string(), astation_id),
                    ("challenge".to_string(), "d".repeat(64)),
                    ("transport".to_string(), "lan".to_string()),
                    ("protocol".to_string(), "2".to_string()),
                ]),
            };
            socket
                .send(Message::Text(
                    serde_json::to_string(&auth_required).unwrap(),
                ))
                .await
                .unwrap();

            match tokio::time::timeout(Duration::from_millis(250), socket.next()).await {
                Err(_) | Ok(None) | Ok(Some(Err(_))) | Ok(Some(Ok(Message::Close(_)))) => {}
                Ok(Some(Ok(Message::Text(text)))) => {
                    panic!("background reconnect unexpectedly sent pairing data: {text}")
                }
                Ok(Some(other)) => panic!("unexpected WebSocket frame: {other:?}"),
            }
        });

        let (state, mut client) = isolated_client("atem-test-proof-only");
        // A pairing without a saved session in the client's profile (a temp dir).
        crate::pairing::tests::bound_profile(state.path(), "astation-x");
        crate::pairing::tests::edit(state.path(), |record| record.session = None);
        let error = client
            .connect_without_pairing(&format!("ws://{address}"))
            .await
            .expect_err("proof-only connection unexpectedly started pairing");
        assert_eq!(
            error.to_string(),
            format!("Pairing required. {}", crate::status::SESSION_GONE)
        );
        let session = error.downcast_ref::<SessionError>().expect("typed session error");
        assert_eq!(session.problem, SessionProblem::PairingRequired);
        assert!(session.advised);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn practical_websocket_bounds_authentication_after_challenge() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to bind test Astation");
        let address = listener.local_addr().unwrap();
        let astation_id = format!("astation-timeout-{}", uuid::Uuid::new_v4());

        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("test Astation did not accept");
            let mut socket = tokio_tungstenite::accept_async(stream)
                .await
                .expect("WebSocket handshake failed");
            let auth_required = AstationMessage::StatusUpdate {
                status: "auth_required".to_string(),
                data: std::collections::HashMap::from([
                    ("astation_id".to_string(), astation_id),
                    ("challenge".to_string(), "c".repeat(64)),
                    ("transport".to_string(), "lan".to_string()),
                    ("protocol".to_string(), "2".to_string()),
                ]),
            };
            socket
                .send(Message::Text(
                    serde_json::to_string(&auth_required).unwrap(),
                ))
                .await
                .unwrap();

            let request = tokio::time::timeout(WAIT, socket.next())
                .await
                .expect("timed out waiting for authentication request")
                .expect("Atem closed before authentication request")
                .expect("failed to read authentication request");
            assert!(matches!(request, Message::Text(_)));
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let (_state, mut client) = isolated_client("atem-test-timeout");
        client
            .connect_raw(&format!("ws://{address}"))
            .await
            .unwrap();
        let error = client
            .authenticate(Duration::from_secs(1), Duration::from_millis(50), true)
            .await
            .expect_err("silent Astation unexpectedly authenticated");
        assert_eq!(error.to_string(), "Authentication timed out");
        drop(client);
        server.await.unwrap();
    }

    // --- Serialization round-trip tests ---

    #[test]
    fn project_list_request_serializes() {
        let msg = AstationMessage::ProjectListRequest;
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"type\":\"projectListRequest\""));
    }

    #[test]
    fn project_list_request_roundtrip() {
        let msg = AstationMessage::ProjectListRequest;
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: AstationMessage = serde_json::from_str(&json).unwrap();
        assert!(matches!(parsed, AstationMessage::ProjectListRequest));
    }

    #[test]
    fn project_list_response_roundtrip() {
        let msg = AstationMessage::ProjectListResponse {
            projects: vec![AgoraProject {
                id: "p1".into(),
                name: "Test".into(),
                description: "A test project".into(),
                created_at: "2025-01-01".into(),
                status: "active".into(),
            }],
            timestamp: "12345".into(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: AstationMessage = serde_json::from_str(&json).unwrap();
        if let AstationMessage::ProjectListResponse {
            projects,
            timestamp,
        } = parsed
        {
            assert_eq!(projects.len(), 1);
            assert_eq!(projects[0].id, "p1");
            assert_eq!(projects[0].name, "Test");
            assert_eq!(timestamp, "12345");
        } else {
            panic!("expected ProjectListResponse");
        }
    }

    #[test]
    fn token_request_serializes_without_project_id() {
        let msg = AstationMessage::TokenRequest {
            channel: "ch1".into(),
            uid: "u1".into(),
            project_id: None,
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(!json.contains("project_id"));
    }

    #[test]
    fn token_request_serializes_with_project_id() {
        let msg = AstationMessage::TokenRequest {
            channel: "ch1".into(),
            uid: "u1".into(),
            project_id: Some("proj_1".into()),
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("proj_1"));
    }

    #[test]
    fn token_response_roundtrip() {
        let msg = AstationMessage::TokenResponse {
            token: "abc123".into(),
            channel: "ch1".into(),
            uid: "u1".into(),
            expires_in: "3600".into(),
            timestamp: "99999".into(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: AstationMessage = serde_json::from_str(&json).unwrap();
        if let AstationMessage::TokenResponse { token, channel, .. } = parsed {
            assert_eq!(token, "abc123");
            assert_eq!(channel, "ch1");
        } else {
            panic!("expected TokenResponse");
        }
    }

    #[test]
    fn claude_launch_request_roundtrip() {
        let msg = AstationMessage::ClaudeLaunchRequest {
            context: Some("fix the bug".into()),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: AstationMessage = serde_json::from_str(&json).unwrap();
        if let AstationMessage::ClaudeLaunchRequest { context } = parsed {
            assert_eq!(context, Some("fix the bug".into()));
        } else {
            panic!("expected ClaudeLaunchRequest");
        }
    }

    #[test]
    fn claude_launch_request_none_context() {
        let msg = AstationMessage::ClaudeLaunchRequest { context: None };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: AstationMessage = serde_json::from_str(&json).unwrap();
        if let AstationMessage::ClaudeLaunchRequest { context } = parsed {
            assert!(context.is_none());
        } else {
            panic!("expected ClaudeLaunchRequest");
        }
    }

    #[test]
    fn heartbeat_roundtrip() {
        let msg = AstationMessage::Heartbeat {
            timestamp: "555".into(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: AstationMessage = serde_json::from_str(&json).unwrap();
        if let AstationMessage::Heartbeat { timestamp } = parsed {
            assert_eq!(timestamp, "555");
        } else {
            panic!("expected Heartbeat");
        }
    }

    #[test]
    fn pong_roundtrip() {
        let msg = AstationMessage::Pong {
            timestamp: "666".into(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: AstationMessage = serde_json::from_str(&json).unwrap();
        assert!(matches!(parsed, AstationMessage::Pong { .. }));
    }

    #[test]
    fn system_status_response_roundtrip() {
        let msg = AstationMessage::SystemStatusResponse {
            status: SystemStatus {
                connected_clients: 2,
                claude_running: true,
                uptime_seconds: 3600,
                projects: 5,
            },
            timestamp: "7777".into(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: AstationMessage = serde_json::from_str(&json).unwrap();
        if let AstationMessage::SystemStatusResponse { status, .. } = parsed {
            assert_eq!(status.connected_clients, 2);
            assert!(status.claude_running);
            assert_eq!(status.uptime_seconds, 3600);
            assert_eq!(status.projects, 5);
        } else {
            panic!("expected SystemStatusResponse");
        }
    }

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
    fn deserialize_project_list_request_from_json() {
        let json = r#"{"type":"projectListRequest"}"#;
        let msg: AstationMessage = serde_json::from_str(json).unwrap();
        assert!(matches!(msg, AstationMessage::ProjectListRequest));
    }

    #[test]
    fn deserialize_token_response_from_json() {
        let json = r#"{
            "type": "tokenResponse",
            "data": {
                "token": "tok_abc",
                "channel": "ch",
                "uid": "42",
                "expires_in": "7200",
                "timestamp": "100"
            }
        }"#;
        let msg: AstationMessage = serde_json::from_str(json).unwrap();
        if let AstationMessage::TokenResponse { token, uid, .. } = msg {
            assert_eq!(token, "tok_abc");
            assert_eq!(uid, "42");
        } else {
            panic!("expected TokenResponse");
        }
    }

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

    // --- MarkTaskAssignment / MarkTaskResult tests ---

    #[test]
    fn test_mark_task_assignment_deserialize() {
        let json = r#"{"type":"markTaskAssignment","data":{"taskId":"mark_123_abc","receivedAtMs":1700000000000}}"#;
        let msg: AstationMessage = serde_json::from_str(json).unwrap();
        if let AstationMessage::MarkTaskAssignment { task_id, received_at_ms } = msg {
            assert_eq!(task_id, "mark_123_abc");
            assert_eq!(received_at_ms, 1700000000000);
        } else {
            panic!("expected MarkTaskAssignment");
        }
    }

    #[test]
    fn test_mark_task_assignment_backward_compat() {
        // Old Astation without receivedAtMs — should default to 0
        let json = r#"{"type":"markTaskAssignment","data":{"taskId":"mark_old"}}"#;
        let msg: AstationMessage = serde_json::from_str(json).unwrap();
        if let AstationMessage::MarkTaskAssignment { task_id, received_at_ms } = msg {
            assert_eq!(task_id, "mark_old");
            assert_eq!(received_at_ms, 0);
        } else {
            panic!("expected MarkTaskAssignment");
        }
    }

    #[test]
    fn test_mark_task_result_serialize() {
        let msg = AstationMessage::MarkTaskResult {
            task_id: "mark_456_def".into(),
            success: true,
            message: "All annotations addressed".into(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains(r#""type":"markTaskResult""#));
        assert!(json.contains(r#""taskId":"mark_456_def""#));
        assert!(json.contains(r#""success":true"#));
        assert!(json.contains("All annotations addressed"));
    }

    #[test]
    fn test_mark_task_round_trip() {
        let msg = AstationMessage::MarkTaskResult {
            task_id: "mark_789_ghi".into(),
            success: false,
            message: "Failed to parse task".into(),
        };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: AstationMessage = serde_json::from_str(&json).unwrap();
        if let AstationMessage::MarkTaskResult {
            task_id,
            success,
            message,
        } = parsed
        {
            assert_eq!(task_id, "mark_789_ghi");
            assert!(!success);
            assert_eq!(message, "Failed to parse task");
        } else {
            panic!("expected MarkTaskResult");
        }
    }

    // ── Agent hub message tests ───────────────────────────────────────────

    #[test]
    fn agent_event_text_delta_roundtrip() {
        let msg = AstationMessage::AgentEventMsg {
            agent_id: "agent-1".into(),
            session_id: "sess-1".into(),
            event_type: "text_delta".into(),
            text: Some("hello world".into()),
            data: None,
        };
        let json = serde_json::to_string(&msg).unwrap();
        // The outer "data" content key is always present (serde tagged enum).
        // The inner optional "text" field should be present; inner "data" skipped.
        assert!(json.contains("\"text\""));
        assert!(json.contains("hello world"));
        let parsed: AstationMessage = serde_json::from_str(&json).unwrap();
        if let AstationMessage::AgentEventMsg {
            event_type, text, data, ..
        } = parsed
        {
            assert_eq!(event_type, "text_delta");
            assert_eq!(text.as_deref(), Some("hello world"));
            assert!(data.is_none());
        } else {
            panic!("expected AgentEventMsg");
        }
    }

    #[test]
    fn agent_event_done_roundtrip() {
        let msg = AstationMessage::AgentEventMsg {
            agent_id: "agent-1".into(),
            session_id: "sess-1".into(),
            event_type: "done".into(),
            text: None,
            data: None,
        };
        let json = serde_json::to_string(&msg).unwrap();
        // Inner optional "text" and "data" fields should both be omitted.
        assert!(!json.contains("\"text\""));
        // Outer "data" content key is present but inner field should not add another "data"
        let parsed_val: serde_json::Value = serde_json::from_str(&json).unwrap();
        let inner = &parsed_val["data"];
        assert!(inner["text"].is_null());
        assert!(inner["data"].is_null());
        let parsed: AstationMessage = serde_json::from_str(&json).unwrap();
        assert!(matches!(parsed, AstationMessage::AgentEventMsg { .. }));
    }

    #[test]
    fn credential_sync_roundtrip() {
        let msg = AstationMessage::CredentialSync {
            access_token: "AT".to_string(),
            refresh_token: "RT".to_string(),
            expires_at: 1_700_000_000,
            login_id: Some("u@a.io".to_string()),
            astation_id: "ast-1".to_string(),
            save_credentials: true,
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains(r#""type":"credentialSync""#));
        assert!(json.contains(r#""access_token":"AT""#));
        assert!(json.contains(r#""refresh_token":"RT""#));
        assert!(json.contains(r#""expires_at":1700000000"#));
        assert!(json.contains(r#""login_id":"u@a.io""#));
        assert!(json.contains(r#""astation_id":"ast-1""#));
        assert!(json.contains(r#""save_credentials":true"#));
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

    #[test]
    fn credential_sync_deserialize_from_json() {
        let json = r#"{"type":"credentialSync","data":{
            "access_token":"AT","refresh_token":"RT","expires_at":1700000000,
            "login_id":"u","astation_id":"ast-1","save_credentials":false
        }}"#;
        let msg: AstationMessage = serde_json::from_str(json).unwrap();
        match msg {
            AstationMessage::CredentialSync {
                access_token, refresh_token, expires_at, login_id,
                astation_id, save_credentials,
            } => {
                assert_eq!(access_token, "AT");
                assert_eq!(refresh_token, "RT");
                assert_eq!(expires_at, 1_700_000_000);
                assert_eq!(login_id.as_deref(), Some("u"));
                assert_eq!(astation_id, "ast-1");
                assert!(!save_credentials);
            }
            _ => panic!("expected CredentialSync"),
        }
    }

    #[test]
    fn credential_sync_without_login_id() {
        let json = r#"{"type":"credentialSync","data":{
            "access_token":"AT","refresh_token":"RT","expires_at":1,
            "astation_id":"ast-1","save_credentials":true
        }}"#;
        let msg: AstationMessage = serde_json::from_str(json).unwrap();
        match msg {
            AstationMessage::CredentialSync { login_id, .. } => assert!(login_id.is_none()),
            _ => panic!("expected CredentialSync"),
        }
    }

    #[test]
    fn the_plaintext_transport_policy_is_a_removed_op() {
        for wire in [
            r#"{"type":"transportPolicy","data":{"relay_only":true}}"#,
            r#"{"type":"transportPolicyAck","data":{"relay_only":true,"stored":true}}"#,
        ] {
            assert!(serde_json::from_str::<AstationMessage>(wire).is_err(), "{wire}");
            assert_eq!(removed_op_detail(wire), Some(crate::app::hosted::REMOVED_POLICY_OP));
        }
        assert_eq!(
            removed_op_detail(r#"{"type":"agentInput","data":{}}"#),
            Some(crate::app::hosted::REMOVED_OP)
        );
        assert_eq!(removed_op_detail(r#"{"type":"heartbeat","data":{}}"#), None);
    }

    #[test]
    fn unsigned_encryption_mode_from_old_astation_still_parses() {
        let json = r#"{"type":"encryptionMode","data":{"mode":"off","data_account":"a","astation_id":"b"}}"#;
        let parsed: AstationMessage = serde_json::from_str(json).unwrap();
        assert!(matches!(parsed, AstationMessage::EncryptionMode { account_state: None }));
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
    /// on the Astation link `unlockRequest` gains `unlock_id`, and
    /// `unlockDenied` gains `code` and `held`. Each is absent from today's
    /// v1 messages, which read and write as before; `held` is kept as it
    /// came, for the core's strict reader (`HeldKid::from_json`), so a
    /// malformed one never drops the denial unread.
    #[test]
    fn the_custody_fields_of_the_unlock_messages_read_and_write() {
        let request = AstationMessage::UnlockRequest {
            request: "r".into(),
            signature: "g".into(),
            unlock_id: Some("6f1c2b0e-4d1a-4c2b-9f3e-2a1b0c9d8e7f".into()),
        };
        let json = r#"{"type":"unlockRequest","data":{"request":"r","signature":"g","unlock_id":"6f1c2b0e-4d1a-4c2b-9f3e-2a1b0c9d8e7f"}}"#;
        assert_eq!(serde_json::to_string(&request).unwrap(), json);
        let parsed: AstationMessage = serde_json::from_str(json).unwrap();
        assert!(matches!(parsed, AstationMessage::UnlockRequest { unlock_id: Some(ref id), .. } if id == "6f1c2b0e-4d1a-4c2b-9f3e-2a1b0c9d8e7f"));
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
        // another type is still a denial, read (and the v1 path's denial with
        // them too).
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
    fn unlock_and_storage_messages_round_trip() {
        use crate::memory::statements::SignedWire;
        let signed = SignedWire { statement: "s".into(), signature: "g".into() };
        let messages = vec![
            (
                AstationMessage::UnlockRequest { request: "r".into(), signature: "g".into(), unlock_id: None },
                r#"{"type":"unlockRequest","data":{"request":"r","signature":"g"}}"#,
            ),
            (
                AstationMessage::UnlockGrant { grant: signed.clone(), encapped_key: "e".into(), ciphertext: "c".into() },
                r#"{"type":"unlockGrant","data":{"grant":{"statement":"s","signature":"g"},"encapped_key":"e","ciphertext":"c"}}"#,
            ),
            (
                AstationMessage::UnlockDenied { reason: "no".into(), revoked: false, code: None, held: None, unlock_id: None },
                r#"{"type":"unlockDenied","data":{"reason":"no"}}"#,
            ),
            (
                AstationMessage::StorageKeyRotate { rotate: signed.clone(), encapped_key: "e".into(), ciphertext: "c".into() },
                r#"{"type":"storageKeyRotate","data":{"rotate":{"statement":"s","signature":"g"},"encapped_key":"e","ciphertext":"c"}}"#,
            ),
            (
                AstationMessage::StorageKeyAck { ack: signed.clone() },
                r#"{"type":"storageKeyAck","data":{"ack":{"statement":"s","signature":"g"}}}"#,
            ),
            (
                AstationMessage::StorageKeyRejected { reason: "pending".into(), pending_kid: Some("4e5f6a7b".into()) },
                r#"{"type":"storageKeyRejected","data":{"reason":"pending","pending_kid":"4e5f6a7b"}}"#,
            ),
            (
                AstationMessage::StorageKeyRejected { reason: "bad".into(), pending_kid: None },
                r#"{"type":"storageKeyRejected","data":{"reason":"bad"}}"#,
            ),
            (
                AstationMessage::StorageKeyConfirm { confirm: signed.clone() },
                r#"{"type":"storageKeyConfirm","data":{"confirm":{"statement":"s","signature":"g"}}}"#,
            ),
            (
                AstationMessage::StorageKeyAbandon { abandon: signed },
                r#"{"type":"storageKeyAbandon","data":{"abandon":{"statement":"s","signature":"g"}}}"#,
            ),
        ];
        for (message, json) in messages {
            assert_eq!(serde_json::to_string(&message).unwrap(), json);
            let parsed: AstationMessage = serde_json::from_str(json).unwrap();
            assert_eq!(serde_json::to_string(&parsed).unwrap(), json);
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
