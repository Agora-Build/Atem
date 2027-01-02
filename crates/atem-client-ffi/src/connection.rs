//! One connection to a host: `atem-ch1` (§R9.7), the r9 hello/welcome
//! (§R9.8) and r8's session-v1 machines inside the channel, as a
//! byte-in/byte-out object. The app owns the transport (a WebSocket through
//! the Station) and the clock: it sends the frames this object returns,
//! passes every frame it receives, and passes a monotonic time in
//! milliseconds to every call.
//!
//! ```text
//! new(host_id, identity)
//! start(log, now)                    → init frame          ── send
//! on_accept(frame, log, provider, now) → finish frame      ── send
//!   (or on_accept_deferred → SignRequest; finish_with_signature → finish)
//! on_welcome(frame, log, now)        → WelcomeInfo (or Refused + NextStep)
//! list / acquire / submit_* / …      → Outgoing{id, frame} ── send
//! on_frame(frame, now)               → [ClientEvent]
//! ```
//!
//! Any error from a channel step means: close the transport (the object is
//! then `Closed`). A refused hello carries the next step (reconnect with
//! `need_before`, wait for a recovery, retry later, or stop).
use std::sync::{Arc, Mutex, MutexGuard};

use atem_client::SignedObject;
use atem_client::channel::Principal;
use atem_client::connect::{
    Attached, AwaitWelcome, Connecting, Connector, Event, Identity, NextStep as CoreNextStep,
    PendingSignature,
};
use atem_client::domain::SigningInput;
use atem_client::keys::PublicKey;
use atem_client::membership::Membership;
use atem_client::principal::BrowserGrant;
use atem_client::provider::{KeyId, KeyProvider};
use atem_client::session::r9::{PendingRecovery, SessionError, Welcome};
use atem_client::session::wire::{self, Envelope, ReceiptKind};
use serde_json::{Value, json};

use crate::encoding::{canonical_lossy, not_attached, signed, strict};

fn moved() -> AtemError {
    AtemError::state("the connection changed while the provider was signing")
}
use crate::approvals::QuestionAnswer;
use crate::commands::CommandRequest;
use crate::credentials::CredSigned;
use crate::error::{AtemError, Result};
use crate::files::ChatFile;
use crate::log::{MembershipLog, objects_of};
use crate::provider::sign_request;
use crate::schedules::{ScheduleAct, ScheduleSession, ScheduleTiming};
use crate::types::{
    ApprovalChoice, ClientEvent, ClientIdentity, ConnectionState, Deliver, LastMessageInfo,
    LeaseInfo, LogHead, NextStep, Outgoing, PendingRecoveryInfo, PrincipalKind, SessionInfo,
    SignRequest, WelcomeInfo,
};

impl From<&CoreNextStep> for NextStep {
    fn from(n: &CoreNextStep) -> Self {
        match n {
            CoreNextStep::Reconnect { need_before } => NextStep::Reconnect {
                need_before: *need_before,
            },
            CoreNextStep::WaitForRecovery {
                entry_hash,
                effective_at,
            } => NextStep::WaitForRecovery {
                entry_hash: entry_hash.to_hex(),
                effective_at: *effective_at,
            },
            CoreNextStep::HostWaitsForRecovery {
                entry_hash,
                effective_at,
            } => NextStep::HostWaitsForRecovery {
                entry_hash: entry_hash.to_hex(),
                effective_at: *effective_at,
            },
            CoreNextStep::HostNeedsUpdate { seq, action } => NextStep::HostNeedsUpdate {
                seq: *seq,
                action: action.clone(),
            },
            CoreNextStep::RetryLater => NextStep::RetryLater,
            CoreNextStep::Stop => NextStep::Stop,
        }
    }
}

fn pending_info(p: &PendingRecovery) -> PendingRecoveryInfo {
    PendingRecoveryInfo {
        entry_hash: p.entry_hash.to_hex(),
        seq: p.seq,
        action: p.action.clone(),
        subject: p.subject.clone(),
        effective_at: p.effective_at,
    }
}

fn welcome_info(w: &Welcome) -> WelcomeInfo {
    WelcomeInfo {
        principal: w.principal.clone(),
        client_kind: w.client_kind.as_str().into(),
        permissions: w.permissions.iter().map(|p| p.as_str().into()).collect(),
        revision: w.revision,
        features: w.features.clone(),
        account_id: w.account_id.clone(),
        atem_device_id: w.atem_device_id.clone(),
        host_trust_gen: w.host_trust_gen,
        attachment_gen: w.attachment_gen.clone(),
        controller_session: w.controller_session.clone(),
        runtime_gen: w.runtime_gen.clone(),
        authorization_ms_left: w.authorization_ms_left,
        server_time: w.server_time,
        head: w.head.into(),
        pending_recovery: w.pending_recovery.iter().map(pending_info).collect(),
        channel_id: w.channel_id.clone(),
        scope_json: w.scope.as_ref().map(|s| canonical_lossy(&s.to_json())),
        verifier: w.verifier().map(Into::into),
        display_name: w.display_name.as_ref().map(|n| n.as_str().to_owned()),
        cred: w.cred.as_ref().map(crate::cred_requests::state_info),
        json: canonical_lossy(&w.to_json()),
    }
}

/// A descriptor as the registry holds it (`sessions()`), its optional
/// fields as the core read them.
fn session_info(d: &wire::Descriptor) -> SessionInfo {
    let value = serde_json::to_value(d).expect("a descriptor serializes");
    SessionInfo {
        session_id: d.session_id.clone(),
        process_gen: d.process_gen.clone(),
        provider: d.provider.clone(),
        cwd_label: d.cwd_label.clone(),
        state: value["state"].as_str().unwrap_or_default().into(),
        activity: value["activity"].as_str().unwrap_or_default().into(),
        controller_session: d.controller.as_ref().map(|c| c.controller_session.clone()),
        lease_epoch: d.controller.as_ref().map(|c| c.lease_epoch),
        capabilities: d.capabilities.clone(),
        model: d.model.clone(),
        models: d.models.clone(),
        sign_in: d.sign_in.clone(),
        last_message: d.last_message.as_ref().map(|m| LastMessageInfo {
            message_id: m.message_id().into(),
            role: value["last_message"]["role"]
                .as_str()
                .unwrap_or_default()
                .into(),
            at: m.at(),
            preview: m.preview().into(),
        }),
        group_id: d.group_id.clone(),
        json: canonical_lossy(&value),
    }
}

/// One session descriptor (session-v1 §4, the JSON of an entry of a
/// `sessions` message or a `session_changed`'s `descriptor`) as the
/// registry reads it: `None` when a v1 field or `group_id` is broken (the
/// descriptor is refused as a whole); else its `SessionInfo`, its optional fields
/// (`model`, `models`, `sign_in`, `last_message`) as read, a value the
/// core doesn't know read as absent. What `sessions()` holds for it; the
/// vectors `session/descriptors-v1` run through it.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn session_descriptor_read(descriptor_json: String) -> Option<SessionInfo> {
    wire::Descriptor::read(descriptor_json.as_bytes())
        .ok()
        .map(|d| session_info(&d))
}

/// What a client does after the host refused its hello with `error_json`
/// (a session `error` message as received, `{"type":"session","data":{…}}`:
/// the `error_json` of `AtemError::Refused`), the one rule the connection
/// applies (`NextStep` there): a `busy` naming a recovery
/// (`entry_hash`, `effective_at`) is `HostWaitsForRecovery`, the host
/// paired during the account's recovery and waiting for it (#234 item 2);
/// a `busy` carrying `unknown_action` is `HostNeedsUpdate{seq, action}`,
/// the host's list held at an entry its Atem doesn't know
/// (designs/groups.md §8), whatever else the error carries.
/// Refused `Invalid` `malformed` for anything the connection would not read
/// as a session `error` (the first record would be `malformed` there).
/// Vectors: `r9-vectors-held-tail`'s `hello_refusals`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn refused_next_step(error_json: String) -> Result<NextStep> {
    use atem_client::session::r9::Incoming;
    match Incoming::parse(error_json.as_bytes()) {
        Ok(Incoming::Error(error)) => Ok(NextStep::from(&CoreNextStep::for_refusal(&error))),
        Ok(_) => Err(AtemError::malformed("not a session error")),
        Err(what) => Err(AtemError::malformed(what)),
    }
}

/// `StaleEpoch` → `stale_epoch` (the outcome names are the machines' own).
fn snake(debug: &str) -> String {
    let name = debug.split(['(', ' ', '{']).next().unwrap_or(debug);
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn error_event(e: &SessionError, fenced: bool) -> ClientEvent {
    let json = canonical_lossy(&e.to_json());
    if fenced {
        ClientEvent::Fenced {
            code: e.code.clone(),
            detail: e.detail.clone(),
            json,
        }
    } else {
        ClientEvent::Error {
            code: e.code.clone(),
            re: e.re.clone(),
            detail: e.detail.clone(),
            json,
        }
    }
}

fn event_info(event: Event) -> ClientEvent {
    match event {
        Event::Session(msg) => {
            let value = wire::to_value(&Envelope::Session(msg.clone()));
            ClientEvent::Session {
                op: value["data"]["op"].as_str().unwrap_or_default().into(),
                id: msg.id,
                re: msg.re,
                json: canonical_lossy(&value),
            }
        }
        Event::Registry(outcome) => ClientEvent::Registry {
            outcome: snake(&format!("{outcome:?}")),
        },
        Event::Lease {
            session_id,
            outcome,
        } => ClientEvent::Lease {
            session_id,
            outcome: snake(&format!("{outcome:?}")),
        },
        Event::Family(family) => {
            let op = family
                .data
                .as_ref()
                .and_then(|d| d["op"].as_str())
                .map(str::to_owned);
            let name = family.family.clone();
            ClientEvent::Family {
                family: name,
                op,
                json: canonical_lossy(&wire::to_value(&Envelope::Family(family))),
            }
        }
        Event::Outgoing(frame) => ClientEvent::Outgoing { frame },
        Event::MembershipHead {
            re,
            head,
            pending_recovery,
        } => ClientEvent::MembershipHead {
            re,
            head: head.into(),
            pending_recovery: pending_recovery.iter().map(pending_info).collect(),
        },
        Event::GrantRevoked { re } => ClientEvent::GrantRevoked { re },
        Event::Seen { re } => ClientEvent::Seen { re },
        Event::CredChanged(cred) => ClientEvent::CredChanged {
            cred: crate::cred_requests::state_info(&cred),
        },
        Event::Error(e) => error_event(&e, false),
        Event::Fenced(e) => error_event(&e, true),
    }
}

/// `sig_c` asked for: the pending handshake, the key that must have signed
/// (from the verified log, or the browser grant), and a token so a
/// signature made without the lock lands only on the handshake it was made
/// for.
struct Signing {
    pending: PendingSignature,
    expected: PublicKey,
    token: u64,
}

enum Phase {
    New,
    AwaitAccept(Box<Connecting>),
    AwaitSignature(Box<Signing>),
    AwaitWelcome(Box<AwaitWelcome>),
    Attached(Box<Attached>),
    Closed,
}

struct Inner {
    phase: Phase,
    host_id: String,
    identity: Identity,
    need_before: Option<u64>,
    next_token: u64,
}

/// The key `sig_c` must verify with: a browser grant's `browser_key`, or the
/// member's `auth_key` in the client's own verified log.
fn expected_key(identity: &Identity, log: &Membership) -> Result<PublicKey> {
    match &identity.principal {
        Principal::Browser { .. } => {
            let grant = identity
                .grant
                .clone()
                .ok_or_else(|| AtemError::malformed("a browser identity carries its grant"))?;
            Ok(BrowserGrant::parse(grant)?.browser_key)
        }
        Principal::Native { device_id } | Principal::Service { device_id } => log
            .member(device_id)
            .map(|m| m.member.auth_key.clone())
            .ok_or_else(|| AtemError::request("this device is not in the verified log")),
    }
}

impl Inner {
    fn take(&mut self) -> Phase {
        std::mem::replace(&mut self.phase, Phase::Closed)
    }

    fn attached(&mut self) -> Result<&mut Attached> {
        match &mut self.phase {
            Phase::Attached(a) if !a.is_closed() => Ok(a),
            Phase::Attached(_) => Err(AtemError::Channel {
                code: "closed".into(),
                detail: "the channel is closed".into(),
            }),
            _ => Err(not_attached()),
        }
    }

    /// A failed channel call closes the object (the app closes the
    /// transport).
    fn on_err<T>(
        &mut self,
        r: std::result::Result<T, atem_client::connect::ConnectError>,
    ) -> Result<T> {
        r.map_err(|e| {
            if matches!(
                e,
                atem_client::connect::ConnectError::Channel(_)
                    | atem_client::connect::ConnectError::Malformed(_)
            ) {
                if let Phase::Attached(a) = &mut self.phase {
                    a.close();
                }
                self.phase = Phase::Closed;
            }
            e.into()
        })
    }
}

fn identity_of(i: &ClientIdentity) -> Result<Identity> {
    let key = KeyId::new(i.key_id.clone());
    let device = || {
        i.device_id
            .clone()
            .ok_or_else(|| AtemError::malformed("a native or service identity names its device_id"))
    };
    match i.kind {
        PrincipalKind::Native => Ok(Identity::native(&device()?, key)),
        PrincipalKind::Service => Ok(Identity::service(&device()?, key)),
        PrincipalKind::Browser => {
            let grant = i
                .grant_json
                .as_deref()
                .ok_or_else(|| AtemError::malformed("a browser identity carries its grant"))?;
            Ok(Identity::browser(signed(grant)?, key)?)
        }
    }
}

/// A connection to one host (see the module docs for the order of calls).
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct ClientConnection {
    inner: Mutex<Inner>,
}

impl ClientConnection {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Verifies `accept` and plans the carriage under the locks, then leaves
    /// the handshake waiting for `sig_c`: returns what to sign, by which
    /// key, and the token of this wait. No lock is held on return.
    fn accept_unsigned(
        &self,
        frame: &[u8],
        log: &MembershipLog,
        now_ms: u64,
    ) -> Result<(SigningInput, KeyId, u64)> {
        let mut inner = self.lock();
        if !matches!(inner.phase, Phase::AwaitAccept(_)) {
            return Err(AtemError::state("not waiting for accept"));
        }
        let identity = inner.identity.clone();
        let log = log.lock();
        let expected = expected_key(&identity, &log)?;
        let Phase::AwaitAccept(connecting) = inner.take() else {
            unreachable!("checked above");
        };
        let r = connecting.on_accept_unsigned(frame, &log, &identity, now_ms);
        drop(log);
        let pending = inner.on_err(r)?;
        inner.next_token += 1;
        let token = inner.next_token;
        let input = pending.signing_input().clone();
        let key = pending.key().clone();
        inner.phase = Phase::AwaitSignature(Box::new(Signing {
            pending,
            expected,
            token,
        }));
        Ok((input, key, token))
    }

    /// Builds the `finish` around `sig`: verified with the expected key.
    /// `token`: the wait the signature was made for (the provider path);
    /// `None` for the app's deferred signature.
    fn finish_signed(&self, sig: &[u8], token: Option<u64>, now_ms: u64) -> Result<Vec<u8>> {
        let mut inner = self.lock();
        match (&inner.phase, token) {
            (Phase::AwaitSignature(s), Some(t)) if s.token != t => return Err(moved()),
            (Phase::AwaitSignature(_), _) => {}
            (_, Some(_)) => return Err(moved()),
            (_, None) => return Err(AtemError::state("no signature pending")),
        }
        let Phase::AwaitSignature(signing) = inner.take() else {
            unreachable!("checked above");
        };
        let Signing {
            pending, expected, ..
        } = *signing;
        let r = pending.finish(&expected, sig, now_ms);
        let (await_welcome, finish) = inner.on_err(r)?;
        inner.phase = Phase::AwaitWelcome(Box::new(await_welcome));
        Ok(finish)
    }

    /// `on_accept` with the provider: no binding lock (this connection's or
    /// the log's) is held while the provider signs.
    pub(crate) fn on_accept_with(
        &self,
        frame: &[u8],
        log: &MembershipLog,
        provider: &dyn KeyProvider,
        now_ms: u64,
    ) -> Result<Vec<u8>> {
        let (input, key, token) = self.accept_unsigned(frame, log, now_ms)?;
        let sig = match atem_client::provider::sign(provider, &key, &input) {
            Ok(sig) => sig,
            Err(e) => {
                // A cancelled confirmation ends this handshake: nothing sent.
                let mut inner = self.lock();
                if matches!(&inner.phase, Phase::AwaitSignature(s) if s.token == token) {
                    inner.phase = Phase::Closed;
                }
                return Err(atem_client::channel::ChannelError::Signing(e).into());
            }
        };
        self.finish_signed(&sig, Some(token), now_ms)
    }

    fn request(
        &self,
        f: impl FnOnce(
            &mut Attached,
        )
            -> std::result::Result<(String, Vec<u8>), atem_client::connect::ConnectError>,
    ) -> Result<Outgoing> {
        let mut inner = self.lock();
        let attached = inner.attached()?;
        let r = f(attached);
        let (id, frame) = inner.on_err(r)?;
        Ok(Outgoing { id, frame })
    }

    /// A command statement built on the open channel, to be signed by this
    /// connection's key.
    fn command_request(
        &self,
        f: impl FnOnce(
            &Attached,
        ) -> std::result::Result<
            atem_client::commands::CommandRequest,
            atem_client::connect::ConnectError,
        >,
    ) -> Result<Arc<CommandRequest>> {
        let mut inner = self.lock();
        let request = f(inner.attached()?)?;
        let key_id = inner.identity.key.0.clone();
        Ok(Arc::new(CommandRequest::of(request, key_id)))
    }

    /// A read binding (no `lease_epoch`: subscribe, open, history), or a
    /// mutation binding (the held lease's epoch: terminal input, resize).
    fn binding_value(
        attached: &Attached,
        session_id: &str,
        mutation: bool,
        now_ms: u64,
    ) -> Result<Value> {
        let mut binding = attached
            .binding(session_id, now_ms)
            .ok_or_else(|| AtemError::request("unknown session"))?;
        if !mutation {
            binding.lease_epoch = None;
        } else if binding.lease_epoch.is_none() {
            return Err(AtemError::request("no lease"));
        }
        Ok(serde_json::to_value(binding).expect("a binding serializes"))
    }

    fn family(
        &self,
        build: impl FnOnce(&mut Attached) -> Result<Value>,
        now_ms: u64,
    ) -> Result<Outgoing> {
        let mut inner = self.lock();
        let attached = inner.attached()?;
        let message = build(attached)?;
        let id = message["data"]["id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let r = attached.send(&message, now_ms);
        let frame = inner.on_err(r)?;
        Ok(Outgoing { id, frame })
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl ClientConnection {
    /// A connection to `host_id` as `identity`. After a refusal with
    /// `NextStep::Reconnect{need_before}`, pass that `need_before` to the
    /// next connection.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn new(
        host_id: String,
        identity: ClientIdentity,
        need_before: Option<u64>,
    ) -> Result<Arc<Self>> {
        Ok(Arc::new(ClientConnection {
            inner: Mutex::new(Inner {
                phase: Phase::New,
                host_id,
                identity: identity_of(&identity)?,
                need_before,
                next_token: 0,
            }),
        }))
    }

    pub fn state(&self) -> ConnectionState {
        match &self.lock().phase {
            Phase::New => ConnectionState::New,
            Phase::AwaitAccept(_) => ConnectionState::AwaitAccept,
            Phase::AwaitSignature(_) => ConnectionState::AwaitSignature,
            Phase::AwaitWelcome(_) => ConnectionState::AwaitWelcome,
            Phase::Attached(a) if !a.is_closed() => ConnectionState::Attached,
            _ => ConnectionState::Closed,
        }
    }

    /// §R9.7 step 1: the `init` frame (refused, nothing to send, unless the
    /// host is current in `log`).
    pub fn start(&self, log: Arc<MembershipLog>, now_ms: u64) -> Result<Vec<u8>> {
        let mut inner = self.lock();
        if !matches!(inner.phase, Phase::New) {
            return Err(AtemError::state("already started"));
        }
        let connector = Connector::after(
            &inner.host_id,
            &CoreNextStep::Reconnect {
                need_before: inner.need_before,
            },
        );
        let r = connector.start(&log.lock(), now_ms);
        let (connecting, init) = inner.on_err(r)?;
        inner.phase = Phase::AwaitAccept(Box::new(connecting));
        Ok(init)
    }

    /// When the handshake gives up waiting for `accept`.
    pub fn accept_deadline_ms(&self) -> Option<u64> {
        match &self.lock().phase {
            Phase::AwaitAccept(c) => Some(c.deadline_ms()),
            _ => None,
        }
    }

    /// For a signer that answers later (WebCrypto, an owner-auth prompt
    /// handled by the app): verifies `accept`, plans the carriage and
    /// returns what to sign. Answer with `finish_with_signature` within the
    /// 10 s handshake step.
    pub fn on_accept_deferred(
        &self,
        frame: Vec<u8>,
        log: Arc<MembershipLog>,
        now_ms: u64,
    ) -> Result<SignRequest> {
        let (input, key, _) = self.accept_unsigned(&frame, &log, now_ms)?;
        Ok(sign_request(&key, &input))
    }

    /// The signature for `on_accept_deferred`'s request. It must verify with
    /// the identity's own key (the member's `auth_key` in the verified log,
    /// or the grant's `browser_key`); P-256 may be either S. Returns the
    /// `finish` frame.
    pub fn finish_with_signature(&self, signature: Vec<u8>, now_ms: u64) -> Result<Vec<u8>> {
        self.finish_signed(&signature, None, now_ms)
    }

    /// The host's first record: the welcome (checked against what this
    /// client verified) or its refusal (`AtemError::Refused` with the next
    /// step).
    pub fn on_welcome(
        &self,
        frame: Vec<u8>,
        log: Arc<MembershipLog>,
        now_ms: u64,
    ) -> Result<WelcomeInfo> {
        let mut inner = self.lock();
        if !matches!(inner.phase, Phase::AwaitWelcome(_)) {
            return Err(AtemError::state("not waiting for the welcome"));
        }
        let Phase::AwaitWelcome(await_welcome) = inner.take() else {
            unreachable!("checked above");
        };
        let attached = await_welcome
            .on_frame(&frame, &log.lock(), now_ms)
            .map_err(AtemError::from)?;
        let info = welcome_info(attached.welcome());
        inner.phase = Phase::Attached(Box::new(attached));
        Ok(info)
    }

    pub fn welcome(&self) -> Option<WelcomeInfo> {
        match &self.lock().phase {
            Phase::Attached(a) => Some(welcome_info(a.welcome())),
            _ => None,
        }
    }

    /// The host's head as last told (welcome, then `membership_head`).
    pub fn head(&self) -> Option<LogHead> {
        match &self.lock().phase {
            Phase::Attached(a) => Some(a.head().into()),
            _ => None,
        }
    }

    /// What is pending on the host (show it with approve/cancel).
    pub fn pending_recovery(&self) -> Vec<PendingRecoveryInfo> {
        match &self.lock().phase {
            Phase::Attached(a) => a.pending_recovery().iter().map(pending_info).collect(),
            _ => Vec::new(),
        }
    }

    /// The host's head when it is beyond (or off) `log`: fetch from the
    /// relay and `extend` the log; the head is never adopted unverified.
    pub fn fetch_to(&self, log: Arc<MembershipLog>) -> Option<LogHead> {
        match &self.lock().phase {
            Phase::Attached(a) => a.fetch_to(&log.lock()).map(Into::into),
            _ => None,
        }
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.state(), ConnectionState::Closed)
    }

    /// Closes the channel (keys wiped); close the transport too. (Named
    /// `disconnect`: `close` is the generated objects' `AutoCloseable`.)
    pub fn disconnect(&self) {
        let mut inner = self.lock();
        if let Phase::Attached(a) = &mut inner.phase {
            a.close();
        }
        inner.phase = Phase::Closed;
    }

    /// Opens one record and runs it through the machines. An error closes
    /// the channel.
    pub fn on_frame(&self, frame: Vec<u8>, now_ms: u64) -> Result<Vec<ClientEvent>> {
        let mut inner = self.lock();
        let attached = inner.attached()?;
        let r = attached.on_frame(&frame, now_ms);
        let events = inner.on_err(r)?;
        Ok(events.into_iter().map(event_info).collect())
    }

    /// The registry's sessions (after `list`).
    pub fn sessions(&self) -> Vec<SessionInfo> {
        let inner = self.lock();
        let Phase::Attached(a) = &inner.phase else {
            return Vec::new();
        };
        a.registry().sessions().map(session_info).collect()
    }

    /// This attachment's lease on a session (none before an `acquire` or a
    /// Send).
    pub fn lease(&self, session_id: String, now_ms: u64) -> Option<LeaseInfo> {
        let inner = self.lock();
        let Phase::Attached(a) = &inner.phase else {
            return None;
        };
        a.lease(&session_id).map(|l| LeaseInfo {
            controls: l.controls(now_ms),
            input_enabled: l.input_enabled(now_ms),
            lease_epoch: l.lease_epoch(),
            deadline_ms: l.deadline_ms(now_ms),
        })
    }

    /// The session's binding for terminal-v1/chat-v1 messages the app
    /// builds: a read binding (`mutation` false: subscribe, open, history,
    /// cancel, send_anyway, ack), or a mutation binding carrying the held lease's epoch
    /// (`mutation` true: terminal input, resize; none without the lease).
    pub fn binding_json(&self, session_id: String, mutation: bool, now_ms: u64) -> Option<String> {
        let inner = self.lock();
        let Phase::Attached(a) = &inner.phase else {
            return None;
        };
        Self::binding_value(a, &session_id, mutation, now_ms)
            .ok()
            .map(|b| canonical_lossy(&b))
    }

    /// `list`: the registry snapshot (and subscribes to changes).
    pub fn list(&self, now_ms: u64) -> Result<Outgoing> {
        self.request(|a| a.list(now_ms))
    }

    /// `acquire` (`takeover` only after the user confirmed taking over).
    pub fn acquire(&self, session_id: String, takeover: bool, now_ms: u64) -> Result<Outgoing> {
        self.request(|a| a.acquire(&session_id, takeover, now_ms))
    }

    /// `renew`: every 5 s while controlling.
    pub fn renew(&self, session_id: String, now_ms: u64) -> Result<Outgoing> {
        self.request(|a| a.renew(&session_id, now_ms))
    }

    pub fn release(&self, session_id: String, now_ms: u64) -> Result<Outgoing> {
        self.request(|a| a.release(&session_id, now_ms))
    }

    /// A prompt: under the held lease, or with Send `acquire` when none is
    /// held (r8 §F). `request_id` is a UUID v4 the app keeps for
    /// `receipt_query`. `deliver` names its delivery mode (refused
    /// `Request` "host feature not available" unless the welcome lists
    /// `chat.<mode>`): `Queue` (`deliver: "queue"`, `chat.queue`) is today's
    /// prompt to a ready agent, is written to a working one at once, its
    /// receipt `completed` with `delivered while busy` and no `result`, and
    /// is kept, its receipt `accepted`, while the agent can't take it;
    /// `None`, today's prompt. `files` are the ids of files uploaded with
    /// `send_file_open` and `send_file_put`, usually none; beside them
    /// `text` may be empty.
    ///
    /// A text whose first character that isn't blank is `!` (`is_chat_command`)
    /// is a command that the agent runs. This never sends one from the owner's
    /// device (`Request`
    /// "a ! command needs its confirmation"): that takes
    /// `chat_command_request` and `submit_chat_command`. A service or a browser
    /// grant sends it here, with all of the ops prompt, interrupt, stop, launch
    /// and approval ("a ! command needs all five permissions" otherwise).
    pub fn submit_prompt(
        &self,
        session_id: String,
        request_id: String,
        text: String,
        files: Vec<String>,
        deliver: Option<Deliver>,
        now_ms: u64,
    ) -> Result<Outgoing> {
        let deliver = deliver.map(Into::into);
        self.request(|a| a.submit_prompt(&session_id, &request_id, &text, &files, deliver, now_ms))
    }

    /// `file_open`: starts a file's upload for a prompt of this session, or
    /// finds the one there is. Its answer is the `file_state` event
    /// (`Session`): go on from `received`; `ready` when the host has it all
    /// and its digest matches.
    pub fn send_file_open(
        &self,
        session_id: String,
        file: ChatFile,
        now_ms: u64,
    ) -> Result<Outgoing> {
        let file = file.into();
        self.request(|a| a.send_file_open(&session_id, &file, now_ms))
    }

    /// `file_put`: the next piece (at most `chat_file_limits`'
    /// `piece_bytes`) from `offset`; at most 4 may wait for their answer.
    pub fn send_file_put(
        &self,
        session_id: String,
        file_id: String,
        offset: u64,
        piece: Vec<u8>,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.request(|a| a.send_file_put(&session_id, &file_id, offset, &piece, now_ms))
    }

    /// `file_drop`: removes a file no prompt named.
    pub fn send_file_drop(
        &self,
        session_id: String,
        file_id: String,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.request(|a| a.send_file_drop(&session_id, &file_id, now_ms))
    }

    /// `file_get`: the piece of a message's file that starts at `offset`
    /// (`chat_file_limits`' `piece_bytes`, or what is left), for an own
    /// device. Its answer is the `file_data` event (`Session`), `data` in
    /// base64; at most 2 may wait for theirs. The whole file has the message's
    /// `digest`, or it is dropped.
    pub fn send_file_get(
        &self,
        session_id: String,
        file_id: String,
        offset: u64,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.request(|a| a.send_file_get(&session_id, &file_id, offset, now_ms))
    }

    /// `interrupt` (needs the lease).
    pub fn submit_interrupt(
        &self,
        session_id: String,
        request_id: String,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.request(|a| {
            a.submit(
                &session_id,
                ReceiptKind::Interrupt,
                &request_id,
                json!({}),
                now_ms,
            )
        })
    }

    /// A model switch (needs the lease, like a prompt): only to a host
    /// listing `session.model`, and only a name in the session's `models`
    /// is taken (designs/agent-auth.md §5).
    pub fn submit_model(
        &self,
        session_id: String,
        request_id: String,
        model: String,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.request(|a| a.submit_model(&session_id, &request_id, &model, now_ms))
    }

    /// `stop` (needs the lease).
    pub fn submit_stop(
        &self,
        session_id: String,
        request_id: String,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.request(|a| {
            a.submit(
                &session_id,
                ReceiptKind::Stop,
                &request_id,
                json!({}),
                now_ms,
            )
        })
    }

    /// An approval answer (no lease, r8 §G): `rule_id` exactly with
    /// `AllowAlways`, `message` only with `Deny`, `answers` exactly with
    /// `Answer`, one for each question in the card's order. Refused
    /// (`Request`, its `detail` the host's words) when it doesn't fit the
    /// card, while this connection holds the card; `question_answer_problem`
    /// tells it question by question.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_approval(
        &self,
        session_id: String,
        request_id: String,
        approval_id: String,
        decision: ApprovalChoice,
        rule_id: Option<String>,
        message: Option<String>,
        answers: Option<Vec<QuestionAnswer>>,
        now_ms: u64,
    ) -> Result<Outgoing> {
        let mut payload = json!({
            "approval_id": approval_id,
            "decision": match decision {
                ApprovalChoice::AllowOnce => "allow_once",
                ApprovalChoice::AllowAlways => "allow_always",
                ApprovalChoice::Deny => "deny",
                ApprovalChoice::Answer => "answer",
            },
        });
        if let Some(rule_id) = rule_id {
            payload["rule_id"] = json!(rule_id);
        }
        if let Some(message) = message {
            payload["message"] = json!(message);
        }
        if let Some(answers) = answers {
            payload["answers"] = crate::approvals::answers_json(answers)?;
        }
        wire::ApprovalAnswer::parse(&payload).map_err(|e| AtemError::malformed(&e))?;
        self.request(|a| {
            a.submit(
                &session_id,
                ReceiptKind::Approval,
                &request_id,
                payload,
                now_ms,
            )
        })
    }

    /// Revokes one of the session's Atem session rules (no lease, r7.3).
    pub fn submit_rule_revoke(
        &self,
        session_id: String,
        request_id: String,
        rule_id: String,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.request(|a| {
            a.submit(
                &session_id,
                ReceiptKind::ApprovalRuleRevoke,
                &request_id,
                json!({ "rule_id": rule_id }),
                now_ms,
            )
        })
    }

    /// `receipt_query` (after a reconnect: what became of these requests).
    /// `process_gen`, the one they were sent to, is used only when the
    /// session is no longer in the list.
    pub fn receipt_query(
        &self,
        session_id: String,
        request_ids: Vec<String>,
        now_ms: u64,
        process_gen: Option<String>,
    ) -> Result<Outgoing> {
        self.request(|a| a.receipt_query(&session_id, &request_ids, now_ms, process_gen.as_deref()))
    }

    /// `approval_seen` (§R9.9): only when the card was rendered in a
    /// focused foreground window and the user was active in the last 60 s;
    /// never from a background delivery or a notification.
    pub fn approval_seen(
        &self,
        session_id: String,
        approval_id: String,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.request(|a| a.approval_seen(&session_id, &approval_id, now_ms))
    }

    /// `revoke_grant` (a browser grant's issuer, or a member with control).
    pub fn revoke_grant(&self, grant_id: String, now_ms: u64) -> Result<Outgoing> {
        self.request(|a| a.revoke_grant(&grant_id, now_ms))
    }

    /// `host_enc_key_new` (feature `host.senders` or `host.native_mail`,
    /// designs/offline-tasks.md §3.1; the routine rotation of
    /// a host's encryption key, agreed with Astation on 2026-11-23): a
    /// native manager asks the host for a new, pending key. Keep
    /// `request_id` (a UUID v4) for a retry after a lost answer, which gets
    /// the same pending key, as does any other manager's request while it
    /// is pending. The answer, a `host_enc_key` with this request's `id`
    /// (`re`) and `request_id` and `state: "pending"`, arrives as a
    /// `session` `Family` event; verify its `enc_sig` with
    /// `verify_host_enc_sig`, then run `check_change` and
    /// `change_advisories` (`previous_key_window`) before the owner's fresh
    /// confirmation.
    pub fn send_host_enc_key_new(&self, request_id: String, now_ms: u64) -> Result<Outgoing> {
        self.request(|a| a.send_host_enc_key_new(&request_id, now_ms))
    }

    /// `unlock_get` (feature `host.unlock`; unlock custody, #234): a
    /// custodian fetches the request of the unlock its `unlock_requested`
    /// hint named, with what it opened from that hint (`UnlockHint.open`'s
    /// `UnlockPlain`). Refused (`Request` "host feature not available",
    /// nothing sealed) to a host that doesn't list `host.unlock`. The answer,
    /// an `unlock_pending` echoing this request's `id` and `unlock_id`,
    /// arrives as a `session` `Family` event (`unlock_pending_read`) only
    /// when its request's SHA-256 is the hint's `request_hash`; another
    /// request fails `on_frame` `malformed` ("not the hinted request") and
    /// closes the channel: show the owner nothing. So does one that doesn't
    /// read or names another host than the channel's. Refusals arrive as
    /// `ClientEvent::Error` with `re` this `id`.
    pub fn send_unlock_get(
        &self,
        unlock_id: String,
        hinted: crate::custody::UnlockPlain,
        now_ms: u64,
    ) -> Result<Outgoing> {
        let hinted = crate::custody::plain_of(&hinted)?;
        self.request(|a| a.send_unlock_get(&unlock_id, &hinted, now_ms))
    }

    /// `unlock_answer` (feature `host.unlock`): a custodian's grant or
    /// denial of the unlock `unlock_id`, read as the host reads it before it
    /// is sealed. The answer, an `unlock_result` echoing this request's `id`
    /// and `unlock_id`, arrives as a `session` `Family` event
    /// (`unlock_result_read`). After a lost result send the same answer
    /// again (a fresh `id`): the host gives it the outcome its first copy
    /// got.
    pub fn send_unlock_answer(
        &self,
        unlock_id: String,
        body: crate::custody::UnlockAnswerBody,
        now_ms: u64,
    ) -> Result<Outgoing> {
        let body = crate::custody::body_of(&body)?;
        self.request(|a| a.send_unlock_answer(&unlock_id, &body, now_ms))
    }

    /// `key_get` (feature `host.keys`; K rotation v2, #234): a custodian
    /// told by a `key_needed` hint asks what the host holds and needs.
    /// Refused (`Request` "host feature not available", nothing sealed) to a
    /// host that doesn't list `host.keys`. The answer, a `key_info` echoing
    /// this request's `id`, arrives as a `session` `Family` event
    /// (`key_info_read`; one naming another device than the welcome's fails
    /// `on_frame` `malformed` and closes the channel: never seal to it).
    /// Refusals arrive as `ClientEvent::Error` with `re` this `id`.
    pub fn send_key_get(&self, now_ms: u64) -> Result<Outgoing> {
        self.request(|a| a.send_key_get(now_ms))
    }

    /// `key_put` (feature `host.keys`): a custodian's state and grants for
    /// the host (at least one item, at most 8 grants; `KeyStatementRequest`
    /// builds and signs them), read as the host reads it before it is
    /// sealed. The answer, a `key_put_result` echoing this request's `id`
    /// with a result per item, arrives as a `session` `Family` event
    /// (`key_put_result_read`). After a lost result send the same items
    /// again: the host judges them again (`duplicate` for what applied).
    pub fn send_key_put(
        &self,
        state: Option<crate::account_key::KeySignedState>,
        grants: Vec<crate::account_key::KeyGrantWire>,
        now_ms: u64,
    ) -> Result<Outgoing> {
        let state = state.as_ref().map(crate::account_key::signed_state_of);
        let grants: Vec<_> = grants
            .iter()
            .map(crate::account_key::grant_wire_of)
            .collect();
        self.request(|a| a.send_key_put(state.as_ref(), &grants, now_ms))
    }

    /// `cred_requests` (feature `host.creds`; designs/credentials.md
    /// "Requests"): a custodian reads the access requests the host has open.
    /// Refused (`Request` "host feature not available", nothing sealed) to a
    /// host that doesn't list `host.creds`. The answer, a
    /// `cred_requests_result` echoing this request's `id`, arrives as a
    /// `session` `Family` event (`cred_requests_result_read`); one that
    /// answers nothing asked fails `on_frame` `malformed` and closes the
    /// channel, as for the three below. Refusals arrive as
    /// `ClientEvent::Error` with `re` this `id`.
    pub fn send_cred_requests(&self, now_ms: u64) -> Result<Outgoing> {
        self.request(|a| a.send_cred_requests(now_ms))
    }

    /// `cred_answer` (feature `host.creds`): the owner's answer to the
    /// access request `request_id`. On an approval commit the credential to
    /// the Station first. The answer, a `cred_answer_result`, arrives as a
    /// `session` `Family` event (`cred_answer_result_read`): `Ended` when
    /// the request already had an answer or had ended.
    pub fn send_cred_answer(
        &self,
        request_id: String,
        answer: crate::cred_requests::CredAnswer,
        now_ms: u64,
    ) -> Result<Outgoing> {
        let answer = crate::cred_requests::answer_of(answer);
        self.request(|a| a.send_cred_answer(&request_id, answer, now_ms))
    }

    /// `host_lock` (feature `host.creds`; designs/credentials.md "Lock by
    /// hand, and the off switch"): the host's newest lock statement
    /// (`HostLockRequest`), after the Station has it. The answer, a
    /// `host_lock_result`, arrives as a `session` `Family` event
    /// (`host_lock_result_read`) with the counter of the newest statement
    /// the host applied; the host's lock state follows
    /// (`ClientEvent::CredChanged`).
    pub fn send_host_lock(
        &self,
        lock: crate::credentials::CredSigned,
        now_ms: u64,
    ) -> Result<Outgoing> {
        let lock = crate::cred_requests::statement_of(lock);
        self.request(|a| a.send_host_lock(&lock, now_ms))
    }

    /// `unlock_begin` (feature `host.creds`; designs/credentials.md
    /// "Unlock"): Unlock Host: the host opens an unlock for the whole host,
    /// or returns the open one. The answer, an `unlock_pending`, arrives as
    /// a `session` `Family` event (`unlock_pending_read`); answer it with
    /// `send_unlock_answer`. A request that doesn't read or names another
    /// host than the channel's fails `on_frame` `malformed`. `stale_target` from a host that is `unlocked`.
    pub fn send_unlock_begin(&self, now_ms: u64) -> Result<Outgoing> {
        self.request(|a| a.send_unlock_begin(now_ms))
    }

    /// The statement that turns commands on at this host (session-v1 R9.19),
    /// for this connection only: show the person `statement()`, which names
    /// the host, sign `sign_request()` (purpose `Command`, a fresh
    /// confirmation), then `finish` and `send_commands_set`. `log` is the
    /// app's, at its head. Refused (`Request`) before the person is asked: to
    /// a host that doesn't list `host.commands` ("host feature not
    /// available"), and as [`CommandRequest`] says, for a device without
    /// `manage` above all ("needs manage"). The host takes the statement for
    /// five minutes from `now_ms` on, the time of this call by the clock of
    /// every other one.
    pub fn commands_on_request(
        &self,
        log: Arc<MembershipLog>,
        now_ms: u64,
    ) -> Result<Arc<CommandRequest>> {
        self.command_request(|a| a.commands_on_request(&log.lock(), now_ms))
    }

    /// The statement that runs `text` in the folder of the session
    /// `session_id`, one the registry holds ("unknown session" otherwise),
    /// under a new run id. Show the person the whole text of `statement()`,
    /// with the host and the session, and sign it as
    /// `commands_on_request`'s; then `send_command_run`. Refused as
    /// `commands_on_request` (`control` is enough), and for a text outside
    /// the rule (`command_text_problem`).
    pub fn command_run_request(
        &self,
        log: Arc<MembershipLog>,
        session_id: String,
        text: String,
        now_ms: u64,
    ) -> Result<Arc<CommandRequest>> {
        self.command_request(|a| a.command_run_request(&log.lock(), &session_id, &text, now_ms))
    }

    /// The statement of a `!` command of the chat, which the agent of the
    /// session `session_id` runs and reads, unlike a run's. `text` is the
    /// whole message with its `!`; the blanks around it are left out, so show
    /// the person the text of `statement()`. Sign it as
    /// `commands_on_request`'s, then `submit_chat_command`. Ask only while the
    /// agent is ready: the host refuses it otherwise, and never keeps it.
    /// Refused as `command_run_request`, and for a text that doesn't start with
    /// the `!`, has nothing after it or has more than one line ("a ! command
    /// starts with the !", "a ! command is empty", "a command is one line").
    pub fn chat_command_request(
        &self,
        log: Arc<MembershipLog>,
        session_id: String,
        text: String,
        now_ms: u64,
    ) -> Result<Arc<CommandRequest>> {
        self.command_request(|a| a.chat_command_request(&log.lock(), &session_id, &text, now_ms))
    }

    /// Sends the signed statement of `chat_command_request` as the prompt it
    /// says, under the held lease or with `acquire`, as `submit_prompt`. Its
    /// `request_id` is the statement's `run_id`, by which its receipts come.
    /// Refused (`Request`) for a statement of another kind, and once the
    /// session's process is another one. One that the host refused is used up:
    /// build a new one, and ask the person again. One that got no answer before
    /// the connection was lost may have run: on the new one `send_command_open`
    /// first, then `receipt_query`; ask again only when there is no receipt.
    pub fn submit_chat_command(&self, command: CredSigned, now_ms: u64) -> Result<Outgoing> {
        let signed = crate::cred_requests::statement_of(command);
        self.request(|a| a.submit_chat_command(&signed, now_ms))
    }

    /// `commands_set` (feature `host.commands`): turns commands on at this
    /// host with the signed statement of `commands_on_request`, or off, which
    /// needs no signature (none). The answer, a `commands`, arrives as a
    /// `session` `Family` event (`command_message_read`), as every message
    /// below does. Refused (`Request` "host feature not available", nothing
    /// sealed) to a host that doesn't list `host.commands`, as the four
    /// below. Refusals of the host arrive as `ClientEvent::Error` with `re`
    /// this `id`.
    pub fn send_commands_set(&self, on: Option<CredSigned>, now_ms: u64) -> Result<Outgoing> {
        let on = on.map(crate::cred_requests::statement_of);
        self.request(|a| a.send_commands_set(on.as_ref(), now_ms))
    }

    /// `command_open`: the runs of a session, and its `command` events on
    /// this connection from then on, in place of the session before; none
    /// ends them. The answer is a `command_runs`. Send it again after a new
    /// connection.
    pub fn send_command_open(&self, session_id: Option<String>, now_ms: u64) -> Result<Outgoing> {
        self.request(|a| a.send_command_open(session_id.as_deref(), now_ms))
    }

    /// `command_run`: runs the signed statement of `command_run_request`. The
    /// answer is a `command` with the run. The same statement again on this
    /// connection starts nothing.
    pub fn send_command_run(&self, command: CredSigned, now_ms: u64) -> Result<Outgoing> {
        let signed = crate::cred_requests::statement_of(command);
        self.request(|a| a.send_command_run(&signed, now_ms))
    }

    /// `command_stop`: stops a run, whichever device it came from. The answer
    /// is a `command` with it.
    pub fn send_command_stop(
        &self,
        session_id: String,
        run_id: String,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.request(|a| a.send_command_stop(&session_id, &run_id, now_ms))
    }

    /// `command_read`: a run's output from the byte `from` on, 0 or the
    /// `next` of the answer before. The answer is a `command_text`, of at
    /// most 64 KiB.
    pub fn send_command_read(
        &self,
        session_id: String,
        run_id: String,
        from: u64,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.request(|a| a.send_command_read(&session_id, &run_id, from, now_ms))
    }

    /// `work_resume` (feature `host.work`; designs/messages-and-tasks.md
    /// §9): a person's decision that the task `task_id`, Paused with its
    /// turn over, is delivered to its agent again. `request_id` is a UUID
    /// v4 the app keeps: the same request again returns the task's status
    /// and does nothing more. Refused (`Request` "host feature not
    /// available", nothing sealed) to a host that doesn't list `host.work`.
    /// The answer, a `host_work_result` with this request's `id` as `re`
    /// and the task's status, arrives as a `session` `Family` event
    /// (`item_result_read`); one that doesn't answer it fails `on_frame`
    /// `malformed` and closes the channel. Refusals arrive as
    /// `ClientEvent::Error` with `re` this `id`.
    pub fn send_work_resume(
        &self,
        task_id: String,
        request_id: String,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.request(|a| a.send_work_resume(&task_id, &request_id, now_ms))
    }

    /// `work_done` (feature `host.work`; §9): a person's decision that the
    /// task `task_id`, Paused with its turn over, is done as it stands
    /// (Completed, its answer what its turn left). Sent and answered as
    /// `send_work_resume`.
    pub fn send_work_done(
        &self,
        task_id: String,
        request_id: String,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.request(|a| a.send_work_done(&task_id, &request_id, now_ms))
    }

    /// `work_cancel` (feature `host.work`; designs/messages-and-tasks.md
    /// §9, §10): cancel the task or the message `item_id`. Refused
    /// (`Request` "host feature not available", nothing sealed) to a host
    /// that doesn't list `host.work`. The answer, a `host_work_result`
    /// with this request's `id` as `re` and the item's status in the one
    /// status shape, arrives as a `session` `Family` event
    /// (`item_result_read`); one that doesn't answer it (another item's
    /// status, or host work's own `task` or `message` shape) fails
    /// `on_frame` `malformed` and closes the channel. Refusals arrive as
    /// `ClientEvent::Error` with `re` this `id`. The same op through
    /// `send` is host work's request, answered in host work's shape.
    pub fn send_work_cancel(&self, item_id: String, now_ms: u64) -> Result<Outgoing> {
        self.request(|a| a.send_work_cancel(&item_id, now_ms))
    }

    /// `work_query` (feature `host.work`; §4.2): the status of the task
    /// `task_id`. Sent and answered as `send_work_cancel`.
    pub fn send_work_query(&self, task_id: String, now_ms: u64) -> Result<Outgoing> {
        self.request(|a| a.send_work_query(&task_id, now_ms))
    }

    /// `message_query` (feature `host.messages`; §4.2): the status of the
    /// message `message_id`. Sent and answered as `send_work_cancel`; for a
    /// message to `astation` a member device reads, the answer's item
    /// carries the message's content too (`ItemInfo.content`, §4.3).
    pub fn send_message_query(&self, message_id: String, now_ms: u64) -> Result<Outgoing> {
        self.request(|a| a.send_message_query(&message_id, now_ms))
    }

    /// `work_interrupt` (feature `host.work`; host-work-v1 §11.2, §4.2):
    /// interrupt the running turn of the task `task_id`. With
    /// `rollback_task_id`, a fresh UUID v4 other than `task_id`, the host
    /// also queues a rollback task under that id; that form goes only to a
    /// host that lists `host.interrupt_rollback` too. Sent and answered as
    /// `send_work_cancel`: the answer is the interrupted task's status
    /// (follow the rollback task with `send_work_query`).
    pub fn send_work_interrupt(
        &self,
        task_id: String,
        rollback_task_id: Option<String>,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.request(|a| a.send_work_interrupt(&task_id, rollback_task_id.as_deref(), now_ms))
    }

    /// `activity_list` (feature `host.activity`; §12): the host's activity
    /// entries with `seq` above `after` (0 for the start), of one group
    /// with `group_id`, at most 64 a page. Refused (`Request` "host
    /// feature not available") to a host that doesn't list `host.activity`.
    /// The answer, a `host_work_result` with this request's `id` as `re`,
    /// arrives as a `session` `Family` event (`item_result_read`: the page,
    /// its `next` the cursor to ask with again, while `more`); a page that
    /// doesn't follow the cursor or the group asked for fails `on_frame`
    /// `malformed` and closes the channel. Once one is answered, the host's
    /// `activity_changed` messages arrive on this channel as `session`
    /// `Family` events too (`activity_changed_read`).
    pub fn send_activity_list(
        &self,
        group_id: Option<String>,
        after: u64,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.request(|a| a.send_activity_list(group_id.as_deref(), after, now_ms))
    }

    /// `schedule_list` (feature `host.schedules`;
    /// designs/messages-and-tasks.md §16.5): every schedule of the host. It
    /// and the three below need a native member holding `control`. Refused
    /// (`Request` "host feature not available", nothing sealed) to a host
    /// that doesn't list `host.schedules`. The answer, a `host_work_result`
    /// with this request's `id` as `re`, arrives as a `session` `Family`
    /// event (`item_result_read`: `ItemResult::Schedules`). Once one is
    /// answered, the host's `schedule_changed` messages arrive on this
    /// channel as `session` `Family` events too (`schedule_changed_read`).
    /// Refusals arrive as `ClientEvent::Error` with `re` this `id`.
    pub fn send_schedule_list(&self, now_ms: u64) -> Result<Outgoing> {
        self.request(|a| a.send_schedule_list(now_ms))
    }

    /// `schedule_get` (§16.5): one schedule with its whole text and its last
    /// runs. Sent and answered as `send_schedule_list`
    /// (`ItemResult::Schedule` with its `detail`); an answer for another
    /// schedule fails `on_frame` `malformed` and closes the channel. Refused
    /// `forbidden` for a schedule the host doesn't have any more, as the two
    /// below: drop it, no message says that one is gone.
    pub fn send_schedule_get(&self, schedule_id: String, now_ms: u64) -> Result<Outgoing> {
        self.request(|a| a.send_schedule_get(&schedule_id, now_ms))
    }

    /// `schedule_put` (§16.5). With `rev` 0 it makes a schedule:
    /// `schedule_id` is a fresh UUID v4, `session` the live session it is
    /// for, and `timing` is there. With the `rev` last read it changes that
    /// schedule: without `session`, and its times stay without `timing`; with
    /// it the schedule starts anew. `request_id` is a UUID v4 made once per
    /// change and kept for a retry after a lost answer: the one the schedule
    /// accepted last, sent again, changes nothing more. A field outside its
    /// limits (`schedule_limits`, `schedule_text_ok`) is refused here,
    /// `Request` "invalid_request". The answer is the schedule
    /// (`ItemResult::Schedule`); a `rev` that isn't the schedule's any more
    /// is refused `stale_target`: read it again.
    #[allow(clippy::too_many_arguments)]
    pub fn send_schedule_put(
        &self,
        schedule_id: String,
        request_id: String,
        rev: u64,
        text: String,
        run_ms: u64,
        timing: Option<ScheduleTiming>,
        session: Option<ScheduleSession>,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.request(|a| {
            a.send_schedule_put(
                &schedule_id,
                &request_id,
                rev,
                &text,
                run_ms,
                timing.map(Into::into),
                session.map(Into::into),
                now_ms,
            )
        })
    }

    /// `schedule_act` (§16.5): pauses, resumes, renews or ends the schedule,
    /// or lets it end, each in its state alone (`ScheduleAct`; else
    /// `invalid_request`). `request_id`, `rev` and the answer are as
    /// `send_schedule_put`'s.
    pub fn send_schedule_act(
        &self,
        schedule_id: String,
        request_id: String,
        rev: u64,
        act: ScheduleAct,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.request(|a| a.send_schedule_act(&schedule_id, &request_id, rev, act.into(), now_ms))
    }

    /// `membership{entries}`: entries carried on the open channel (a new
    /// entry, a veto); the host answers `membership_head`.
    pub fn send_membership(&self, entries: Vec<String>, now_ms: u64) -> Result<Outgoing> {
        let objects: Vec<SignedObject> = objects_of(&entries)?;
        self.request(|a| a.send_membership(&objects, now_ms))
    }

    /// terminal-v1 `subscribe` to a session's canonical screen.
    pub fn terminal_subscribe(&self, session_id: String, now_ms: u64) -> Result<Outgoing> {
        self.family(
            |a| {
                let binding = Self::binding_value(a, &session_id, false, now_ms)?;
                let generation = binding["target"]["process_gen"].clone();
                Ok(json!({"type": "terminal", "data": {
                    "v": 1, "op": "subscribe", "terminal_id": session_id,
                    "generation": generation, "binding": binding}}))
            },
            now_ms,
        )
    }

    /// chat-v1 `open` of a conversation on a session (the machines track
    /// its ordering and resync).
    pub fn chat_open(
        &self,
        session_id: String,
        conversation_id: String,
        now_ms: u64,
    ) -> Result<Outgoing> {
        self.family(
            |a| {
                let binding = Self::binding_value(a, &session_id, false, now_ms)?;
                a.chat_mut().open(&conversation_id, &session_id);
                Ok(json!({"type": "agentChat", "data": {
                    "v": 1, "op": "open", "conversationId": conversation_id,
                    "agentId": session_id, "binding": binding}}))
            },
            now_ms,
        )
    }

    /// Any other session-family message the app built (terminal-v1 input,
    /// chat-v1 history and cancel, …), sealed as one record. A prompt that is a
    /// `!` command goes out only with the statement that says it, as
    /// `payload.command`; an unsigned one is refused as by `submit_prompt`, also
    /// chat-v1's.
    pub fn send_json(&self, message_json: String, now_ms: u64) -> Result<Vec<u8>> {
        let message = strict(&message_json)?;
        let mut inner = self.lock();
        let attached = inner.attached()?;
        let r = attached.send(&message, now_ms);
        inner.on_err(r)
    }
}

#[cfg(feature = "uniffi")]
#[uniffi::export]
impl ClientConnection {
    /// Verifies `accept` (`sig_h` with the host key from the log), plans the
    /// carriage, has the provider sign `sig_c` (purpose `Channel`) and
    /// builds the hello. Returns the `finish` frame.
    pub fn on_accept(
        &self,
        frame: Vec<u8>,
        log: Arc<MembershipLog>,
        provider: Arc<dyn crate::provider::AppKeyProvider>,
        now_ms: u64,
    ) -> Result<Vec<u8>> {
        self.on_accept_with(&frame, &log, &crate::provider::Platform(provider), now_ms)
    }
}
