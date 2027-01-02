//! The r9 client connection (§R9.7, §R9.8): a phone, a desktop, a bot or a
//! browser reaches a host through `atem-ch1` and gets welcomed, then runs
//! r8's session-v1 client machines inside the channel.
//!
//! ```text
//! Connector::start ── init ─────────────▶ host
//! Connecting::on_accept ◀── accept ─────── (sig_h verified, head related to the log)
//!   carriage planned (§R9.3), sig_c signed, hello built by the crate
//!                    ── finish(hello) ──▶
//! AwaitWelcome::on_frame ◀── rec 0 ─────── welcome | session error
//! Attached: list / acquire / submit / receipt_query / approval_seen /
//!           revoke_grant / membership / host_enc_key_get /
//!           unlock_get / unlock_answer / cred_requests / cred_answer /
//!           host_lock / unlock_begin / commands_set / command_open /
//!           command_run / command_stop / command_read, and on_frame → events
//! ```
//!
//! Sans-I/O like the channel: the caller moves frames, passes the monotonic
//! time and closes the transport when a call fails. The client never adopts
//! the host's head: `accept`'s head and `welcome.head` are verified (by
//! `sig_h` and by the channel keys that bind it) and only *related* to the
//! client's log; a head beyond it is a reason to fetch from the relay and
//! verify ([`Attached::fetch_to`]). A `welcome` that contradicts what the
//! client verified (another revision, channel, principal or kind, a head
//! behind the signed `accept`, or another entry at a seq the client holds
//! on the same chain) is refused and the channel dropped.
use std::collections::{BTreeMap, HashMap, HashSet};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

use crate::SignedObject;
use crate::account_key::SignedStatement;
use crate::channel::carriage::{Carriage, CarryError, HeadRelation};
use crate::channel::{
    Accepted, AwaitAccept, Channel, ChannelError, HostHead, Initiator, NATIVE_LIFETIME_MS,
    Principal, Signed,
};
use crate::commands::{
    CHAT_NEEDS_ALL_FIVE, CHAT_NEEDS_CONFIRMATION, ChatSubmit, Command, CommandKind, CommandRequest,
    CommandRun, Refusal, command_request, is_chat_command,
};
use crate::custody::unlock::UnlockRequest;
use crate::domain::SigningInput;
use crate::error::Error;
use crate::keys::PublicKey;
use crate::membership::{Head, Membership};
use crate::principal::{BrowserGrant, ClientKind};
use crate::provider::{KeyId, KeyProvider};
use crate::session::client::{
    ChatClient, LeaseClient, LeaseRequest, RegistryClient, RegistryOutcome, ReplyOutcome,
    RequestRefused,
};
use crate::session::commands::{CommandsRequest, commands_allowed, read_chat_command};
use crate::session::creds::{CredAnswer, CredsRequest};
use crate::session::files::{ChatFile, PIECE_BYTES, check_file_ids};
use crate::session::new_id;
use crate::session::r9::{Incoming, PendingRecovery, REVISION, SessionError, Welcome, code};
use crate::session::wire::{
    self, ApprovalAnswer, Binding, Deliver, Envelope, FamilyMessage, Op, ReceiptKind,
    SessionMessage, Target,
};

/// Who connects, and with which key (behind the platform's provider).
#[derive(Debug, Clone)]
pub struct Identity {
    pub principal: Principal,
    pub key: KeyId,
    /// A browser's signed grant.
    pub grant: Option<SignedObject>,
}

impl Identity {
    /// A native member (`auth_key`).
    pub fn native(device_id: &str, key: KeyId) -> Self {
        Identity {
            principal: Principal::Native {
                device_id: device_id.into(),
            },
            key,
            grant: None,
        }
    }

    /// A service (bot) with its software `auth_key`.
    pub fn service(device_id: &str, key: KeyId) -> Self {
        Identity {
            principal: Principal::Service {
                device_id: device_id.into(),
            },
            key,
            grant: None,
        }
    }

    /// A browser with the grant it was given and its `browser_key`. The
    /// grant must parse strictly; its authority is the host's to judge.
    pub fn browser(grant: SignedObject, key: KeyId) -> Result<Self, Error> {
        let parsed = BrowserGrant::parse(grant.clone())?;
        Ok(Identity {
            principal: parsed.principal(),
            key,
            grant: Some(grant),
        })
    }
}

/// What the client should do after a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextStep {
    /// Reconnect (a new handshake); for `membership_invalid` with
    /// `need_before`, with [`Connector::after`] so the next carriage is the
    /// earlier window; for `membership_incomplete`, the next window comes
    /// from the host's newer head on its own.
    Reconnect { need_before: Option<u64> },
    /// `recovery_pending`: this device is the subject of a pending recovery
    /// (or added behind one): show it, retry after `effective_at`.
    WaitForRecovery {
        entry_hash: crate::Hash32,
        effective_at: u64,
    },
    /// `busy` naming a recovery: the host was paired during the account's
    /// recovery and waits for it (#234 item 2; session-v1 R9.5, "A host
    /// paired during the recovery"), unusable until the recovery `entry_hash`
    /// takes effect at `effective_at` on the host's clock (its own 24 h, or
    /// earlier once a manager approves it): show when the host becomes
    /// usable, retry after `effective_at` (or after an approval).
    HostWaitsForRecovery {
        entry_hash: crate::Hash32,
        effective_at: u64,
    },
    /// `busy` naming an `unknown_action`: the host's device list is held at
    /// the entry `seq`, whose `action` its Atem doesn't know
    /// (designs/groups.md §8). The host needs an update; nothing is
    /// served until then, so don't loop.
    HostNeedsUpdate { seq: u64, action: String },
    /// `busy`: retry later.
    RetryLater,
    /// Anything else (`unauthorized`, `account_frozen`, a bad `sig_c`,
    /// `unsupported_version`, …): show the error, don't loop.
    Stop,
}

impl NextStep {
    /// What a client does after the host refused its hello with `error`
    /// (its first record, [`ConnectError::Refused`]): the one rule the
    /// connection applies. A `busy` with `unknown_action` is a held host
    /// ([`NextStep::HostNeedsUpdate`]); one with both `entry_hash` and
    /// `effective_at` is a host waiting for the account's recovery
    /// ([`NextStep::HostWaitsForRecovery`]); with either alone, or neither, a
    /// plain `busy`.
    pub fn for_refusal(error: &SessionError) -> NextStep {
        match error.code.as_str() {
            code::MEMBERSHIP_INVALID if error.need_before.is_some() => NextStep::Reconnect {
                need_before: error.need_before,
            },
            code::MEMBERSHIP_INCOMPLETE => NextStep::Reconnect { need_before: None },
            code::RECOVERY_PENDING => match (error.entry_hash, error.effective_at) {
                (Some(entry_hash), Some(effective_at)) => NextStep::WaitForRecovery {
                    entry_hash,
                    effective_at,
                },
                _ => NextStep::Stop,
            },
            code::BUSY => match (&error.unknown_action, error.entry_hash, error.effective_at) {
                (Some(unknown), _, _) => NextStep::HostNeedsUpdate {
                    seq: unknown.seq,
                    action: unknown.action.clone(),
                },
                (None, Some(entry_hash), Some(effective_at)) => NextStep::HostWaitsForRecovery {
                    entry_hash,
                    effective_at,
                },
                _ => NextStep::RetryLater,
            },
            _ => NextStep::Stop,
        }
    }
}

/// Why a connection ended.
#[derive(Debug, Clone, PartialEq)]
pub enum ConnectError {
    /// The channel failed (handshake, a record, a limit, a clear advisory
    /// error, a host missing from the log, a local signing failure).
    Channel(ChannelError),
    /// The client can't carry the window the host asked for.
    Carry(CarryError),
    /// The host's encrypted refusal (its first record), and what to do.
    Refused {
        error: Box<SessionError>,
        next: NextStep,
    },
    /// A `welcome` that contradicts what the client verified; the channel
    /// is dropped (detail names the check).
    BadWelcome(&'static str),
    /// A record that isn't a readable message.
    Malformed(&'static str),
    /// A request this attachment can't make (no such session, no lease,
    /// too many in flight).
    Request(&'static str),
}

impl From<ChannelError> for ConnectError {
    fn from(e: ChannelError) -> Self {
        ConnectError::Channel(e)
    }
}

/// Starts connections to one host.
#[derive(Debug, Clone)]
pub struct Connector {
    host_id: String,
    need_before: Option<u64>,
}

impl Connector {
    pub fn new(host_id: &str) -> Self {
        Connector {
            host_id: host_id.into(),
            need_before: None,
        }
    }

    /// The reconnect after a refusal: carries the earlier window the host
    /// asked for (`NextStep::Reconnect`).
    pub fn after(host_id: &str, next: &NextStep) -> Self {
        Connector {
            host_id: host_id.into(),
            need_before: match next {
                NextStep::Reconnect { need_before } => *need_before,
                _ => None,
            },
        }
    }

    /// §R9.7 step 1: refuses (nothing sent) unless the host is current in
    /// the client's verified log. Returns the `init` frame to send.
    pub fn start(
        &self,
        log: &Membership,
        now_ms: u64,
    ) -> Result<(Connecting, Vec<u8>), ConnectError> {
        let (state, init) = Initiator::start(log, &self.host_id, now_ms)?;
        Ok((
            Connecting {
                state,
                need_before: self.need_before,
            },
            init,
        ))
    }
}

/// `init` sent.
#[derive(Debug)]
pub struct Connecting {
    state: AwaitAccept,
    need_before: Option<u64>,
}

impl Connecting {
    /// The client gives up on `accept` at this time.
    pub fn deadline_ms(&self) -> u64 {
        self.state.deadline_ms()
    }

    /// Verifies `accept` (`sig_h` with the pinned host key), plans the
    /// carriage against the signed head, signs `sig_c` through `provider`
    /// (owner confirmation is the provider's) and builds the `hello`.
    /// Returns the `finish` frame to send.
    pub fn on_accept(
        self,
        frame: &[u8],
        log: &Membership,
        provider: &dyn KeyProvider,
        identity: &Identity,
        now_ms: u64,
    ) -> Result<(AwaitWelcome, Vec<u8>), ConnectError> {
        self.on_accept_unsigned(frame, log, identity, now_ms)?
            .sign(provider, now_ms)
    }

    /// [`Connecting::on_accept`] for a signer that answers later (signing
    /// as an effect: WebCrypto's promise, an owner-auth prompt): verifies
    /// `accept` and plans the carriage, then stops at `sig_c`. The caller
    /// signs [`PendingSignature::signing_input`] with the identity's key
    /// and calls [`PendingSignature::finish`] (within the 10 s handshake
    /// step).
    pub fn on_accept_unsigned(
        self,
        frame: &[u8],
        log: &Membership,
        identity: &Identity,
        now_ms: u64,
    ) -> Result<PendingSignature, ConnectError> {
        let host_trust_gen = self.state.init().host_trust_gen;
        let accepted = self.state.on_frame(frame, log, now_ms)?;
        let host_head = accepted.host_head().clone();
        let relation = accepted.relation();
        let carriage =
            Carriage::plan(log, host_head.head(), self.need_before).map_err(ConnectError::Carry)?;
        let input = accepted.signing_input(&identity.principal);
        Ok(PendingSignature {
            accepted,
            identity: identity.clone(),
            input,
            host_head,
            host_trust_gen,
            relation,
            carriage,
        })
    }
}

/// `accept` verified and the carriage planned; `sig_c` not made yet.
pub struct PendingSignature {
    accepted: Accepted,
    identity: Identity,
    input: SigningInput,
    host_head: HostHead,
    host_trust_gen: u64,
    relation: HeadRelation,
    carriage: Carriage,
}

impl PendingSignature {
    /// Exactly what the identity's key signs (`enc(["atem-ch1-client-sig-v1",
    /// th3])`; P-256 over SHA-256 of these bytes, Ed25519 over them).
    pub fn signing_input(&self) -> &SigningInput {
        &self.input
    }

    /// The key that must sign (the identity's).
    pub fn key(&self) -> &KeyId {
        &self.identity.key
    }

    /// What the `hello` will carry.
    pub fn carriage(&self) -> &Carriage {
        &self.carriage
    }

    /// Signs through `provider` and builds the `finish`.
    pub fn sign(
        self,
        provider: &dyn KeyProvider,
        now_ms: u64,
    ) -> Result<(AwaitWelcome, Vec<u8>), ConnectError> {
        let signed = self.accepted.sign(
            self.identity.principal.clone(),
            provider,
            &self.identity.key,
        )?;
        Self::hello(
            signed,
            self.identity,
            self.host_head,
            self.host_trust_gen,
            self.relation,
            self.carriage,
            now_ms,
        )
    }

    /// Builds the `finish` around a signature made elsewhere over
    /// [`PendingSignature::signing_input`]. `public` is the identity's
    /// public key: the signature (P-256 normalized to low S) must verify
    /// with it, else `ConnectError::Channel(Signing)` and nothing is sent.
    pub fn finish(
        self,
        public: &PublicKey,
        sig: &[u8],
        now_ms: u64,
    ) -> Result<(AwaitWelcome, Vec<u8>), ConnectError> {
        let signed = self
            .accepted
            .signed_with(self.identity.principal.clone(), public, sig)?;
        Self::hello(
            signed,
            self.identity,
            self.host_head,
            self.host_trust_gen,
            self.relation,
            self.carriage,
            now_ms,
        )
    }

    fn hello(
        signed: Signed,
        identity: Identity,
        host_head: HostHead,
        host_trust_gen: u64,
        relation: HeadRelation,
        carriage: Carriage,
        now_ms: u64,
    ) -> Result<(AwaitWelcome, Vec<u8>), ConnectError> {
        let id = new_id();
        let (channel, finish) =
            signed.finish_hello(&id, &carriage, identity.grant.as_ref(), now_ms)?;
        Ok((
            AwaitWelcome {
                channel,
                hello_id: id,
                principal: identity.principal,
                host_head,
                host_trust_gen,
                relation,
                carriage,
            },
            finish,
        ))
    }
}

impl std::fmt::Debug for PendingSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingSignature").finish_non_exhaustive()
    }
}

/// `finish` sent; the host's first record is the `welcome` or a refusal.
pub struct AwaitWelcome {
    channel: Channel,
    hello_id: String,
    principal: Principal,
    host_head: HostHead,
    /// The trust generation the `init` named and `sig_h` covered.
    host_trust_gen: u64,
    relation: HeadRelation,
    carriage: Carriage,
}

impl AwaitWelcome {
    /// What the `hello` carried.
    pub fn carriage(&self) -> &Carriage {
        &self.carriage
    }

    /// The `accept` head, verified with the host key (never adopted).
    pub fn host_head(&self) -> &HostHead {
        &self.host_head
    }

    /// Opens the first record: the `welcome` (checked, then the attachment)
    /// or the host's refusal (`ConnectError::Refused` with the next step).
    pub fn on_frame(
        mut self,
        frame: &[u8],
        log: &Membership,
        now_ms: u64,
    ) -> Result<Attached, ConnectError> {
        let plain = self.channel.open(frame, now_ms)?;
        let welcome = match Incoming::parse(&plain).map_err(ConnectError::Malformed)? {
            Incoming::Welcome(w) => *w,
            Incoming::Error(error) => {
                self.channel.close();
                let next = NextStep::for_refusal(&error);
                return Err(ConnectError::Refused { error, next });
            }
            _ => {
                self.channel.close();
                return Err(ConnectError::Malformed("the first record is not a welcome"));
            }
        };
        if let Err(why) = self.check(&welcome, log) {
            self.channel.close();
            return Err(ConnectError::BadWelcome(why));
        }
        let lifetime = welcome.authorization_ms_left.min(NATIVE_LIFETIME_MS);
        self.channel.limit_lifetime(now_ms + lifetime);
        let mut attached = Attached {
            host_work: HashMap::new(),
            host_enc_key: HashSet::new(),
            host_enc_key_new: HashMap::new(),
            unlock: HashMap::new(),
            creds: HashMap::new(),
            commands: HashMap::new(),
            keys: HashMap::new(),
            items: HashMap::new(),
            activity: false,
            schedules: false,
            channel: self.channel,
            attached_ms: now_ms,
            authorization_deadline: now_ms + lifetime,
            head: welcome.head,
            pending_recovery: welcome.pending_recovery.clone(),
            welcome,
            host_head: self.host_head,
            carriage: self.carriage,
            registry: RegistryClient::default(),
            chat: ChatClient::default(),
            leases: BTreeMap::new(),
            outstanding: HashMap::new(),
        };
        attached.registry.new_attachment();
        Ok(attached)
    }

    /// The welcome against what this client verified and sent.
    fn check(&self, welcome: &Welcome, log: &Membership) -> Result<(), &'static str> {
        if welcome.revision != REVISION {
            return Err("revision");
        }
        if welcome.re.as_deref() != Some(self.hello_id.as_str()) {
            return Err("re");
        }
        if welcome.channel_id != self.channel.channel_id() {
            return Err("channel_id");
        }
        if welcome.principal != self.principal.name()
            || welcome.client_kind != ClientKind::of(&self.principal)
        {
            return Err("principal");
        }
        if welcome.account_id != log.account_id() {
            return Err("account_id");
        }
        // The host's identity the transcript bound (th2): every `Target`
        // is built from these.
        if welcome.atem_device_id != self.host_head.host_id()
            || welcome.host_trust_gen != self.host_trust_gen
        {
            return Err("host");
        }
        // The head after the carriage never goes behind the signed accept,
        // and on the chain the client shares with the host it is the
        // client's own entry.
        let signed = self.host_head.head();
        if welcome.head.seq < signed.seq
            || (welcome.head.seq == signed.seq && welcome.head.hash != signed.hash)
        {
            return Err("head");
        }
        if self.relation != HeadRelation::Diverged
            && let Some(entry) = log.entry(welcome.head.seq)
            && entry.hash() != welcome.head.hash
        {
            return Err("head");
        }
        Ok(())
    }
}

impl std::fmt::Debug for AwaitWelcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwaitWelcome").finish_non_exhaustive()
    }
}

/// One thing that happened on an attachment.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// An r8 session message (receipts, `lease_changed`, `sessions`,
    /// approvals, …), after the machines below saw it.
    Session(SessionMessage),
    /// What the registry did with a `sessions`/`session_changed`/approval.
    Registry(RegistryOutcome),
    /// What a session's lease client did with a reply.
    Lease {
        session_id: String,
        outcome: ReplyOutcome,
    },
    /// terminal-v1 and chat-v1 messages.
    Family(FamilyMessage),
    /// A record the client must send now (a chat resync `open`).
    Outgoing(Vec<u8>),
    /// The host's head moved or a pending entry changed (`membership_head`):
    /// `fetch_to` when it is beyond the client's log (fetch and verify).
    MembershipHead {
        re: Option<String>,
        head: Head,
        pending_recovery: Vec<PendingRecovery>,
    },
    GrantRevoked {
        re: String,
    },
    Seen {
        re: String,
    },
    /// The host's lock state changed (`cred_changed`): it replaces the
    /// welcome's [`Welcome::cred`].
    CredChanged(Box<crate::session::creds::CredState>),
    /// A session `error` (r9 fields included). With no `re` and code
    /// `unauthorized` or `account_frozen` it is a fence: the attachment is
    /// over and the channel closed (reconnect to learn more).
    Error(SessionError),
    Fenced(SessionError),
}

#[derive(Debug, Clone)]
enum Outstanding {
    Lease(String),
}

/// An unlock op awaiting its answer (`unlock_get` its `unlock_pending`,
/// with the hint's plaintext its request must match; `unlock_answer` its
/// `unlock_result`), as sent.
#[derive(Debug, Clone)]
enum UnlockAsked {
    Get(crate::session::unlock::UnlockGet, crate::push::UnlockPlain),
    Answer(Box<crate::session::unlock::UnlockAnswer>),
}

/// A K delivery op awaiting its answer (`key_get` its `key_info`,
/// `key_put` its `key_put_result`), as sent.
#[derive(Debug, Clone)]
enum KeysAsked {
    Get(crate::session::keys::KeyGet),
    Put(Box<crate::session::keys::KeyPut>),
}

/// A welcomed attachment: the channel, the `welcome`, and r8's machines.
pub struct Attached {
    host_work: HashMap<String, crate::session::host_work::Request>,
    /// `host_enc_key_get` requests awaiting their answers, by `id`.
    host_enc_key: HashSet<String>,
    /// `host_enc_key_new` requests awaiting their answers: the request's
    /// `id` and its `request_id`.
    host_enc_key_new: HashMap<String, String>,
    /// `unlock_get` and `unlock_answer` requests awaiting their answers, by
    /// `id`.
    unlock: HashMap<String, UnlockAsked>,
    /// `key_get` and `key_put` requests awaiting their answers, by `id`.
    keys: HashMap<String, KeysAsked>,
    /// The `host.creds` requests awaiting their answers, by `id`.
    creds: HashMap<String, CredsRequest>,
    /// The `host.commands` requests awaiting their answers, by `id`.
    commands: HashMap<String, CommandsRequest>,
    /// The requests of [`crate::session::items::Request`] awaiting their
    /// answers, by `id` (designs/messages-and-tasks.md §4.2, §9, §12).
    items: HashMap<String, crate::session::items::Request>,
    /// An `activity_list` was answered on this attachment: the host may
    /// send `activity_changed`.
    activity: bool,
    /// A `schedule_list` was answered on this attachment: the host may send
    /// `schedule_changed`.
    schedules: bool,
    channel: Channel,
    welcome: Welcome,
    host_head: HostHead,
    carriage: Carriage,
    head: Head,
    pending_recovery: Vec<PendingRecovery>,
    /// When the welcome came.
    attached_ms: u64,
    authorization_deadline: u64,
    registry: RegistryClient,
    chat: ChatClient,
    leases: BTreeMap<String, LeaseClient>,
    outstanding: HashMap<String, Outstanding>,
}

impl Attached {
    pub fn welcome(&self) -> &Welcome {
        &self.welcome
    }

    pub fn channel_id(&self) -> &str {
        self.channel.channel_id()
    }

    /// The host's head as last told (welcome, then `membership_head`).
    pub fn head(&self) -> Head {
        self.head
    }

    /// The `accept` head.
    pub fn host_head(&self) -> &HostHead {
        &self.host_head
    }

    /// What the hello carried.
    pub fn carriage(&self) -> &Carriage {
        &self.carriage
    }

    /// What is pending on the host (show it: "Recovery of <device> pending,
    /// takes effect <time>: approve or cancel").
    pub fn pending_recovery(&self) -> &[PendingRecovery] {
        &self.pending_recovery
    }

    /// The host's head when it is beyond `log` (or on another branch): the
    /// client fetches the suffix from the relay and verifies it, never
    /// adopting the head itself.
    pub fn fetch_to(&self, log: &Membership) -> Option<Head> {
        match HeadRelation::of(log, self.head) {
            HeadRelation::HostAhead | HeadRelation::Diverged => Some(self.head),
            HeadRelation::Same | HeadRelation::HostBehind => None,
        }
    }

    pub fn registry(&self) -> &RegistryClient {
        &self.registry
    }

    pub fn chat(&self) -> &ChatClient {
        &self.chat
    }

    pub fn chat_mut(&mut self) -> &mut ChatClient {
        &mut self.chat
    }

    /// The lease client of a session (after an `acquire` or a Send).
    pub fn lease(&self, session_id: &str) -> Option<&LeaseClient> {
        self.leases.get(session_id)
    }

    pub fn is_closed(&self) -> bool {
        self.channel.is_closed()
    }

    /// Closes the channel (keys wiped).
    pub fn close(&mut self) {
        self.channel.close();
    }

    /// The session's target, from the welcome and the registry.
    pub fn target(&self, session_id: &str) -> Option<Target> {
        let d = self.registry.session(session_id)?;
        Some(self.target_at(session_id, &d.process_gen))
    }

    fn target_at(&self, session_id: &str, process_gen: &str) -> Target {
        Target {
            account_id: self.welcome.account_id.clone(),
            atem_device_id: self.welcome.atem_device_id.clone(),
            host_trust_gen: self.welcome.host_trust_gen,
            session_id: session_id.into(),
            process_gen: process_gen.into(),
        }
    }

    /// A read binding, or a mutation binding when this attachment holds
    /// the session's lease.
    pub fn binding(&self, session_id: &str, now_ms: u64) -> Option<Binding> {
        let lease_epoch = self
            .leases
            .get(session_id)
            .filter(|l| l.controls(now_ms))
            .and_then(LeaseClient::lease_epoch);
        Some(Binding {
            target: self.target(session_id)?,
            attachment_gen: self.welcome.attachment_gen.clone(),
            lease_epoch,
        })
    }

    fn read_binding(&self, session_id: &str) -> Result<Binding, ConnectError> {
        Ok(Binding {
            target: self
                .target(session_id)
                .ok_or(ConnectError::Request("unknown session"))?,
            attachment_gen: self.welcome.attachment_gen.clone(),
            lease_epoch: None,
        })
    }

    fn seal(&mut self, message: &Value, now_ms: u64) -> Result<Vec<u8>, ConnectError> {
        Ok(self.channel.seal(message.to_string().as_bytes(), now_ms)?)
    }

    /// Test-only (feature `test-vectors`, never in the bindings): `message`
    /// sealed as it is, with none of [`Attached::send`]'s checks and no
    /// request tracked, so a host's tests can send what a conforming client
    /// refuses to (a service's or a browser's `host_enc_key_get`).
    #[cfg(feature = "test-vectors")]
    pub fn seal_unchecked(
        &mut self,
        message: &Value,
        now_ms: u64,
    ) -> Result<Vec<u8>, ConnectError> {
        self.seal(message, now_ms)
    }

    fn seal_op(&mut self, id: &str, op: Op, now_ms: u64) -> Result<Vec<u8>, ConnectError> {
        let env = Envelope::Session(SessionMessage {
            id: id.into(),
            re: None,
            op,
        });
        self.seal(&wire::to_value(&env), now_ms)
    }

    /// Any session-family message the app built (terminal-v1, chat-v1). Host
    /// work ops, `host_enc_key_get`, `host_enc_key_new`,
    /// `unlock_get` and `unlock_answer`, `key_get` and `key_put`, the
    /// `host.creds` and `host.commands` requests, and the requests of
    /// [`crate::session::items::Request`] (`message_publish` among them,
    /// which has no method of its own), are checked first, as their own
    /// methods check them: against the features the host advertised, with
    /// their request tracked until the host answers. So is a prompt that is a
    /// `!` command, in session-v1 or chat-v1 ([`Self::submit_prompt`]).
    pub fn send(&mut self, message: &Value, now_ms: u64) -> Result<Vec<u8>, ConnectError> {
        let data = &message["data"];
        if message["type"] == "session" && data["op"] == "unlock_get" {
            // Its answer is checked against the hint: only through the
            // method, which takes the hint's plaintext.
            return Err(ConnectError::Request(
                "an unlock_get needs its hint: use send_unlock_get",
            ));
        }
        if message["type"] == "session" && data["op"] == "unlock_answer" {
            return self.send_unlock_message(message, None, now_ms);
        }
        if message["type"] == "session"
            && matches!(data["op"].as_str(), Some("key_get" | "key_put"))
        {
            return self.send_keys_message(message, now_ms);
        }
        if message["type"] == "session"
            && matches!(
                data["op"].as_str(),
                Some("cred_requests" | "cred_answer" | "host_lock" | "unlock_begin")
            )
        {
            return self.send_creds_message(message, now_ms);
        }
        if message["type"] == "session" && data["op"].as_str().is_some_and(CommandsRequest::is_op) {
            return self.send_commands_message(message, now_ms);
        }
        if message["type"] == "session" && data["op"] == "host_enc_key_get" {
            return self.send_host_enc_key_get_message(message, now_ms);
        }
        if message["type"] == "session" && data["op"] == "host_enc_key_new" {
            return self.send_host_enc_key_new_message(message, now_ms);
        }
        if message["type"] == "session"
            && data["op"]
                .as_str()
                .is_some_and(crate::session::items::Request::is_op)
        {
            let request = crate::session::items::Request::from_data(data)
                .map_err(|_| ConnectError::Request("invalid_request"))?;
            return self.send_item_request(request, now_ms);
        }
        if message["type"] == "session"
            && data["op"] == "submit"
            && data["kind"] == "model"
            && !self.lists_session_model()
        {
            return Err(ConnectError::Request("host feature not available"));
        }
        // A prompt that is a `!` command, which chat-v1's submit has no place
        // to sign.
        if data["op"] == "submit" {
            fn text(v: &Value) -> &str {
                v.as_str().unwrap_or_default()
            }
            let target = &data["binding"]["target"];
            let target = (text(&target["session_id"]), text(&target["process_gen"]));
            if message["type"] == "session" && data["kind"] == "prompt" {
                let deliver = data.get("deliver").is_some();
                let request_id = text(&data["request_id"]);
                self.check_chat_command(request_id, target, &data["payload"], deliver)?;
            }
            if message["type"] == "agentChat" {
                let payload = json!({ "text": data["text"] });
                self.check_chat_command("", target, &payload, false)?;
            }
        }
        // A prompt's `deliver: "X"` only to a host listing `chat.X` (an
        // older host would read it as a plain prompt; a mode this core
        // doesn't know is never listed).
        if message["type"] == "session"
            && data["op"] == "submit"
            && let Some(mode) = data.get("deliver").and_then(Value::as_str)
            && !self.lists(&format!("chat.{mode}"))
        {
            return Err(ConnectError::Request("host feature not available"));
        }
        if message["type"] == "session"
            && matches!(
                data["op"].as_str(),
                Some(
                    "host_profiles"
                        | "host_launch"
                        | "host_launch_query"
                        | "host_agent_options"
                        | "host_launch_report"
                        | "host_launch_sign_in"
                        | "workspace_list"
                        | "workspace_browse"
                        | "workspace_delete"
                        | "work_enqueue"
                        | "reply_query"
                        | "attachment_put"
                )
            )
        {
            let request = crate::session::host_work::Request::from_data(data)
                .map_err(ConnectError::Request)?;
            let w = &self.welcome;
            if request.host().account_id != w.account_id
                || request.host().atem_device_id != w.atem_device_id
                || request.host().host_trust_gen != w.host_trust_gen
            {
                return Err(ConnectError::Request("stale host target"));
            }
            // Its feature listed; a launch with `auth` or `model` also
            // needs `host.agent_options` (`launch_options_allowed`).
            if !request.available_in(&w.features) {
                return Err(ConnectError::Request("host feature not available"));
            }
            if self.id_pending(request.id()) {
                return Err(ConnectError::Request("duplicate host work message id"));
            }
            if self.host_work.len() >= 64 {
                return Err(ConnectError::Request("too many host work requests"));
            }
            let frame = self.seal(message, now_ms)?;
            self.host_work.insert(request.id().to_owned(), request);
            return Ok(frame);
        }
        self.seal(message, now_ms)
    }

    /// Whether `id` names a request still waiting for its answer, in any of
    /// the request maps (host work, `host_enc_key_get`,
    /// `host_enc_key_new`, the unlock, key, `host.creds` and `host.commands`
    /// ops): one id is one pending request, so an `error{re}` can only ever name one.
    fn id_pending(&self, id: &str) -> bool {
        self.host_work.contains_key(id)
            || self.host_enc_key.contains(id)
            || self.host_enc_key_new.contains_key(id)
            || self.unlock.contains_key(id)
            || self.keys.contains_key(id)
            || self.creds.contains_key(id)
            || self.commands.contains_key(id)
            || self.items.contains_key(id)
    }

    /// `list`: the registry snapshot (and subscribes to changes).
    pub fn list(&mut self, now_ms: u64) -> Result<(String, Vec<u8>), ConnectError> {
        let id = new_id();
        self.registry.note_list_sent();
        let frame = self.seal_op(&id, Op::List {}, now_ms)?;
        Ok((id, frame))
    }

    fn lease_client(&mut self, session_id: &str) -> Result<&mut LeaseClient, ConnectError> {
        let target = self
            .target(session_id)
            .ok_or(ConnectError::Request("unknown session"))?;
        let attachment_gen = self.welcome.attachment_gen.clone();
        let deadline = self.authorization_deadline;
        Ok(self.leases.entry(session_id.into()).or_insert_with(|| {
            let mut l = LeaseClient::new(target, attachment_gen);
            l.set_authorization_deadline(Some(deadline));
            l
        }))
    }

    fn note_lease(
        &mut self,
        session_id: &str,
        id: &str,
        kind: LeaseRequest,
        now_ms: u64,
    ) -> Result<(), ConnectError> {
        self.lease_client(session_id)?
            .sent(id, kind, now_ms)
            .map_err(|e| {
                ConnectError::Request(match e {
                    RequestRefused::NotControlling => "no lease",
                    RequestRefused::DuplicateId => "duplicate id",
                    RequestRefused::TooManyInFlight => "too many requests in flight",
                })
            })?;
        self.outstanding
            .insert(id.into(), Outstanding::Lease(session_id.into()));
        Ok(())
    }

    /// `acquire` (with `takeover` for a confirmed takeover).
    pub fn acquire(
        &mut self,
        session_id: &str,
        takeover: bool,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let id = new_id();
        let binding = self.read_binding(session_id)?;
        self.note_lease(session_id, &id, LeaseRequest::Acquire, now_ms)?;
        let frame = self.seal_op(&id, Op::Acquire { binding, takeover }, now_ms)?;
        Ok((id, frame))
    }

    /// `renew` (every 5 s while controlling).
    pub fn renew(
        &mut self,
        session_id: &str,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let id = new_id();
        let binding = self
            .binding(session_id, now_ms)
            .filter(|b| b.lease_epoch.is_some())
            .ok_or(ConnectError::Request("no lease"))?;
        self.note_lease(session_id, &id, LeaseRequest::Renew, now_ms)?;
        let frame = self.seal_op(&id, Op::Renew { binding }, now_ms)?;
        Ok((id, frame))
    }

    /// `release`.
    pub fn release(
        &mut self,
        session_id: &str,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let id = new_id();
        let binding = self
            .binding(session_id, now_ms)
            .filter(|b| b.lease_epoch.is_some())
            .ok_or(ConnectError::Request("no lease"))?;
        self.note_lease(session_id, &id, LeaseRequest::Release, now_ms)?;
        let frame = self.seal_op(&id, Op::Release { binding }, now_ms)?;
        Ok((id, frame))
    }

    /// A prompt: under the held lease, or with `acquire` (r8 §F: the
    /// acceptance and the grant are one step; the admitting receipt carries
    /// the lease). With `deliver` it carries that mode, only to a host whose
    /// welcome lists its feature (`chat.<mode>`): `Deliver::Queue`
    /// (`chat.queue`) is today's prompt to a ready agent, is written to a
    /// working one's input and completes once written (`delivered while
    /// busy`, no `result`), and is kept, its receipt `accepted`, while the
    /// agent can't take it. `files` are the ids of uploaded files
    /// ([`Self::send_file_open`]), usually none; beside them `text` may be
    /// empty.
    ///
    /// A text that is a `!` command ([`crate::commands::is_chat_command`]) is
    /// refused here from one of the owner's devices, which confirms and signs it
    /// ([`Self::chat_command_request`], [`Self::submit_chat_command`]), and from
    /// a service or a browser grant without all of
    /// [`crate::principal::COMMAND_OPS`]. [`Self::submit`] and [`Self::send`]
    /// refuse it too, unless it carries the statement that says it.
    pub fn submit_prompt(
        &mut self,
        session_id: &str,
        request_id: &str,
        text: &str,
        files: &[String],
        deliver: Option<Deliver>,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        if deliver.is_some_and(|d| !self.lists(d.feature())) {
            return Err(ConnectError::Request("host feature not available"));
        }
        let mut payload = json!({ "text": text });
        if !files.is_empty() {
            if !check_file_ids(files) {
                return Err(ConnectError::Request("invalid files"));
            }
            payload[wire::FILES_FIELD] = json!(files);
        }
        self.submit_payload(session_id, request_id, payload, deliver, now_ms)
    }

    /// A `!` command, which the agent runs: the signed statement of
    /// [`Self::chat_command_request`], sent as the prompt it says. Its
    /// `request_id` is the statement's `run_id`. Under the held lease, or with
    /// `acquire`, as [`Self::submit_prompt`]. A refused one is used up: build a
    /// new statement and ask the person again.
    pub fn submit_chat_command(
        &mut self,
        signed: &SignedStatement,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        if !commands_allowed(&self.welcome.features) {
            return Err(ConnectError::Request("host feature not available"));
        }
        let command = Command::parse(&signed.statement).map_err(ConnectError::Request)?;
        let CommandKind::Chat(chat) = &command.kind else {
            return Err(ConnectError::Request("the statement's kind isn't chat"));
        };
        let target = self
            .target(&chat.session_id)
            .ok_or(ConnectError::Request("unknown session"))?;
        if target.process_gen != chat.process_gen {
            return Err(ConnectError::Request(
                "the session's process is another one",
            ));
        }
        let payload = json!({
            "text": chat.text,
            wire::COMMAND_FIELD: {
                "statement": STANDARD.encode(&signed.statement),
                "signature": STANDARD.encode(&signed.signature),
            },
        });
        self.submit_payload(&chat.session_id, &command.run_id, payload, None, now_ms)
    }

    /// A `prompt` submit: under the held lease, or with `acquire`.
    fn submit_payload(
        &mut self,
        session_id: &str,
        request_id: &str,
        payload: Value,
        deliver: Option<Deliver>,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let id = new_id();
        let held = self
            .binding(session_id, now_ms)
            .ok_or(ConnectError::Request("unknown session"))?;
        let target = (&*held.target.session_id, &*held.target.process_gen);
        self.check_chat_command(request_id, target, &payload, deliver.is_some())?;
        let acquire = held.lease_epoch.is_none();
        if acquire {
            self.note_lease(session_id, &id, LeaseRequest::Send, now_ms)?;
        }
        let op = Op::Submit {
            binding: held,
            request_id: request_id.into(),
            kind: ReceiptKind::Prompt,
            payload,
            acquire: acquire.then_some(true),
            takeover: None,
            expected_controller: None,
            deliver: deliver.map(|d| d.as_str().to_string()),
        };
        let frame = self.seal_op(&id, op, now_ms)?;
        Ok((id, frame))
    }

    /// A prompt that is a `!` command, or that carries a `command`, before it
    /// goes out: refused as the host would, so that none leaves a device
    /// without the statement of this connection that says it, whichever call
    /// the app uses. `target` is the session and its process. The signature
    /// itself is the host's to check.
    fn check_chat_command(
        &self,
        request_id: &str,
        (session_id, process_gen): (&str, &str),
        payload: &Value,
        deliver: bool,
    ) -> Result<(), ConnectError> {
        let text = payload["text"].as_str().unwrap_or_default();
        let carried = payload.get(wire::COMMAND_FIELD).is_some();
        if !carried && !is_chat_command(text) {
            return Ok(());
        }
        let unfit = ConnectError::Request(Refusal::SignatureDoesntFit.detail());
        let w = &self.welcome;
        if w.client_kind != ClientKind::Native {
            return match &w.scope {
                Some(scope) if scope.may_command() && carried => Err(unfit),
                Some(scope) if scope.may_command() => Ok(()),
                _ => Err(ConnectError::Request(CHAT_NEEDS_ALL_FIVE)),
            };
        }
        let signed = read_chat_command(payload, deliver, true)
            .and_then(|signed| signed.ok_or(CHAT_NEEDS_CONFIRMATION))
            .map_err(ConnectError::Request)?;
        if !commands_allowed(&w.features) {
            return Err(ConnectError::Request("host feature not available"));
        }
        let command = Command::parse(&signed.statement).map_err(ConnectError::Request)?;
        let submit = ChatSubmit {
            request_id,
            session_id,
            process_gen,
            text,
        };
        let here = w.principal.strip_prefix("member:") == Some(&*command.signer)
            && command.account == w.account_id
            && command.host_id == w.atem_device_id
            && command.channel_id == w.channel_id;
        match here && command.says(&submit) {
            true => Ok(()),
            false => Err(unfit),
        }
    }

    /// `file_open`: starts `file`'s upload for a prompt of this session, or
    /// finds the one there is (after a new channel, or 20 s without an
    /// answer). The host answers `file_state`: go on from its `received`.
    pub fn send_file_open(
        &mut self,
        session_id: &str,
        file: &ChatFile,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        file.check()
            .map_err(|_| ConnectError::Request("invalid file"))?;
        let binding = self.read_binding(session_id)?;
        let file = file.clone();
        self.send_file(Op::FileOpen { binding, file }, now_ms)
    }

    /// `file_put`: the file's next piece (1 to [`files::PIECE_BYTES`]
    /// bytes) from `offset`. At most 4 may wait for their `file_state`.
    ///
    /// [`files::PIECE_BYTES`]: crate::session::files::PIECE_BYTES
    pub fn send_file_put(
        &mut self,
        session_id: &str,
        file_id: &str,
        offset: u64,
        piece: &[u8],
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        if !(1..=PIECE_BYTES).contains(&piece.len()) {
            return Err(ConnectError::Request("invalid piece"));
        }
        let op = Op::FilePut {
            binding: self.read_binding(session_id)?,
            file_id: file_id.into(),
            offset,
            data: STANDARD.encode(piece),
        };
        self.send_file(op, now_ms)
    }

    /// `file_drop`: removes a file no prompt named.
    pub fn send_file_drop(
        &mut self,
        session_id: &str,
        file_id: &str,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let op = Op::FileDrop {
            binding: self.read_binding(session_id)?,
            file_id: file_id.into(),
        };
        self.send_file(op, now_ms)
    }

    /// `file_get`: the piece of a message's file that starts at `offset`,
    /// for an own device. The host answers `file_data`. At most 2 may wait
    /// for theirs; `busy`: ask again once those before it have come. The
    /// whole file has the `digest` of the message's `files`, or it is
    /// dropped.
    pub fn send_file_get(
        &mut self,
        session_id: &str,
        file_id: &str,
        offset: u64,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let op = Op::FileGet {
            binding: self.read_binding(session_id)?,
            file_id: file_id.into(),
            offset,
        };
        self.send_file(op, now_ms)
    }

    fn send_file(&mut self, op: Op, now_ms: u64) -> Result<(String, Vec<u8>), ConnectError> {
        let id = new_id();
        let frame = self.seal_op(&id, op, now_ms)?;
        Ok((id, frame))
    }

    /// A model switch (`session.model`, designs/agent-auth.md §5): under the
    /// held lease, like a prompt, only to a host listing the feature. The
    /// host takes only a name in the session's `models`.
    pub fn submit_model(
        &mut self,
        session_id: &str,
        request_id: &str,
        model: &str,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        if !crate::session::agent_options::is_model_name(model) {
            return Err(ConnectError::Request("invalid model name"));
        }
        self.submit(
            session_id,
            ReceiptKind::Model,
            request_id,
            json!({ "model": model }),
            now_ms,
        )
    }

    fn lists_session_model(&self) -> bool {
        self.lists(crate::session::revision::SESSION_MODEL)
    }

    /// The host's welcome lists `feature`.
    fn lists(&self, feature: &str) -> bool {
        self.welcome.features.iter().any(|f| f == feature)
    }

    /// Another submission (`interrupt`, `stop`, `model` with the lease;
    /// `approval`, `approval_rule_revoke` lease-free): the binding is a
    /// mutation one when the lease is held, else a read one. `model` only
    /// to a host listing `session.model`. An approval's answer is checked
    /// against its card (`ApprovalRequest::check`) while the registry holds
    /// it; without the card the host says what became of it.
    pub fn submit(
        &mut self,
        session_id: &str,
        kind: ReceiptKind,
        request_id: &str,
        payload: Value,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        if kind == ReceiptKind::Model && !self.lists_session_model() {
            return Err(ConnectError::Request("host feature not available"));
        }
        if kind == ReceiptKind::Approval {
            let answer = ApprovalAnswer::parse(&payload)
                .map_err(|_| ConnectError::Request("invalid approval answer"))?;
            if let Some(card) = self.registry.pending_approval(&answer.approval_id) {
                card.check(&answer).map_err(ConnectError::Request)?;
            }
        }
        let id = new_id();
        let binding = self
            .binding(session_id, now_ms)
            .ok_or(ConnectError::Request("unknown session"))?;
        if kind == ReceiptKind::Prompt {
            let target = (&*binding.target.session_id, &*binding.target.process_gen);
            self.check_chat_command(request_id, target, &payload, false)?;
        }
        let op = Op::Submit {
            binding,
            request_id: request_id.into(),
            kind,
            payload,
            acquire: None,
            takeover: None,
            expected_controller: None,
            deliver: None,
        };
        let frame = self.seal_op(&id, op, now_ms)?;
        Ok((id, frame))
    }

    /// `receipt_query`. `process_gen` is the one the requests were sent to
    /// (the app keeps it with its copy of a message): used only when the
    /// session is no longer in the list, since the host still answers a
    /// sender about its own requests then (session-v1 §6). Without it such a
    /// session is refused as unknown.
    pub fn receipt_query(
        &mut self,
        session_id: &str,
        request_ids: &[String],
        now_ms: u64,
        process_gen: Option<&str>,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let id = new_id();
        let target = self
            .target(session_id)
            .or_else(|| process_gen.map(|p| self.target_at(session_id, p)))
            .ok_or(ConnectError::Request("unknown session"))?;
        let binding = Binding {
            target,
            attachment_gen: self.welcome.attachment_gen.clone(),
            lease_epoch: None,
        };
        let op = Op::ReceiptQuery {
            binding,
            request_ids: request_ids.to_vec(),
        };
        let frame = self.seal_op(&id, op, now_ms)?;
        Ok((id, frame))
    }

    /// `approval_seen` (§R9.9). The app calls it only when the card was
    /// rendered in a focused foreground window and the user was active in
    /// the last 60 s; never from a background delivery or a notification.
    pub fn approval_seen(
        &mut self,
        session_id: &str,
        approval_id: &str,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let id = new_id();
        let binding =
            serde_json::to_value(self.read_binding(session_id)?).expect("a binding serializes");
        let message = crate::session::r9::approval_seen(&id, &binding, approval_id);
        let frame = self.seal(&message, now_ms)?;
        Ok((id, frame))
    }

    /// `revoke_grant` (the issuer, or a native member with `control`).
    pub fn revoke_grant(
        &mut self,
        grant_id: &str,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let id = new_id();
        let frame = self.seal(&crate::session::r9::revoke_grant(&id, grant_id), now_ms)?;
        Ok((id, frame))
    }

    /// `membership{entries}`: entries carried on the open channel (a
    /// manager's new entry, a veto) — the host answers `membership_head`.
    pub fn send_membership(
        &mut self,
        entries: &[SignedObject],
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let id = new_id();
        let frame = self.seal(&crate::session::r9::membership_op(&id, entries), now_ms)?;
        Ok((id, frame))
    }

    /// `host_enc_key_get`: a native manager asks the host for the encryption
    /// key it vouches for, to draft the `host_enc_key` entry
    /// ([`crate::session::r9::host_enc_key_get`]). Only to a host that
    /// advertised `host.senders` or `host.native_mail`, either of which
    /// brings the key (designs/offline-tasks.md §3.1; "host feature not
    /// available" otherwise: nothing is sealed). The answer, a
    /// `host_enc_key` of this channel's host at its trust generation,
    /// arrives as a `session` [`Event::Family`] message (read it with
    /// [`crate::session::r9::HostEncKey::from_data`]).
    pub fn send_host_enc_key_get(
        &mut self,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let id = new_id();
        let frame = self.send(&crate::session::r9::host_enc_key_get(&id), now_ms)?;
        Ok((id, frame))
    }

    /// A `host_enc_key_get` message, however it was built: read as the host
    /// reads it, sent only to a host that advertised `host.senders` or
    /// `host.native_mail` and tracked until its answer comes
    /// ([`Attached::on_frame`] takes no answer nobody asked for).
    fn send_host_enc_key_get_message(
        &mut self,
        message: &Value,
        now_ms: u64,
    ) -> Result<Vec<u8>, ConnectError> {
        if !crate::session::r9::host_enc_key_allowed(&self.welcome.features) {
            return Err(ConnectError::Request("host feature not available"));
        }
        let request = crate::session::r9::HostEncKeyGet::decode(message.to_string().as_bytes())
            .map_err(ConnectError::Request)?;
        if self.id_pending(&request.id) {
            return Err(ConnectError::Request("duplicate host enc key id"));
        }
        if self.host_enc_key.len() + self.host_enc_key_new.len() >= 64 {
            return Err(ConnectError::Request("too many host enc key requests"));
        }
        let frame = self.seal(message, now_ms)?;
        self.host_enc_key.insert(request.id);
        Ok(frame)
    }

    /// `host_enc_key_new`: a native manager asks the host for a new, pending
    /// encryption key, to draft a `host_enc_key` entry that rotates the
    /// current one ([`crate::session::r9::host_enc_key_new`]; agreed with
    /// Astation on 2026-11-23, #120 comment 7089435308). `request_id` (a
    /// UUID v4) is the change's: keep it for a retry after a lost answer,
    /// which gets the same pending key, as does any other manager's request
    /// while that key is pending. Only to a host that advertised
    /// `host.senders` or `host.native_mail` ("host feature not available"
    /// otherwise: nothing is sealed). The answer, a `host_enc_key` echoing
    /// this request's `id` and `request_id` with `state: "pending"`, of
    /// this channel's host at its
    /// trust generation, arrives as a `session` [`Event::Family`] message
    /// (read it with [`crate::session::r9::HostEncKey::from_data`]). Verify
    /// its `enc_sig` against the manager's own log, and run `check_change`
    /// and `check_change_advisories`, before asking the owner.
    pub fn send_host_enc_key_new(
        &mut self,
        request_id: &str,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let id = new_id();
        let frame = self.send(
            &crate::session::r9::host_enc_key_new(&id, request_id),
            now_ms,
        )?;
        Ok((id, frame))
    }

    /// A `host_enc_key_new` message, however it was built: read as the host
    /// reads it, sent only to a host that advertised `host.senders` or
    /// `host.native_mail` and tracked (its `id` and `request_id`) until its
    /// answer comes.
    fn send_host_enc_key_new_message(
        &mut self,
        message: &Value,
        now_ms: u64,
    ) -> Result<Vec<u8>, ConnectError> {
        if !crate::session::r9::host_enc_key_allowed(&self.welcome.features) {
            return Err(ConnectError::Request("host feature not available"));
        }
        let request = crate::session::r9::HostEncKeyNew::decode(message.to_string().as_bytes())
            .map_err(ConnectError::Request)?;
        if self.id_pending(&request.id) {
            return Err(ConnectError::Request("duplicate host enc key id"));
        }
        if self.host_enc_key.len() + self.host_enc_key_new.len() >= 64 {
            return Err(ConnectError::Request("too many host enc key requests"));
        }
        let frame = self.seal(message, now_ms)?;
        self.host_enc_key_new.insert(request.id, request.request_id);
        Ok(frame)
    }

    /// `unlock_get`: a custodian fetches the request of the unlock its
    /// `unlock_requested` hint named ([`crate::session::unlock::unlock_get`];
    /// e2e-encryption.md "Unlock custody (#234)"), with what it opened from
    /// that hint (`hinted`, [`crate::push::UnlockHint::open`]). Only to a host
    /// that advertised `host.unlock` ("host feature not available"
    /// otherwise: nothing is sealed). The answer, an `unlock_pending`
    /// echoing this request's `id` and `unlock_id`, arrives as a `session`
    /// [`Event::Family`] message (read it with
    /// [`crate::session::unlock::UnlockPending::from_data`]) only when its
    /// request's SHA-256 is the hint's `request_hash`: the core checks it
    /// here, so no app has to ([`crate::session::unlock::UnlockPending::matches`]);
    /// one that isn't is a malformed host message ("not the hinted
    /// request"), and the app shows the owner nothing. So is one whose request
    /// doesn't read or names another host than the channel's. A hand-built
    /// `unlock_get` through [`Attached::send`] is refused: it has no hint.
    pub fn send_unlock_get(
        &mut self,
        unlock_id: &str,
        hinted: &crate::push::UnlockPlain,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let id = new_id();
        let message = crate::session::unlock::unlock_get(&id, unlock_id);
        let frame = self.send_unlock_message(&message, Some(hinted), now_ms)?;
        Ok((id, frame))
    }

    /// `unlock_answer`: a custodian's grant or denial of the unlock
    /// `unlock_id` ([`crate::session::unlock::unlock_answer`]). Only to a
    /// host that advertised `host.unlock`. The answer, an `unlock_result`
    /// echoing this request's `id` and `unlock_id`, arrives as a `session`
    /// [`Event::Family`] message (read it with
    /// [`crate::session::unlock::UnlockResult::from_data`]). After a lost
    /// result, send the same answer again (a fresh `id`): the host gives it
    /// the outcome its first copy got.
    pub fn send_unlock_answer(
        &mut self,
        unlock_id: &str,
        body: &crate::session::unlock::AnswerBody,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let id = new_id();
        let frame = self.send(
            &crate::session::unlock::unlock_answer(&id, unlock_id, body),
            now_ms,
        )?;
        Ok((id, frame))
    }

    /// An `unlock_get` (with its hint's plaintext) or `unlock_answer`
    /// message, however it was built: read as the host reads it, sent only
    /// to a host that advertised `host.unlock` and tracked until its answer
    /// comes ([`Attached::on_frame`] takes no answer nobody asked for). At
    /// most 64 wait at once.
    fn send_unlock_message(
        &mut self,
        message: &Value,
        hinted: Option<&crate::push::UnlockPlain>,
        now_ms: u64,
    ) -> Result<Vec<u8>, ConnectError> {
        use crate::session::unlock::{UnlockAnswer, UnlockGet, unlock_allowed};
        if !unlock_allowed(&self.welcome.features) {
            return Err(ConnectError::Request("host feature not available"));
        }
        let plain = message.to_string();
        let (id, asked) = if message["data"]["op"] == "unlock_get" {
            let get = UnlockGet::decode(plain.as_bytes()).map_err(ConnectError::Request)?;
            let hinted = hinted.ok_or(ConnectError::Request(
                "an unlock_get needs its hint: use send_unlock_get",
            ))?;
            (get.id.clone(), UnlockAsked::Get(get, hinted.clone()))
        } else {
            let answer = UnlockAnswer::decode(plain.as_bytes()).map_err(ConnectError::Request)?;
            (answer.id.clone(), UnlockAsked::Answer(Box::new(answer)))
        };
        if self.id_pending(&id) {
            return Err(ConnectError::Request("duplicate unlock id"));
        }
        if self.unlock.len() >= 64 {
            return Err(ConnectError::Request("too many unlock requests"));
        }
        let frame = self.seal(message, now_ms)?;
        self.unlock.insert(id, asked);
        Ok(frame)
    }

    /// `key_get`: a custodian asks what the host holds and needs
    /// ([`crate::session::keys::key_get`]; e2e-encryption.md "K rotation v2
    /// (#234)"), told by its `key_needed` hint. Only to a host that
    /// advertised `host.keys` ("host feature not available" otherwise:
    /// nothing is sealed). The answer, a `key_info` echoing this request's
    /// `id` and naming the welcome's `atem_device_id` (one naming another
    /// device is a malformed host message), arrives as a `session`
    /// [`Event::Family`] message (read it with
    /// [`crate::session::keys::KeyInfo::from_data`]).
    pub fn send_key_get(&mut self, now_ms: u64) -> Result<(String, Vec<u8>), ConnectError> {
        let id = new_id();
        let frame = self.send_keys_message(&crate::session::keys::key_get(&id), now_ms)?;
        Ok((id, frame))
    }

    /// `key_put`: a custodian's state and grants for the host
    /// ([`crate::session::keys::key_put`]), at least one item, at most 8
    /// grants. Only to a host that advertised `host.keys`. The answer, a
    /// `key_put_result` echoing this request's `id` with one result per item,
    /// arrives as a `session` [`Event::Family`] message (read it with
    /// [`crate::session::keys::KeyPutResult::from_data`]). After a lost
    /// result, send the same items again (a fresh `id`): the host judges
    /// them again and answers `duplicate` for what applied.
    pub fn send_key_put(
        &mut self,
        state: Option<&crate::account_key::SignedStatement>,
        grants: &[crate::account_key::KGrantWire],
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let id = new_id();
        let frame =
            self.send_keys_message(&crate::session::keys::key_put(&id, state, grants), now_ms)?;
        Ok((id, frame))
    }

    /// A `key_get` or `key_put` message, however it was built: read as the
    /// host reads it, sent only to a host that advertised `host.keys` and
    /// tracked until its answer comes ([`Attached::on_frame`] takes no
    /// answer nobody asked for). At most 64 wait at once.
    fn send_keys_message(&mut self, message: &Value, now_ms: u64) -> Result<Vec<u8>, ConnectError> {
        use crate::session::keys::{KeyGet, KeyPut, keys_allowed};
        if !keys_allowed(&self.welcome.features) {
            return Err(ConnectError::Request("host feature not available"));
        }
        let plain = message.to_string();
        let (id, asked) = if message["data"]["op"] == "key_get" {
            let get = KeyGet::decode(plain.as_bytes()).map_err(ConnectError::Request)?;
            (get.id.clone(), KeysAsked::Get(get))
        } else {
            let put = KeyPut::decode(plain.as_bytes()).map_err(ConnectError::Request)?;
            (put.id.clone(), KeysAsked::Put(Box::new(put)))
        };
        if self.id_pending(&id) {
            return Err(ConnectError::Request("duplicate key request id"));
        }
        if self.keys.len() >= 64 {
            return Err(ConnectError::Request("too many key requests"));
        }
        let frame = self.seal(message, now_ms)?;
        self.keys.insert(id, asked);
        Ok(frame)
    }

    /// `cred_requests`: the access requests open on the host
    /// ([`crate::session::creds`]; designs/credentials.md "Requests"). Only
    /// to a host that advertised `host.creds` ("host feature not available"
    /// otherwise: nothing is sealed). The answer, a `cred_requests_result`
    /// echoing this request's `id`, arrives as a `session`
    /// [`Event::Family`] message (read it with
    /// [`crate::session::creds::CredRequestsResult::from_data`]).
    pub fn send_cred_requests(&mut self, now_ms: u64) -> Result<(String, Vec<u8>), ConnectError> {
        self.send_creds(|id| CredsRequest::Requests { id }, now_ms)
    }

    /// `cred_answer`: the owner's answer to the access request
    /// `request_id`. On an approval the manager commits its write to the
    /// Station first. Only to a host that advertised `host.creds`. The
    /// answer, a `cred_answer_result` echoing this request's `id` and
    /// `request_id`, arrives as a `session` [`Event::Family`] message (read
    /// it with [`crate::session::creds::CredAnswerResult::from_data`]).
    pub fn send_cred_answer(
        &mut self,
        request_id: &str,
        answer: CredAnswer,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let request_id = request_id.to_owned();
        self.send_creds(
            |id| CredsRequest::Answer {
                id,
                request_id,
                answer,
            },
            now_ms,
        )
    }

    /// `host_lock`: a signed lock statement for the host
    /// ([`crate::credentials::host_lock`]; designs/credentials.md "Unlock",
    /// "Lock by hand, and the off switch"). Only to a host that advertised
    /// `host.creds`. The answer, a `host_lock_result` echoing this request's
    /// `id`, arrives as a `session` [`Event::Family`] message (read it with
    /// [`crate::session::creds::HostLockResult::from_data`]).
    pub fn send_host_lock(
        &mut self,
        lock: &crate::account_key::SignedStatement,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let lock = lock.clone();
        self.send_creds(|id| CredsRequest::HostLock { id, lock }, now_ms)
    }

    /// `unlock_begin`: the host opens an unlock of the whole host for a
    /// person, or returns the one that is open (designs/credentials.md
    /// "Unlock"). Only to a host that advertised `host.creds`. The answer,
    /// an `unlock_pending` echoing this request's `id`, arrives as a
    /// `session` [`Event::Family`] message, as `unlock_get`'s does; no hint
    /// names its request, so the core matches it with none, but it must read
    /// and name the channel's host, as `unlock_get`'s must.
    pub fn send_unlock_begin(&mut self, now_ms: u64) -> Result<(String, Vec<u8>), ConnectError> {
        self.send_creds(|id| CredsRequest::UnlockBegin { id }, now_ms)
    }

    fn send_creds(
        &mut self,
        request: impl FnOnce(String) -> CredsRequest,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let request = request(new_id());
        let frame = self.send_creds_message(&request.to_json(), now_ms)?;
        Ok((request.id().to_owned(), frame))
    }

    /// A `host.creds` request, however it was built: read as the host reads
    /// it, sent only to a host that advertised `host.creds` and tracked
    /// until its answer comes ([`Attached::on_frame`] takes no answer nobody
    /// asked for). At most 64 wait at once.
    fn send_creds_message(
        &mut self,
        message: &Value,
        now_ms: u64,
    ) -> Result<Vec<u8>, ConnectError> {
        if !crate::session::creds::creds_allowed(&self.welcome.features) {
            return Err(ConnectError::Request("host feature not available"));
        }
        let request =
            CredsRequest::decode(message.to_string().as_bytes()).map_err(ConnectError::Request)?;
        if self.id_pending(request.id()) {
            return Err(ConnectError::Request("duplicate host.creds request id"));
        }
        if self.creds.len() >= 64 {
            return Err(ConnectError::Request("too many host.creds requests"));
        }
        let frame = self.seal(message, now_ms)?;
        self.creds.insert(request.id().to_owned(), request);
        Ok(frame)
    }

    /// The statement that turns commands on at this host, to be signed with a
    /// fresh confirmation ([`crate::commands`]; session-v1 R9.19): for this
    /// connection only. `list` is the app's, at its head. Refused, before the
    /// person is asked, as the host would refuse it: without `host.commands`
    /// in the welcome, on another account's list, or for a device without
    /// `control` or `manage` or with a key that isn't P-256. The host takes it
    /// for five minutes from `now_ms` on.
    pub fn commands_on_request(
        &self,
        list: &Membership,
        now_ms: u64,
    ) -> Result<CommandRequest, ConnectError> {
        self.command_request(list, CommandKind::On, now_ms)
    }

    /// The statement that runs `text` in the folder of the session
    /// `session_id`, as the registry holds it, under a new `run_id`. Show the
    /// person the text of [`CommandRequest::statement`], which is what is
    /// signed. Refused as [`Attached::commands_on_request`], and for a text
    /// outside the rule ([`crate::commands::check_text`]).
    pub fn command_run_request(
        &self,
        list: &Membership,
        session_id: &str,
        text: &str,
        now_ms: u64,
    ) -> Result<CommandRequest, ConnectError> {
        let run = self.command_run(session_id, text)?;
        self.command_request(list, CommandKind::Run(run), now_ms)
    }

    /// The statement of a `!` command, which the agent of the session
    /// `session_id` runs and reads: `text` is the whole prompt with its `!`, the
    /// blanks around it left out. Show the person the text of
    /// [`CommandRequest::statement`], then sign and send it
    /// ([`Attached::submit_chat_command`]). Ask only while the agent is ready.
    /// Refused as [`Attached::command_run_request`], and for a text that is no
    /// `!` command of one line ([`crate::commands::check_chat_text`]).
    pub fn chat_command_request(
        &self,
        list: &Membership,
        session_id: &str,
        text: &str,
        now_ms: u64,
    ) -> Result<CommandRequest, ConnectError> {
        let run = self.command_run(session_id, text.trim_matches([' ', '\t', '\n']))?;
        self.command_request(list, CommandKind::Chat(run), now_ms)
    }

    /// `text` in the session `session_id`, as the registry holds it.
    fn command_run(&self, session_id: &str, text: &str) -> Result<CommandRun, ConnectError> {
        let target = self
            .target(session_id)
            .ok_or(ConnectError::Request("unknown session"))?;
        Ok(CommandRun {
            session_id: target.session_id,
            process_gen: target.process_gen,
            text: text.to_owned(),
        })
    }

    fn command_request(
        &self,
        list: &Membership,
        kind: CommandKind,
        now_ms: u64,
    ) -> Result<CommandRequest, ConnectError> {
        if !commands_allowed(&self.welcome.features) {
            return Err(ConnectError::Request("host feature not available"));
        }
        // A native's principal is `member:<device_id>`.
        let signer = self
            .welcome
            .principal
            .strip_prefix("member:")
            .ok_or(ConnectError::Request("only the owner's devices"))?;
        let command = Command {
            account: self.welcome.account_id.clone(),
            signer: signer.to_owned(),
            host_id: self.welcome.atem_device_id.clone(),
            channel_id: self.channel_id().to_owned(),
            age_ms: now_ms.saturating_sub(self.attached_ms),
            run_id: new_id(),
            kind,
        };
        command_request(list, command).map_err(|refusal| ConnectError::Request(refusal.detail()))
    }

    /// `commands_set`: turns commands on at this host with the signed
    /// statement of [`Attached::commands_on_request`], or off (`None`). Only
    /// to a host that advertised `host.commands` ("host feature not
    /// available" otherwise: nothing is sealed). The answer, a `commands`
    /// echoing this request's `id`, arrives as a `session` [`Event::Family`]
    /// message (read it with
    /// [`crate::session::commands::Commands::from_data`]), as the host's own
    /// `commands` and `command` events do.
    pub fn send_commands_set(
        &mut self,
        on: Option<&SignedStatement>,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let on = on.cloned();
        self.send_commands(|id| CommandsRequest::Set { id, on }, now_ms)
    }

    /// `command_open`: the runs of a session, whose `command` events this
    /// connection gets from then on, in place of the session before; `None`
    /// ends them. The answer is a `command_runs`
    /// ([`crate::session::commands::CommandRuns`]). As
    /// [`Attached::send_commands_set`].
    pub fn send_command_open(
        &mut self,
        session_id: Option<&str>,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let session_id = session_id.map(str::to_owned);
        self.send_commands(|id| CommandsRequest::Open { id, session_id }, now_ms)
    }

    /// `command_run`: runs the signed statement of
    /// [`Attached::command_run_request`]. The answer is a `command`
    /// ([`crate::session::commands::CommandChanged`]) with the run. The same
    /// statement again on this connection starts nothing. As
    /// [`Attached::send_commands_set`].
    pub fn send_command_run(
        &mut self,
        signed: &SignedStatement,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let signed = signed.clone();
        self.send_commands(|id| CommandsRequest::Run { id, signed }, now_ms)
    }

    /// `command_stop`: stops a run. The answer is a `command` with it. As
    /// [`Attached::send_commands_set`].
    pub fn send_command_stop(
        &mut self,
        session_id: &str,
        run_id: &str,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let (session_id, run_id) = (session_id.to_owned(), run_id.to_owned());
        self.send_commands(
            |id| CommandsRequest::Stop {
                id,
                session_id,
                run_id,
            },
            now_ms,
        )
    }

    /// `command_read`: a run's output from the byte `from` on, 0 or the
    /// `next` of the answer before. The answer is a `command_text`
    /// ([`crate::session::commands::CommandText`]). As
    /// [`Attached::send_commands_set`].
    pub fn send_command_read(
        &mut self,
        session_id: &str,
        run_id: &str,
        from: u64,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let (session_id, run_id) = (session_id.to_owned(), run_id.to_owned());
        self.send_commands(
            |id| CommandsRequest::Read {
                id,
                session_id,
                run_id,
                from,
            },
            now_ms,
        )
    }

    fn send_commands(
        &mut self,
        request: impl FnOnce(String) -> CommandsRequest,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        let request = request(new_id());
        let frame = self.send_commands_message(&request.to_json(), now_ms)?;
        Ok((request.id().to_owned(), frame))
    }

    /// A `host.commands` request, however it was built: read as the host
    /// reads it, sent only to a host that advertised `host.commands` and
    /// tracked until its answer comes. At most 64 wait at once; one that only
    /// stops something is never held up by them.
    fn send_commands_message(
        &mut self,
        message: &Value,
        now_ms: u64,
    ) -> Result<Vec<u8>, ConnectError> {
        if !commands_allowed(&self.welcome.features) {
            return Err(ConnectError::Request("host feature not available"));
        }
        let request = CommandsRequest::decode(message.to_string().as_bytes())
            .map_err(ConnectError::Request)?;
        if self.id_pending(request.id()) {
            return Err(ConnectError::Request("duplicate host.commands request id"));
        }
        let waiting = self.commands.values().filter(|r| !r.only_stops()).count();
        if !request.only_stops() && waiting >= 64 {
            return Err(ConnectError::Request("too many host.commands requests"));
        }
        let frame = self.seal(message, now_ms)?;
        self.commands.insert(request.id().to_owned(), request);
        Ok(frame)
    }

    /// `work_resume`: the decision to resume a task Paused with its turn
    /// over ([`crate::session::items::Request::WorkResume`];
    /// designs/messages-and-tasks.md §9). `request_id` is the decision's
    /// own UUID v4: the same one again (after a lost answer) returns the
    /// task's status and does nothing more. Only to a host that advertised
    /// `host.work`. The answer, a `host_work_result` with the task's status
    /// (`{"kind":"item","item"}`), arrives as a `session` [`Event::Family`]
    /// message (read it with [`crate::session::items::Response::from_data`]).
    pub fn send_work_resume(
        &mut self,
        task_id: &str,
        request_id: &str,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        use crate::session::items::Request;
        let id = new_id();
        let request = Request::work_resume(&id, &self.host_target(), task_id, request_id);
        Ok((id, self.send_item_request(request, now_ms)?))
    }

    /// `work_done`: the decision that a task Paused with its turn over is
    /// Completed as it stands ([`crate::session::items::Request::WorkDone`]).
    /// As [`Attached::send_work_resume`].
    pub fn send_work_done(
        &mut self,
        task_id: &str,
        request_id: &str,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        use crate::session::items::Request;
        let id = new_id();
        let request = Request::work_done(&id, &self.host_target(), task_id, request_id);
        Ok((id, self.send_item_request(request, now_ms)?))
    }

    /// `work_cancel`: cancel a task or a message, `item_id` either one's id
    /// ([`crate::session::items::Request::WorkCancel`];
    /// designs/messages-and-tasks.md §9, §10). Only to a host that
    /// advertised `host.work`. The answer, a `host_work_result` with the
    /// item's status (`{"kind":"item","item"}`), arrives as a `session`
    /// [`Event::Family`] message (read it with
    /// [`crate::session::items::Response::from_data`]); an answer in
    /// another shape, or for another item, fails the record.
    pub fn send_work_cancel(
        &mut self,
        item_id: &str,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        use crate::session::items::Request;
        let id = new_id();
        let request = Request::work_cancel(&id, &self.host_target(), item_id);
        Ok((id, self.send_item_request(request, now_ms)?))
    }

    /// `work_query`: a task's status
    /// ([`crate::session::items::Request::WorkQuery`];
    /// designs/messages-and-tasks.md §4.2). Only to a host that advertised
    /// `host.work`. As [`Attached::send_work_cancel`].
    pub fn send_work_query(
        &mut self,
        task_id: &str,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        use crate::session::items::Request;
        let id = new_id();
        let request = Request::work_query(&id, &self.host_target(), task_id);
        Ok((id, self.send_item_request(request, now_ms)?))
    }

    /// `message_query`: a message's status
    /// ([`crate::session::items::Request::MessageQuery`];
    /// designs/messages-and-tasks.md §4.2). Only to a host that advertised
    /// `host.messages`. As [`Attached::send_work_cancel`]; for a message to
    /// `astation` a member device reads, the answer's item carries the
    /// message's content too (§4.3).
    pub fn send_message_query(
        &mut self,
        message_id: &str,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        use crate::session::items::Request;
        let id = new_id();
        let request = Request::message_query(&id, &self.host_target(), message_id);
        Ok((id, self.send_item_request(request, now_ms)?))
    }

    /// `work_interrupt`: interrupt a task's running turn, and with
    /// `rollback`, a fresh UUID v4 other than the task's, queue a rollback
    /// task under that id ([`crate::session::items::Request::WorkInterrupt`];
    /// host-work-v1 §11.2, designs/messages-and-tasks.md §4.2). Only to a
    /// host that advertised `host.work`, and with `rollback`
    /// `host.interrupt_rollback` too. As [`Attached::send_work_cancel`]:
    /// the answer is the interrupted task's status.
    pub fn send_work_interrupt(
        &mut self,
        task_id: &str,
        rollback: Option<&str>,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        use crate::session::items::Request;
        let id = new_id();
        let request = Request::work_interrupt(&id, &self.host_target(), task_id, rollback);
        Ok((id, self.send_item_request(request, now_ms)?))
    }

    /// `activity_list`: one page of the host's activity list after the
    /// cursor `after` (0 at first), of one group when `group_id` names
    /// it ([`crate::session::items::Request::ActivityList`];
    /// designs/messages-and-tasks.md §12). Only to a host that advertised
    /// `host.activity`. The answer (`{"kind":"activity","entries","next",
    /// "more"}`) arrives as a `session` [`Event::Family`] message (read it
    /// with [`crate::session::items::Response::from_data`]); after it the
    /// host's `activity_changed` messages arrive the same way (read each
    /// with [`crate::session::items::ActivityChanged::from_data`]).
    pub fn send_activity_list(
        &mut self,
        group_id: Option<&str>,
        after: u64,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        use crate::session::items::Request;
        let id = new_id();
        let request = Request::activity_list(&id, &self.host_target(), group_id, after);
        Ok((id, self.send_item_request(request, now_ms)?))
    }

    /// `schedule_list`: every schedule of the host
    /// ([`crate::session::items::Request::ScheduleList`];
    /// designs/messages-and-tasks.md §16). Only to a host that advertised
    /// `host.schedules`. The answer (`{"kind":"schedules","schedules"}`)
    /// arrives as a `session` [`Event::Family`] message (read it with
    /// [`crate::session::items::Response::from_data`]); after it the host's
    /// `schedule_changed` messages arrive the same way (read each with
    /// [`crate::session::items::ScheduleChanged::from_data`]), each the
    /// schedule's new state, whatever its `rev`.
    pub fn send_schedule_list(&mut self, now_ms: u64) -> Result<(String, Vec<u8>), ConnectError> {
        use crate::session::items::Request;
        let id = new_id();
        let request = Request::schedule_list(&id, &self.host_target());
        Ok((id, self.send_item_request(request, now_ms)?))
    }

    /// `schedule_get`: one schedule with its whole text and its last runs
    /// ([`crate::session::items::Request::ScheduleGet`]). As
    /// [`Attached::send_schedule_list`], with no changes after it. Refused
    /// `forbidden` for a schedule the host doesn't have any more: no message
    /// says that one is gone.
    pub fn send_schedule_get(
        &mut self,
        schedule_id: &str,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        use crate::session::items::Request;
        let id = new_id();
        let request = Request::schedule_get(&id, &self.host_target(), schedule_id);
        Ok((id, self.send_item_request(request, now_ms)?))
    }

    /// `schedule_put`: makes a schedule (`rev` 0, with `timing` and
    /// `session`) or changes one
    /// ([`crate::session::items::Request::SchedulePut`]). `request_id` is a
    /// UUID v4: the same one again (after a lost answer) changes nothing
    /// more. The answer is the schedule.
    #[allow(clippy::too_many_arguments)]
    pub fn send_schedule_put(
        &mut self,
        schedule_id: &str,
        request_id: &str,
        rev: u64,
        text: &str,
        run_ms: u64,
        timing: Option<crate::session::items::Timing>,
        session: Option<crate::session::items::LiveSession>,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        use crate::session::items::Request;
        let id = new_id();
        let host = self.host_target();
        let request = Request::schedule_put(
            &id,
            &host,
            schedule_id,
            request_id,
            rev,
            text,
            run_ms,
            timing,
            session,
        );
        Ok((id, self.send_item_request(request, now_ms)?))
    }

    /// `schedule_act`: pauses, resumes, renews or ends a schedule, or lets
    /// it end ([`crate::session::items::Request::ScheduleAct`]), each in its
    /// state alone ([`crate::session::items::ScheduleAct`]).
    /// `request_id` and the answer as [`Attached::send_schedule_put`]'s.
    pub fn send_schedule_act(
        &mut self,
        schedule_id: &str,
        request_id: &str,
        rev: u64,
        act: crate::session::items::ScheduleAct,
        now_ms: u64,
    ) -> Result<(String, Vec<u8>), ConnectError> {
        use crate::session::items::Request;
        let id = new_id();
        let request =
            Request::schedule_act(&id, &self.host_target(), schedule_id, request_id, rev, act);
        Ok((id, self.send_item_request(request, now_ms)?))
    }

    /// The host triple the welcome named: what a request to this host
    /// carries.
    fn host_target(&self) -> crate::session::host_work::HostTarget {
        crate::session::host_work::HostTarget {
            account_id: self.welcome.account_id.clone(),
            atem_device_id: self.welcome.atem_device_id.clone(),
            host_trust_gen: self.welcome.host_trust_gen,
        }
    }

    /// A request of [`crate::session::items::Request`], however it was
    /// built: checked as a host work request is (its fields, the welcome's
    /// host, its feature listed) and tracked until its answer comes. At
    /// most 64 wait at once.
    fn send_item_request(
        &mut self,
        request: crate::session::items::Request,
        now_ms: u64,
    ) -> Result<Vec<u8>, ConnectError> {
        if !request.valid() {
            return Err(ConnectError::Request("invalid_request"));
        }
        if *request.host() != self.host_target() {
            return Err(ConnectError::Request("stale host target"));
        }
        if !request.available_in(&self.welcome.features) {
            return Err(ConnectError::Request("host feature not available"));
        }
        if self.id_pending(request.id()) {
            return Err(ConnectError::Request("duplicate host work message id"));
        }
        if self.items.len() >= 64 {
            return Err(ConnectError::Request("too many host work requests"));
        }
        let frame = self.seal(&request.to_json(), now_ms)?;
        self.items.insert(request.id().to_owned(), request);
        Ok(frame)
    }

    /// The answer to a pending request of
    /// [`crate::session::items::Request`] (bound to its request as a host
    /// work result is), an `activity_changed` once an `activity_list` was
    /// answered here, or a `schedule_changed` once a `schedule_list` was: a
    /// `session` [`Event::Family`] message. None for any other record,
    /// which the machines below take. Only a record whose `data.op` names one
    /// that may come is parsed here: its op is read first, the rest skipped,
    /// so the terminal and chat frames of a channel that listed its activity
    /// are not parsed once more.
    fn item_message(&mut self, plain: &[u8]) -> Result<Option<Event>, ConnectError> {
        use crate::session::items::{ActivityChanged, Request, Response, ScheduleChanged};
        #[derive(serde::Deserialize)]
        struct Record {
            data: Data,
        }
        #[derive(serde::Deserialize)]
        struct Data {
            op: String,
        }
        if self.items.is_empty() && !self.activity && !self.schedules {
            return Ok(None);
        }
        let may_come = match serde_json::from_slice(plain) {
            Ok(Record { data }) => match data.op.as_str() {
                "host_work_result" => !self.items.is_empty(),
                "activity_changed" => self.activity,
                "schedule_changed" => self.schedules,
                _ => false,
            },
            Err(_) => false,
        };
        if !may_come {
            return Ok(None);
        }
        let Ok(root) = crate::canonical::parse_strict(
            plain,
            crate::channel::MAX_PLAINTEXT,
            crate::canonical::Numbers::AllowFractions,
        ) else {
            return Ok(None);
        };
        if root["type"] != "session" {
            return Ok(None);
        }
        let data = &root["data"];
        let answered = data["re"]
            .as_str()
            .is_some_and(|re| self.items.contains_key(re));
        match data["op"].as_str() {
            Some("host_work_result") if answered => {
                let response = Response::from_data(data).map_err(ConnectError::Malformed)?;
                let bound = response.attachment_gen == self.welcome.attachment_gen
                    && response.channel_id == self.channel_id()
                    && self
                        .items
                        .get(&response.re)
                        .is_some_and(|request| response.answers(request));
                if !bound {
                    return Err(ConnectError::Malformed("unbound host work result"));
                }
                match self.items.remove(&response.re) {
                    Some(Request::ActivityList { .. }) => self.activity = true,
                    Some(Request::ScheduleList { .. }) => self.schedules = true,
                    _ => {}
                }
            }
            Some("activity_changed") if self.activity => {
                ActivityChanged::from_data(data).map_err(ConnectError::Malformed)?;
            }
            Some("schedule_changed") if self.schedules => {
                ScheduleChanged::from_data(data).map_err(ConnectError::Malformed)?;
            }
            _ => return Ok(None),
        }
        Ok(Some(Event::Family(FamilyMessage {
            family: "session".into(),
            data: Some(data.clone()),
            binding: None,
            request: None,
        })))
    }

    /// Opens one record and runs it through the machines. A failed record
    /// closes the channel (`ConnectError::Channel`).
    pub fn on_frame(&mut self, frame: &[u8], now_ms: u64) -> Result<Vec<Event>, ConnectError> {
        let plain = self.channel.open(frame, now_ms)?;
        if let Some(event) = self.item_message(&plain)? {
            return Ok(vec![event]);
        }
        let mut events = Vec::new();
        match Incoming::parse(&plain).map_err(ConnectError::Malformed)? {
            Incoming::Welcome(_) => return Err(ConnectError::Malformed("a second welcome")),
            Incoming::MembershipHead {
                re,
                head,
                pending_recovery,
            } => {
                self.head = head;
                self.pending_recovery = pending_recovery.clone();
                events.push(Event::MembershipHead {
                    re,
                    head,
                    pending_recovery,
                });
                return Ok(events);
            }
            Incoming::GrantRevoked { re } => return Ok(vec![Event::GrantRevoked { re }]),
            Incoming::Seen { re } => return Ok(vec![Event::Seen { re }]),
            Incoming::HostWorkResult(response) => {
                let bound = response.attachment_gen == self.welcome.attachment_gen
                    && response.channel_id == self.channel_id()
                    && self
                        .host_work
                        .get(&response.re)
                        .is_some_and(|req| response.answers(req));
                if !bound {
                    return Err(ConnectError::Malformed("unbound host work result"));
                }
                self.host_work.remove(&response.re);
                return Ok(vec![Event::Family(FamilyMessage {
                    family: "session".into(),
                    data: Some(
                        serde_json::to_value(&*response).expect("serializable host work result"),
                    ),
                    binding: None,
                    request: None,
                })]);
            }
            Incoming::HostEncKey(answer) => {
                let w = &self.welcome;
                // A get's answer for a get, a new key's for that new
                // request (its `request_id` too).
                let bound = match &answer.request_id {
                    None => {
                        self.host_enc_key.contains(&answer.re)
                            && answer.answers(&answer.re, &w.atem_device_id, w.host_trust_gen)
                    }
                    Some(_) => self.host_enc_key_new.get(&answer.re).is_some_and(|asked| {
                        answer.answers_new(&answer.re, asked, &w.atem_device_id, w.host_trust_gen)
                    }),
                };
                if !bound {
                    return Err(ConnectError::Malformed("unbound host enc key"));
                }
                self.host_enc_key.remove(&answer.re);
                self.host_enc_key_new.remove(&answer.re);
                return Ok(vec![Event::Family(FamilyMessage {
                    family: "session".into(),
                    data: Some(answer.to_json()["data"].clone()),
                    binding: None,
                    request: None,
                })]);
            }
            Incoming::UnlockPending(pending) => {
                // An `unlock_get`'s: the request the hint announced, or
                // nothing: a custodian never shows the owner, or grants,
                // another (e2e-encryption.md "The fetch and the answer"). An
                // `unlock_begin`'s: no hint names it.
                let begun = self.creds.get(&pending.re);
                let matches = match self.unlock.get(&pending.re) {
                    Some(UnlockAsked::Get(get, hinted)) if pending.answers(get) => {
                        pending.matches(hinted)
                    }
                    None if begun.is_some_and(|begin| pending.answers_begin(begin)) => true,
                    _ => return Err(ConnectError::Malformed("unbound unlock answer")),
                };
                self.unlock.remove(&pending.re);
                self.creds.remove(&pending.re);
                if !matches {
                    return Err(ConnectError::Malformed("not the hinted request"));
                }
                // A host asks for itself only: one that shows another host's
                // request would be granted that host's key.
                match UnlockRequest::parse(&pending.request) {
                    Ok(request) if request.device_id == self.welcome.atem_device_id => {}
                    Ok(_) => {
                        return Err(ConnectError::Malformed("an unlock_pending of another host"));
                    }
                    Err(_) => {
                        return Err(ConnectError::Malformed(
                            "an unlock_pending whose request doesn't read",
                        ));
                    }
                }
                return Ok(vec![Event::Family(FamilyMessage {
                    family: "session".into(),
                    data: Some(pending.to_json()["data"].clone()),
                    binding: None,
                    request: None,
                })]);
            }
            Incoming::UnlockResult(result) => {
                let bound = matches!(
                    self.unlock.get(&result.re),
                    Some(UnlockAsked::Answer(answer)) if result.answers(answer)
                );
                if !bound {
                    return Err(ConnectError::Malformed("unbound unlock answer"));
                }
                self.unlock.remove(&result.re);
                return Ok(vec![Event::Family(FamilyMessage {
                    family: "session".into(),
                    data: Some(result.to_json()["data"].clone()),
                    binding: None,
                    request: None,
                })]);
            }
            Incoming::KeyInfo(info) => {
                let bound = matches!(
                    self.keys.get(&info.re),
                    Some(KeysAsked::Get(get)) if info.answers(get)
                );
                if !bound {
                    return Err(ConnectError::Malformed("unbound key answer"));
                }
                self.keys.remove(&info.re);
                // The host's own device: a grant is sealed to what it names.
                if info.device_id != self.welcome.atem_device_id {
                    return Err(ConnectError::Malformed("a key_info of another device"));
                }
                return Ok(vec![Event::Family(FamilyMessage {
                    family: "session".into(),
                    data: Some(info.to_json()["data"].clone()),
                    binding: None,
                    request: None,
                })]);
            }
            Incoming::KeyPutResult(result) => {
                let bound = matches!(
                    self.keys.get(&result.re),
                    Some(KeysAsked::Put(put)) if result.answers(put)
                );
                if !bound {
                    return Err(ConnectError::Malformed("unbound key answer"));
                }
                self.keys.remove(&result.re);
                return Ok(vec![Event::Family(FamilyMessage {
                    family: "session".into(),
                    data: Some(result.to_json()["data"].clone()),
                    binding: None,
                    request: None,
                })]);
            }
            Incoming::CredRequestsResult(result) => {
                let data = result.to_json()["data"].clone();
                return self.creds_answer(&result.re, |asked| result.answers(asked), data);
            }
            Incoming::CredAnswerResult(result) => {
                let data = result.to_json()["data"].clone();
                return self.creds_answer(&result.re, |asked| result.answers(asked), data);
            }
            Incoming::HostLockResult(result) => {
                let data = result.to_json()["data"].clone();
                return self.creds_answer(&result.re, |asked| result.answers(asked), data);
            }
            Incoming::CredChanged(changed) => {
                return Ok(vec![Event::CredChanged(Box::new(changed.cred))]);
            }
            Incoming::Load(load) => {
                return Ok(vec![Event::Family(FamilyMessage {
                    family: "session".into(),
                    data: Some(load.to_json()["data"].clone()),
                    binding: None,
                    request: None,
                })]);
            }
            Incoming::Commands(commands) => {
                let data = commands.to_json()["data"].clone();
                let re = commands.re.as_deref();
                return self.commands_message(re, |asked| commands.answers(asked), data);
            }
            Incoming::Command(command) => {
                let data = command.to_json()["data"].clone();
                let re = command.re.as_deref();
                return self.commands_message(re, |asked| command.answers(asked), data);
            }
            Incoming::CommandRuns(runs) => {
                let data = runs.to_json()["data"].clone();
                return self.commands_message(Some(&runs.re), |asked| runs.answers(asked), data);
            }
            Incoming::CommandText(text) => {
                let data = text.to_json()["data"].clone();
                return self.commands_message(Some(&text.re), |asked| text.answers(asked), data);
            }
            Incoming::Error(error) => {
                if let Some(re) = &error.re {
                    self.host_work.remove(re);
                    self.host_enc_key.remove(re);
                    self.host_enc_key_new.remove(re);
                    self.unlock.remove(re);
                    self.keys.remove(re);
                    self.creds.remove(re);
                    self.commands.remove(re);
                    self.items.remove(re);
                }
                // r8's machines see r8's errors (a lease request's refusal).
                if let Ok(Envelope::Session(msg)) = wire::decode(&plain) {
                    self.session_message(&msg, now_ms, &mut events);
                }
                let fence = error.re.is_none()
                    && matches!(
                        error.code.as_str(),
                        code::UNAUTHORIZED | code::ACCOUNT_FROZEN
                    );
                if fence {
                    self.channel.close();
                    events.push(Event::Fenced(*error));
                } else {
                    events.push(Event::Error(*error));
                }
                return Ok(events);
            }
            Incoming::Other => {}
        }
        match wire::decode(&plain) {
            Ok(Envelope::Session(msg)) => {
                self.session_message(&msg, now_ms, &mut events);
                events.push(Event::Session(msg));
            }
            Ok(Envelope::Family(family)) => {
                if family.family == "agentChat"
                    && let Some(data) = &family.data
                    && let Some(mut open) = self.chat.on_message(data)
                {
                    // A resync `open` needs the session's read binding.
                    if let Some(binding) = open["data"]["agentId"]
                        .as_str()
                        .and_then(|s| self.read_binding(s).ok())
                    {
                        open["data"]["binding"] =
                            serde_json::to_value(binding).expect("a binding serializes");
                        events.push(Event::Outgoing(self.seal(&open, now_ms)?));
                    }
                }
                events.push(Event::Family(family));
            }
            Err(_) => return Err(ConnectError::Malformed("not a session-family message")),
        }
        Ok(events)
    }

    /// The answer `re` to a `host.creds` request that waits for it, and
    /// `answers` it: handed up as a `session` message.
    fn creds_answer(
        &mut self,
        re: &str,
        answers: impl FnOnce(&CredsRequest) -> bool,
        data: Value,
    ) -> Result<Vec<Event>, ConnectError> {
        if !self.creds.get(re).is_some_and(answers) {
            return Err(ConnectError::Malformed("unbound host.creds answer"));
        }
        self.creds.remove(re);
        Ok(vec![Event::Family(FamilyMessage {
            family: "session".into(),
            data: Some(data),
            binding: None,
            request: None,
        })])
    }

    /// A `host.commands` message: an event (no `re`), or the answer to the
    /// request `re` that waits for it, and `answers` it. Handed up as a
    /// `session` message.
    fn commands_message(
        &mut self,
        re: Option<&str>,
        answers: impl FnOnce(&CommandsRequest) -> bool,
        data: Value,
    ) -> Result<Vec<Event>, ConnectError> {
        if let Some(re) = re {
            if !self.commands.get(re).is_some_and(answers) {
                return Err(ConnectError::Malformed("unbound host.commands answer"));
            }
            self.commands.remove(re);
        }
        Ok(vec![Event::Family(FamilyMessage {
            family: "session".into(),
            data: Some(data),
            binding: None,
            request: None,
        })])
    }

    fn session_message(&mut self, msg: &SessionMessage, now_ms: u64, events: &mut Vec<Event>) {
        match &msg.op {
            Op::Sessions { .. }
            | Op::SessionChanged { .. }
            | Op::ApprovalRequest(_)
            | Op::ApprovalClosed { .. } => {
                events.push(Event::Registry(self.registry.on_message(&msg.op)));
            }
            Op::LeaseChanged {
                session_id,
                process_gen,
                lease_epoch,
                ..
            } => {
                if let Some(l) = self.leases.get_mut(session_id) {
                    l.on_lease_changed(session_id, process_gen, *lease_epoch);
                }
            }
            _ => {}
        }
        if let Some(Outstanding::Lease(session_id)) = msg
            .re
            .as_ref()
            .and_then(|re| self.outstanding.get(re))
            .cloned()
            && let Some(l) = self.leases.get_mut(&session_id)
        {
            let outcome = l.on_reply(msg, now_ms);
            if outcome != ReplyOutcome::NotALeaseReply {
                self.outstanding
                    .remove(msg.re.as_deref().unwrap_or_default());
                events.push(Event::Lease {
                    session_id,
                    outcome,
                });
            }
        }
    }
}

impl std::fmt::Debug for Attached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attached")
            .field("channel_id", &self.channel.channel_id())
            .field("principal", &self.welcome.principal)
            .finish_non_exhaustive()
    }
}
