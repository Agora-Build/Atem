//! A test host built from the crate's responder role and its host-side
//! pieces (the real runtime host is Task 7): `atem-ch1` responder, the r9
//! hello parse and check, the carriage evaluation, §R9.6 authority
//! (native, service, browser; scope and expiry), the welcome, and a small
//! session-v1 host (registry, 15 s leases with Send acquire, prompt
//! receipts that complete at once, `!` commands judged by the crate's rules,
//! receipt queries, files for a prompt kept in memory, `revoke_grant`, `membership`, `approval_seen` with the push
//! outbox).
//!
//! Sans-I/O: [`HostConn::on_frame`] takes one transport frame and returns
//! the frames to send; [`HostConn::poll`] drains what other connections or
//! timers queued for it (fences, events). The tests move the frames over
//! real sockets.
#![allow(dead_code)]

use std::collections::BTreeMap;

use atem_client::canonical;
use atem_client::channel::responder::{AwaitFinish, HostContext, InitLimiter, Responder};
use atem_client::channel::wire::{self as chwire, Frame, Parsed};
use atem_client::channel::{Channel, Principal};
use atem_client::commands::{self, ChatSubmit, is_chat_command, verify_chat_command};
use atem_client::membership::{Effect, HostNow, Membership};
use atem_client::principal::{
    Authority, ClientKind, Denied, GRANT_ISSUED_AHEAD_MS, GRANT_MAX_LIFETIME_MS, JournalFull, Need,
    Refusal, RevokedGrants, SessionRef, admission_error,
};
use atem_client::push::{self, HintPlain, HostApproval, Outbox, SeenOutcome};
use atem_client::session::commands::read_chat_command;
use atem_client::session::files::{ChatFile, FileState, PIECE_BYTES, check_file_ids};
use atem_client::session::r9::{
    self, Hello, PendingRecovery, R9_FEATURES, REVISION, SessionError, Welcome, code,
};
use atem_client::session::revision::FEATURES;
use atem_client::session::wire::{
    self, Activity, ApprovalAnswer, ApprovalCloseReason, ApprovalRequest, Binding, Descriptor,
    Envelope, ErrorCode, Op as WireOp, Receipt, ReceiptKind, ReceiptLease, ReceiptState,
    SessionMessage, SessionState, Target,
};
use atem_client::{KeyId, SoftwareKeys};
use serde_json::{Value, json};

pub const LEASE_MS: u64 = 15_000;

/// A session the host runs.
#[derive(Debug, Clone)]
pub struct HostSession {
    pub session_id: String,
    pub process_gen: String,
    /// The group the session belongs to, by its id (designs/groups.md
    /// §4), if any.
    pub group: Option<String>,
}

#[derive(Debug)]
struct Attachment {
    authority: Authority,
    attachment_gen: String,
    controller_session: String,
    channel_id: String,
    /// Plaintexts queued for this connection by other connections/timers.
    queue: Vec<Vec<u8>>,
    /// Close after sending the queue.
    fenced: bool,
}

#[derive(Debug, Clone)]
struct Lease {
    conn: u64,
    controller_session: String,
    epoch: u64,
    deadline_mono: u64,
}

/// Whose file it is, by the principal's name, the session's id and the
/// file's.
type FileKey = (String, String, String);

/// A file a client uploads for a prompt: as it was described, and the bytes
/// so far.
#[derive(Debug, Clone)]
struct HostFile {
    file: ChatFile,
    data: Vec<u8>,
}

impl HostFile {
    fn whole(&self) -> bool {
        self.data.len() as u64 == self.file.size
    }
}

/// The host's shared state.
pub struct HostCore {
    pub log: Membership,
    pub now: HostNow,
    pub host_id: String,
    pub trust_gen: u64,
    pub keys: SoftwareKeys,
    pub host_key: KeyId,
    pub sessions: Vec<HostSession>,
    /// Revoked grant ids until their grant's expiry, at most 256 (§R9.6).
    pub revoked: RevokedGrants,
    pub runtime_gen: String,
    attachments: BTreeMap<u64, Attachment>,
    leases: BTreeMap<String, Lease>,
    next_epoch: u64,
    receipts: BTreeMap<String, Receipt>,
    files: BTreeMap<FileKey, HostFile>,
    pub approvals: BTreeMap<String, HostApproval>,
    /// The approvals sent after each `sessions`, until they are answered.
    pub cards: Vec<ApprovalRequest>,
    pub outbox: Outbox,
    /// Relay messages the host sent (push_hint, push_seen), in order.
    pub relay_sent: Vec<Value>,
    next_conn: u64,
    /// Every refusal sent as a first record (for assertions).
    pub refusals: Vec<SessionError>,
    /// A misbehaving host for client tests: rewrites the welcome it sends.
    pub welcome_override: Option<fn(&mut Welcome)>,
    /// A misbehaving host for client tests: rewrites the welcome's JSON
    /// (after `welcome_override`), for what `Welcome` itself can't hold.
    pub welcome_json_override: Option<fn(&mut Value)>,
    /// A misbehaving host for client tests: rewrites its `host_enc_key`
    /// answer.
    pub host_enc_key_override: Option<fn(&mut atem_client::session::r9::HostEncKey)>,
    /// A misbehaving host for client tests: rewrites the result body (its
    /// JSON) it answers a workspace request (`host_launch`,
    /// `workspace_list`, `workspace_browse`, `workspace_delete`) with.
    pub workspace_result_override: Option<fn(&mut Value)>,
    /// Tests: edits a principal's authority as admitted (its ops or scope),
    /// as a device-list entry granting it would, before its welcome.
    pub authority_override: Option<fn(&mut Authority)>,
    /// Unlock custody's ops (`host.unlock`): whether this host serves them
    /// (a test lists the feature in the welcome too), the unlocks it asks
    /// about by `unlock_id`, and the first outcome of each answer.
    pub unlock_listed: bool,
    pub unlocks: BTreeMap<String, StandInUnlock>,
    pub unlock_memo: atem_client::session::unlock::AnswerMemo,
    /// A misbehaving host for client tests: rewrites its `unlock_pending`.
    pub unlock_pending_override: Option<fn(&mut atem_client::session::unlock::UnlockPending)>,
    /// A misbehaving host for client tests: rewrites its `unlock_result`.
    pub unlock_result_override: Option<fn(&mut atem_client::session::unlock::UnlockResult)>,
    /// K delivery's ops (`host.keys`): whether this host serves them (a test
    /// lists the feature in the welcome too), and its stand-in cred agent
    /// (none: `busy`).
    pub keys_listed: bool,
    pub key_agent: Option<StandInKeys>,
    /// A misbehaving host for client tests: rewrites its `key_info`.
    pub key_info_override: Option<fn(&mut atem_client::session::keys::KeyInfo)>,
    /// The `host.creds` ops: a stand-in's state (none: the host doesn't serve
    /// them; a test lists the feature in the welcome too).
    pub creds: Option<StandInCreds>,
    /// A misbehaving host for client tests: rewrites the `data` of its answer
    /// to a `host.creds` request.
    pub creds_answer_override: Option<fn(&mut Value)>,
    /// The item requests (`work_resume`, `work_done`, `activity_list`, the
    /// four of schedules, …; designs/messages-and-tasks.md §9, §12, §16) and
    /// those of `host.commands` (session-v1 R9.19). The host's side is the
    /// runtime's, so a test gives the answers itself: from the request's
    /// `data` and the attachment's `attachment_gen` and `channel_id`, the
    /// `session` messages to send, in order (one given as a string goes as it
    /// is written). None: refused as any op it doesn't know.
    pub items: Option<fn(&Value, &str, &str) -> Vec<Value>>,
    /// Host work holds every session's lease: a prompt with `deliver:
    /// "queue"` is taken without it and waits (session-v1 §F), and anything
    /// else that asks for the lease is refused `lease_held`.
    pub host_work: bool,
}

/// The stand-in host's side of the `host.creds` ops: the access requests it
/// has open, the first answer of each, the counter of the newest lock
/// statement it applied, and the unlock `unlock_begin` answers with (none:
/// the host is `unlocked`).
#[derive(Debug, Clone, Default)]
pub struct StandInCreds {
    pub open: Vec<atem_client::credentials::CredRequest>,
    pub answered: Vec<(String, atem_client::session::creds::CredAnswer)>,
    pub lock: u64,
    pub unlock: Option<(String, StandInUnlock)>,
}

/// The stand-in host's cred agent for K delivery: its book, the keys it
/// holds by kid, its device key, and whether it is locked.
#[derive(Debug, Clone)]
pub struct StandInKeys {
    pub book: atem_client::account_key::KeyBook,
    pub held: BTreeMap<String, [u8; 32]>,
    pub device_secret: [u8; 32],
    pub locked: bool,
}

impl StandInKeys {
    pub fn new(account: &str, device_secret: [u8; 32]) -> Self {
        StandInKeys {
            book: atem_client::account_key::KeyBook::new(account),
            held: BTreeMap::new(),
            device_secret,
            locked: false,
        }
    }

    pub fn device_pub(&self) -> [u8; 32] {
        atem_client::hpke::public_of(&self.device_secret).unwrap()
    }

    pub fn status(&self, list: &Membership, now_ms: u64) -> atem_client::account_key::KeyStatus {
        let held = self.held.keys().cloned().collect();
        self.book.status(list, &held, self.locked, now_ms)
    }
}

/// The `ask` of the stand-in host's unlocks.
pub fn asked_by_a_person() -> atem_client::custody::unlock::Ask {
    atem_client::custody::unlock::Ask {
        by: atem_client::custody::unlock::AskedBy::Person,
        machine: None,
    }
}

/// An unlock the stand-in host asks its custodians about: the request's
/// bytes and signature, and whether it is still open.
#[derive(Debug, Clone)]
pub struct StandInUnlock {
    pub request: Vec<u8>,
    pub signature: [u8; 64],
    pub open: bool,
}

/// An unlock asked for with the request `name` of the custody vectors, open:
/// `for-epoch-2` is this host's own (`host-a`), `other-host` is `host-b`'s.
pub fn unlock_asked(name: &str) -> StandInUnlock {
    // The file holds an epoch beyond strict I-JSON (`epoch-too-big`), so it
    // is read with plain serde_json.
    let file = super::fixtures_dir().join("custody/custody-v1.json");
    let vectors: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    let request = vectors["requests"]
        .as_array()
        .and_then(|all| all.iter().find(|r| r["name"] == name))
        .unwrap_or_else(|| panic!("no request {name}"));
    let bytes = |k: &str| -> Vec<u8> {
        let hex = request[k].as_str().unwrap();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    };
    StandInUnlock {
        request: bytes("statement"),
        signature: bytes("signature").try_into().unwrap(),
        open: true,
    }
}

/// The X25519 key the stand-in host vouches for (`host_enc_key_get`).
pub const HOST_ENC_PUB: [u8; 32] = [0x5a; 32];
/// The pending X25519 key the stand-in host hands out to every
/// `host_enc_key_new` (one pending key per generation).
pub const HOST_ENC_PENDING_PUB: [u8; 32] = [0x6b; 32];

fn uuid(n: u64) -> String {
    format!("aaaaaaaa-0000-4000-8000-{n:012x}")
}

impl HostCore {
    pub fn new(
        log: Membership,
        now: HostNow,
        host_seed: &[u8; 32],
        sessions: Vec<HostSession>,
    ) -> Self {
        let mut keys = SoftwareKeys::new();
        let host_key = KeyId::new("host_channel_key");
        keys.insert_ed25519(host_key.clone(), host_seed);
        HostCore {
            log,
            now,
            host_id: "host-a".into(),
            trust_gen: 1,
            keys,
            host_key,
            sessions,
            revoked: RevokedGrants::new(),
            runtime_gen: "11111111-1111-4111-8111-111111111111".into(),
            attachments: BTreeMap::new(),
            leases: BTreeMap::new(),
            next_epoch: 0,
            receipts: BTreeMap::new(),
            files: BTreeMap::new(),
            approvals: BTreeMap::new(),
            cards: Vec::new(),
            outbox: Outbox::new(),
            relay_sent: Vec::new(),
            next_conn: 0,
            refusals: Vec::new(),
            welcome_override: None,
            welcome_json_override: None,
            host_enc_key_override: None,
            workspace_result_override: None,
            authority_override: None,
            unlock_listed: false,
            unlocks: BTreeMap::new(),
            unlock_memo: Default::default(),
            unlock_pending_override: None,
            unlock_result_override: None,
            keys_listed: false,
            key_agent: None,
            key_info_override: None,
            creds: None,
            creds_answer_override: None,
            items: None,
            host_work: false,
        }
    }

    pub fn attachments(&self) -> usize {
        self.attachments.len()
    }

    /// The host's wall clock jumps / time passes: expiry timers fence, and
    /// the outbox resends.
    pub fn tick(&mut self) {
        self.revoked.prune(self.now.wall_ms);
        let now = self.now.wall_ms;
        let expired: Vec<u64> = self
            .attachments
            .iter()
            .filter(|(_, a)| a.authority.expired(now) && !a.fenced)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.fence(id, "expired");
        }
        let resends = self.outbox.tick(self.now.mono_ms);
        self.relay_sent.extend(resends);
    }

    /// Journals a revoked grant id until its grant's expiry: the expiry of
    /// an attached browser holding it, else the latest a grant can still
    /// live (1 h + 300 s of `issued_at` lead). Full of unexpired
    /// revocations: refused (the caller answers `busy`).
    pub fn revoke(&mut self, grant_id: &str) -> Result<(), JournalFull> {
        let now = self.now.wall_ms;
        let until = self
            .attachments
            .values()
            .filter(|a| a.authority.name() == format!("browser:{grant_id}"))
            .find_map(|a| a.authority.expires_at)
            .unwrap_or(now + GRANT_MAX_LIFETIME_MS + GRANT_ISSUED_AHEAD_MS);
        self.revoked.revoke(grant_id, until, now)
    }

    fn fence(&mut self, conn: u64, detail: &str) {
        self.leases.retain(|_, l| l.conn != conn);
        if let Some(a) = self.attachments.get_mut(&conn) {
            let error = SessionError {
                detail: Some(detail.into()),
                ..SessionError::new(code::UNAUTHORIZED)
            };
            a.queue.push(error.to_bytes());
            a.fenced = true;
        }
    }

    fn fence_principal(&mut self, name: &str, detail: &str) {
        let ids: Vec<u64> = self
            .attachments
            .iter()
            .filter(|(_, a)| a.authority.name() == name)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.fence(id, detail);
        }
    }

    /// `file_open`: a new upload, or the one there is.
    fn file_open(&mut self, key: &FileKey, file: ChatFile) -> Result<FileState, ErrorCode> {
        if file.check().is_err() {
            return Err(ErrorCode::InvalidRequest);
        }
        let held = self.files.entry(key.clone()).or_insert(HostFile {
            file: file.clone(),
            data: Vec::new(),
        });
        if held.file != file {
            return Err(ErrorCode::RequestIdReused);
        }
        self.file_state(key)
    }

    /// `file_put`: the piece that starts where the file ends.
    fn file_put(&mut self, key: &FileKey, offset: u64, data: &str) -> Result<FileState, ErrorCode> {
        // Standard padded base64, by the core's base64url reader.
        let url = data
            .trim_end_matches('=')
            .replace('+', "-")
            .replace('/', "_");
        let piece = atem_client::encoding::b64u_decode(&url).unwrap_or_default();
        let held = self.files.get_mut(key).ok_or(ErrorCode::InvalidRequest)?;
        let end = offset + piece.len() as u64;
        if offset != held.data.len() as u64
            || end > held.file.size
            || !(1..=PIECE_BYTES).contains(&piece.len())
        {
            return Err(ErrorCode::InvalidRequest);
        }
        held.data.extend(piece);
        self.file_state(key)
    }

    /// `file_get`: a piece of a whole file, whoever sent it.
    fn file_get(&self, file_id: &str, offset: u64) -> Result<WireOp, ErrorCode> {
        let mut files = self.files.iter();
        let held = files.find(|(key, held)| key.2 == file_id && held.whole());
        let data = &held.ok_or(ErrorCode::FileGone)?.1.data;
        if offset >= data.len() as u64 {
            return Err(ErrorCode::InvalidRequest);
        }
        let rest = &data[offset as usize..];
        let piece = &rest[..rest.len().min(PIECE_BYTES)];
        // Standard padded base64, by the core's base64url writer.
        let url = atem_client::encoding::b64u(piece);
        let mut text = url.replace('-', "+").replace('_', "/");
        text.push_str(["", "", "==", "="][text.len() % 4]);
        Ok(WireOp::FileData {
            file_id: file_id.into(),
            offset,
            data: text,
        })
    }

    /// How far the file is; a whole one whose bytes aren't the file named is
    /// dropped.
    fn file_state(&mut self, key: &FileKey) -> Result<FileState, ErrorCode> {
        let held = &self.files[key];
        let ready = held.whole();
        if ready && canonical::sha256_hex(&held.data) != held.file.digest {
            self.files.remove(key);
            return Err(ErrorCode::DigestMismatch);
        }
        Ok(FileState {
            file_id: key.2.clone(),
            received: held.data.len() as u64,
            ready,
        })
    }

    /// A native member holding `manage` at the head.
    fn holds_manage(&self, authority: &Authority) -> bool {
        authority
            .name()
            .strip_prefix("member:")
            .and_then(|d| self.log.member(d))
            .is_some_and(|m| {
                m.status == atem_client::membership::MemberStatus::Active
                    && m.member.is_manager()
                    && m.member.auth_key == authority.key
            })
    }

    fn in_scope(&self, authority: &Authority, session: &HostSession) -> bool {
        authority.session_in_scope(&self.host_id, &session.session_id, session.group.as_deref())
    }

    fn descriptor(&self, s: &HostSession) -> Descriptor {
        Descriptor {
            session_id: s.session_id.clone(),
            process_gen: s.process_gen.clone(),
            provider: "claude".into(),
            cwd_label: "proj".into(),
            state: SessionState::Running,
            activity: Activity::Ready,
            activity_since: 0,
            controller: self.leases.get(&s.session_id).map(|l| wire::Controller {
                controller_session: l.controller_session.clone(),
                lease_epoch: l.epoch,
            }),
            capabilities: vec!["chat-v1".into(), "terminal-v1".into()],
            created_at: 0,
            model: None,
            models: vec![],
            sign_in: None,
            last_message: None,
            group_id: None,
        }
    }

    /// Opens an approval on a session and sends its sealed hints.
    pub fn open_approval(&mut self, session_id: &str, approval_id: &str, plain: &HintPlain) {
        let s = self
            .sessions
            .iter()
            .find(|s| s.session_id == session_id)
            .unwrap()
            .clone();
        let key = push::ApprovalKey::new(
            &self.log,
            &self.host_id,
            self.trust_gen,
            &s.session_id,
            &s.process_gen,
            approval_id,
        );
        let created = self.now.wall_ms;
        let approval = HostApproval::new(key, created, created + 600_000);
        let hints: Vec<push::Hint> = approval
            .open_hints(&self.keys, &self.host_key, &self.log, plain)
            .unwrap()
            .iter()
            .map(|o| push::Hint::verify(o, &self.log, created, push::Verifier::Client).unwrap())
            .collect();
        let message = self.outbox.send_hints(&hints, self.now.mono_ms);
        self.relay_sent.push(message);
        self.approvals.insert(approval_id.into(), approval);
    }

    /// Closes an approval: the resolved hint.
    pub fn close_approval(&mut self, approval_id: &str, reason: &str) {
        let approval = self.approvals.get_mut(approval_id).unwrap();
        let resolved = approval
            .close(&self.keys, &self.host_key, reason, self.now.wall_ms)
            .unwrap();
        let hint = push::Hint::verify(
            &resolved,
            &self.log,
            self.now.wall_ms,
            push::Verifier::Client,
        )
        .unwrap();
        let message = self.outbox.send_hints(&[hint], self.now.mono_ms);
        self.relay_sent.push(message);
    }
}

enum State {
    Init,
    AwaitFinish(AwaitFinish),
    Open(Box<Channel>),
    Closed,
}

/// One transport connection to the host.
pub struct HostConn {
    pub id: u64,
    state: State,
    limiter: InitLimiter,
}

/// What the host sends on a frame, and whether it then closes.
pub struct Out {
    pub frames: Vec<Vec<u8>>,
    pub close: bool,
}

impl HostConn {
    pub fn new(core: &mut HostCore) -> Self {
        core.next_conn += 1;
        HostConn {
            id: core.next_conn,
            state: State::Init,
            limiter: InitLimiter::new(),
        }
    }

    pub fn is_open(&self) -> bool {
        matches!(self.state, State::Open(_))
    }

    fn close(&mut self, core: &mut HostCore, frames: Vec<Vec<u8>>) -> Out {
        self.state = State::Closed;
        core.attachments.remove(&self.id);
        core.leases.retain(|_, l| l.conn != self.id);
        Out {
            frames,
            close: true,
        }
    }

    pub fn on_frame(&mut self, core: &mut HostCore, frame: &[u8]) -> Out {
        let mono = core.now.mono_ms;
        match std::mem::replace(&mut self.state, State::Closed) {
            State::Init => {
                if matches!(chwire::parse(frame), Ok(Parsed::Plain(_))) {
                    // A session message outside any channel.
                    let e = SessionError::new(code::UNSUPPORTED_VERSION);
                    self.state = State::Init;
                    return Out {
                        frames: vec![e.to_bytes()],
                        close: false,
                    };
                }
                if !self.limiter.admit(mono) {
                    let r = InitLimiter::busy();
                    return self.close(core, r.reply.into_iter().collect());
                }
                let ctx = HostContext {
                    log: &core.log,
                    host_id: &core.host_id,
                    host_trust_gen: core.trust_gen,
                    provider: &core.keys,
                    key: &core.host_key,
                };
                match Responder::on_init(&ctx, frame, mono) {
                    Ok((next, accept)) => {
                        self.state = State::AwaitFinish(next);
                        Out {
                            frames: vec![accept],
                            close: false,
                        }
                    }
                    Err(r) => self.close(core, r.reply.into_iter().collect()),
                }
            }
            State::AwaitFinish(await_finish) => self.on_finish(core, await_finish, frame),
            State::Open(mut channel) => {
                let plain = match channel.open(frame, mono) {
                    Ok(p) => p,
                    Err(_) => return self.close(core, Vec::new()),
                };
                let replies = self.on_message(core, &plain);
                let mut frames = Vec::new();
                for r in replies {
                    match channel.seal(&r, mono) {
                        Ok(f) => frames.push(f),
                        Err(_) => return self.close(core, frames),
                    }
                }
                self.state = State::Open(channel);
                let mut out = self.poll(core);
                frames.append(&mut out.frames);
                Out {
                    frames,
                    close: out.close,
                }
            }
            State::Closed => self.close(core, Vec::new()),
        }
    }

    /// Drains what was queued for this connection (fences, events).
    pub fn poll(&mut self, core: &mut HostCore) -> Out {
        let mono = core.now.mono_ms;
        let State::Open(channel) = &mut self.state else {
            return Out {
                frames: Vec::new(),
                close: false,
            };
        };
        let Some(a) = core.attachments.get_mut(&self.id) else {
            return Out {
                frames: Vec::new(),
                close: false,
            };
        };
        let queue = std::mem::take(&mut a.queue);
        let fenced = a.fenced;
        let mut frames = Vec::new();
        for q in queue {
            if let Ok(f) = channel.seal(&q, mono) {
                frames.push(f);
            }
        }
        if fenced {
            return self.close(core, frames);
        }
        Out {
            frames,
            close: false,
        }
    }

    fn on_finish(&mut self, core: &mut HostCore, await_finish: AwaitFinish, frame: &[u8]) -> Out {
        let mono = core.now.mono_ms;
        let opened = match await_finish.on_finish(frame, mono) {
            Ok(o) => o,
            Err(r) => return self.close(core, r.reply.into_iter().collect()),
        };
        let Some(hello) = Hello::parse(opened.hello()) else {
            let r = opened.malformed();
            return self.close(core, r.reply.into_iter().collect());
        };
        let keyed = opened.key(&hello.proof);
        let refuse = |core: &mut HostCore, keyed: atem_client::channel::Keyed, e: SessionError| {
            core.refusals.push(e.clone());
            keyed.refuse(&e.to_bytes(), mono).unwrap()
        };
        let membership = match hello.check() {
            Ok(m) => m.clone(),
            Err(r) => {
                let f = refuse(core, keyed, r.to_error(hello.id.as_deref()));
                return self.close(core, vec![f]);
            }
        };
        // The carriage before judging the sender (§R9.7 step 6).
        let now = core.now.clone();
        let eval = core.log.evaluate(&membership.entries, &now);
        core.log = eval.next.clone();
        for effect in &eval.effects {
            if let Effect::MemberRemoved { device_id } | Effect::RolesChanged { device_id } = effect
            {
                core.fence_principal(&format!("member:{device_id}"), "removed");
                core.fence_principal(&format!("service:{device_id}"), "removed");
            }
        }
        let re = hello.id.as_deref();
        let authority = match &hello.proof.principal {
            Principal::Native { device_id } | Principal::Service { device_id } => {
                match eval.admission(device_id, membership.more, &now) {
                    atem_client::membership::Admission::Member { state, .. } => {
                        Authority::of_member(
                            &hello.proof.principal,
                            &state.member,
                            &core.host_id,
                            now.wall_ms,
                        )
                    }
                    other => Err(Refusal::Membership(Box::new(other))),
                }
            }
            Principal::Browser { .. } => {
                let revoked = core.revoked.clone();
                let wall = now.wall_ms;
                Authority::resolve(
                    &core.log,
                    &hello.proof.principal,
                    hello.grant.as_ref(),
                    &core.host_id,
                    core.trust_gen,
                    &now,
                    &|id| revoked.contains(id, wall),
                )
            }
        };
        let mut authority = match authority {
            Ok(a) => a,
            Err(Refusal::Membership(admission)) => {
                let e = admission_error(&admission, re).unwrap();
                let f = refuse(core, keyed, e);
                return self.close(core, vec![f]);
            }
            Err(r) => {
                let f = refuse(core, keyed, r.to_error(re));
                return self.close(core, vec![f]);
            }
        };
        if let Some(edit) = core.authority_override {
            edit(&mut authority);
        }
        let mut channel = match keyed.admit(&authority.key, authority.channel_deadline_ms(&now)) {
            Ok(c) => c,
            Err(refusal) => {
                let e = SessionError {
                    re: re.map(str::to_owned),
                    ..SessionError::new(code::HANDSHAKE_FAILED)
                };
                core.refusals.push(e.clone());
                let f = refusal.reply(&e.to_bytes(), mono).unwrap();
                return self.close(core, vec![f]);
            }
        };
        let attachment_gen = uuid(0x1000 + self.id);
        let controller_session = uuid(0x2000 + self.id);
        let mut features: Vec<String> = FEATURES.iter().map(|f| f.to_string()).collect();
        features.extend(R9_FEATURES.iter().map(|f| f.to_string()));
        let welcome = Welcome {
            id: uuid(0x3000 + self.id),
            re: hello.id.clone(),
            account_id: core.log.account_id().into(),
            atem_device_id: core.host_id.clone(),
            host_trust_gen: core.trust_gen,
            runtime_gen: core.runtime_gen.clone(),
            controller_session: controller_session.clone(),
            attachment_gen: attachment_gen.clone(),
            client_kind: authority.client_kind,
            permissions: authority.permissions.iter().copied().collect(),
            authorization_ms_left: authority.authorization_ms_left(now.wall_ms, 86_400_000),
            server_time: now.wall_ms,
            revision: REVISION,
            features,
            principal: authority.name(),
            scope: authority.scope.clone(),
            head: core.log.head(),
            pending_recovery: core
                .log
                .pending_recovery(&now)
                .iter()
                .map(PendingRecovery::of)
                .collect(),
            channel_id: channel.channel_id().to_owned(),
            verifier: None,
            display_name: None,
            cred: None,
        };
        let mut welcome = welcome;
        if let Some(rewrite) = core.welcome_override {
            rewrite(&mut welcome);
        }
        let mut sent = welcome.to_json();
        if let Some(rewrite) = core.welcome_json_override {
            rewrite(&mut sent);
        }
        let frame = channel.seal(sent.to_string().as_bytes(), mono).unwrap();
        core.attachments.insert(
            self.id,
            Attachment {
                authority,
                attachment_gen,
                controller_session,
                channel_id: channel.channel_id().to_owned(),
                queue: Vec::new(),
                fenced: false,
            },
        );
        self.state = State::Open(Box::new(channel));
        Out {
            frames: vec![frame],
            close: false,
        }
    }

    fn on_message(&mut self, core: &mut HostCore, plain: &[u8]) -> Vec<Vec<u8>> {
        let value: Value = serde_json::from_slice(plain).unwrap_or(Value::Null);
        let data = &value["data"];
        let id = data["id"].as_str().unwrap_or_default().to_owned();
        let error = |code: &str, detail: Option<&str>| {
            SessionError {
                re: Some(id.clone()),
                detail: detail.map(str::to_owned),
                ..SessionError::new(code)
            }
            .to_bytes()
        };
        if let Some(serve) = core.items
            && value["type"] == "session"
            && matches!(
                data["op"].as_str(),
                Some(
                    "work_resume"
                        | "work_done"
                        | "activity_list"
                        | "work_cancel"
                        | "work_query"
                        | "message_publish"
                        | "message_query"
                        | "work_interrupt"
                        | "schedule_list"
                        | "schedule_get"
                        | "schedule_put"
                        | "schedule_act"
                        | "commands_set"
                        | "command_open"
                        | "command_run"
                        | "command_stop"
                        | "command_read"
                )
            )
        {
            let a = &core.attachments[&self.id];
            return serve(data, &a.attachment_gen, &a.channel_id)
                .iter()
                .map(|m| m.as_str().map_or_else(|| m.to_string(), str::to_owned))
                .map(String::into_bytes)
                .collect();
        }
        let authority = core.attachments[&self.id].authority.clone();
        // The one authority check for every request (§R9.6), before any
        // field decoding: the named session first (out of scope or unknown:
        // `unknown_session`), then the op (`forbidden`).
        let family = value["type"].as_str().unwrap_or_default().to_owned();
        let need = match Need::of_request(&family, data) {
            Ok(need) => need,
            Err(denied) => {
                return vec![match family.as_str() {
                    "session" => error(denied.code(), None),
                    _ => family_error(&family, data, denied.code()),
                }];
            }
        };
        {
            let named = Need::session_of(data)
                .map(|sid| core.sessions.iter().find(|s| s.session_id == sid).cloned());
            let host_id = core.host_id.clone();
            let check = |s: &HostSession| -> Result<(), Denied> {
                let r = SessionRef {
                    host_id: &host_id,
                    session_id: &s.session_id,
                    group_id: s.group.as_deref(),
                };
                authority.authorize(need, Some(Some(&r)))
            };
            let verdict = match &named {
                None => authority.authorize(need, None),
                Some(None) => Err(Denied::UnknownSession),
                Some(Some(s)) => check(s),
            };
            if let Err(denied) = verdict {
                return vec![match family.as_str() {
                    "session" => error(denied.code(), None),
                    _ => family_error(&family, data, denied.code()),
                }];
            }
        }
        // r9's own ops.
        if value["type"] == "session" {
            match data["op"].as_str() {
                Some("revoke_grant") => {
                    let grant_id = data["grant_id"].as_str().unwrap_or_default().to_owned();
                    if core.revoke(&grant_id).is_err() {
                        return vec![error(code::BUSY, Some("revoked grants journal full"))];
                    }
                    core.fence_principal(&format!("browser:{grant_id}"), "grant revoked");
                    return vec![
                        r9::grant_revoked(&uuid(0x9000), &id)
                            .to_string()
                            .into_bytes(),
                    ];
                }
                Some("membership") => {
                    let entries: Vec<_> = data["entries"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                        .iter()
                        .map(|e| {
                            atem_client::canonical::StrictValue::parse(
                                e.to_string().as_bytes(),
                                usize::MAX,
                            )
                            .unwrap()
                        })
                        .collect();
                    let now = core.now.clone();
                    let eval = core.log.evaluate(&entries, &now);
                    core.log = eval.next.clone();
                    for effect in &eval.effects {
                        if let Effect::MemberRemoved { device_id } = effect {
                            core.fence_principal(&format!("member:{device_id}"), "removed");
                            core.fence_principal(&format!("service:{device_id}"), "removed");
                        }
                    }
                    let pending: Vec<_> = core
                        .log
                        .pending_recovery(&now)
                        .iter()
                        .map(PendingRecovery::of)
                        .collect();
                    return vec![
                        r9::membership_head(&uuid(0x9001), Some(&id), core.log.head(), &pending)
                            .to_string()
                            .into_bytes(),
                    ];
                }
                Some(
                    "host_launch" | "workspace_list" | "workspace_browse" | "workspace_delete",
                ) => {
                    // A stand-in for the real host (workspaces are the
                    // runtime's: its roots, `[[repos]]` and records): two
                    // roots, one repo, two workspaces (`ws-aaaaaaaaaaaa`,
                    // the owner's `~/Dev/atem`; `ws-bbbbbbbbbbbb`, one it
                    // created under `~/atem-workspaces`). A launch into any
                    // workspace starts; a root it doesn't have is
                    // `forbidden`, and so is deleting a workspace it didn't
                    // create.
                    use atem_client::session::host_work::{
                        self, LaunchState, LaunchStatus, Request, ResultBody,
                    };
                    use atem_client::session::workspace::{
                        BrowseEntry, RefName, RepoBound, WorkspaceInfo, WorkspaceKind,
                        WorkspaceState,
                    };
                    const ROOTS: [&str; 2] = ["~/Dev", "~/atem-workspaces"];
                    let Ok(request) = Request::decode(plain) else {
                        return vec![error(code::INVALID_REQUEST, None)];
                    };
                    let workspaces = [
                        WorkspaceInfo {
                            id: "ws-aaaaaaaaaaaa".into(),
                            root: ROOTS[0].into(),
                            path: "atem".into(),
                            kind: WorkspaceKind::Existing,
                            repo: "github.com/agora-build/atem".into(),
                            state: WorkspaceState::Ready,
                            git_ref: None,
                            branch: None,
                            sessions: vec![core.sessions[0].session_id.clone()],
                            last_used: core.now.wall_ms,
                            dirty: true,
                            unpushed: false,
                            reason: None,
                        },
                        WorkspaceInfo {
                            id: "ws-bbbbbbbbbbbb".into(),
                            root: ROOTS[1].into(),
                            path: "atem-ws-bbbbbbbbbbbb".into(),
                            kind: WorkspaceKind::Created,
                            repo: "github.com/agora-build/atem".into(),
                            state: WorkspaceState::Ready,
                            git_ref: Some(RefName::Branch("main".into())),
                            branch: None,
                            sessions: vec![],
                            last_used: core.now.wall_ms,
                            dirty: false,
                            unpushed: false,
                            reason: None,
                        },
                    ];
                    let body = match &request {
                        Request::Launch { request_id, .. } => ResultBody::Launch {
                            launch: LaunchStatus {
                                request_id: request_id.clone(),
                                session_id: "ses-cccccccccccc".into(),
                                process_gen: uuid(0x9007),
                                state: LaunchState::Starting,
                                detail: None,
                            },
                        },
                        Request::WorkspaceList { root, repo, .. } => host_work::workspaces_result(
                            ROOTS.map(String::from).to_vec(),
                            vec![RepoBound {
                                repo: "github.com/agora-build/atem".into(),
                                refs: vec!["main".into(), "release/*".into()],
                            }],
                            workspaces
                                .into_iter()
                                .filter(|w| {
                                    root.as_ref().is_none_or(|r| &w.root == r)
                                        && repo.as_ref().is_none_or(|p| &w.repo == p)
                                })
                                .collect(),
                            false,
                        )
                        .unwrap(),
                        Request::WorkspaceBrowse { root, path, .. } => {
                            if !ROOTS.contains(&root.as_str()) {
                                return vec![error(code::FORBIDDEN, None)];
                            }
                            let entries = if root == ROOTS[0] && path.is_empty() {
                                vec![
                                    BrowseEntry {
                                        name: "atem".into(),
                                        git: true,
                                        repo: Some("github.com/agora-build/atem".into()),
                                        workspace_id: Some("ws-aaaaaaaaaaaa".into()),
                                        in_use: true,
                                    },
                                    BrowseEntry {
                                        name: "notes".into(),
                                        git: false,
                                        repo: None,
                                        workspace_id: None,
                                        in_use: false,
                                    },
                                ]
                            } else {
                                vec![]
                            };
                            host_work::browse_result(root.clone(), path.clone(), entries, false)
                                .unwrap()
                        }
                        Request::WorkspaceDelete {
                            request_id,
                            workspace_id,
                            ..
                        } => {
                            if !workspaces
                                .iter()
                                .any(|w| &w.id == workspace_id && w.kind == WorkspaceKind::Created)
                            {
                                return vec![error(code::FORBIDDEN, None)];
                            }
                            ResultBody::WorkspaceDeleted {
                                request_id: request_id.clone(),
                                workspace_id: workspace_id.clone(),
                            }
                        }
                        _ => return vec![error(code::INVALID_REQUEST, None)],
                    };
                    let a = &core.attachments[&self.id];
                    let mut answer = host_work::result(
                        &uuid(0x9008),
                        &id,
                        request.host(),
                        &a.attachment_gen,
                        &a.channel_id,
                        body,
                    );
                    if let Some(rewrite) = core.workspace_result_override {
                        rewrite(&mut answer["data"]["result"]);
                    }
                    return vec![answer.to_string().into_bytes()];
                }
                Some(op @ ("host_enc_key_get" | "host_enc_key_new")) => {
                    // A stand-in for the real host: a manager gets this
                    // host's encryption key for its trust generation (for a
                    // new key, its one pending key, with the request's
                    // `request_id`), with the host's `enc_sig` by its
                    // `host_channel_key`.
                    use atem_client::membership::sign_host_enc_key;
                    use atem_client::session::r9::{HostEncKey, HostEncKeyGet, HostEncKeyNew};
                    let request_id = if op == "host_enc_key_new" {
                        match HostEncKeyNew::decode(plain) {
                            Ok(request) => Some(request.request_id),
                            Err(_) => return vec![error(code::INVALID_REQUEST, None)],
                        }
                    } else {
                        if HostEncKeyGet::decode(plain).is_err() {
                            return vec![error(code::INVALID_REQUEST, None)];
                        }
                        None
                    };
                    if !core.holds_manage(&authority) {
                        return vec![error(code::FORBIDDEN, None)];
                    }
                    let enc_pub = if request_id.is_some() {
                        HOST_ENC_PENDING_PUB
                    } else {
                        HOST_ENC_PUB
                    };
                    let enc_sig = sign_host_enc_key(
                        &core.keys,
                        &core.host_key,
                        core.log.account_id(),
                        &core.log.genesis_hash(),
                        &core.host_id,
                        core.trust_gen,
                        &enc_pub,
                    )
                    .unwrap();
                    let mut answer = HostEncKey {
                        id: uuid(0x9005),
                        re: id.clone(),
                        request_id,
                        host_id: core.host_id.clone(),
                        host_trust_gen: core.trust_gen,
                        enc_key: atem_client::PublicKey::new(atem_client::Alg::X25519, &enc_pub)
                            .unwrap(),
                        enc_sig,
                    };
                    if let Some(rewrite) = core.host_enc_key_override {
                        rewrite(&mut answer);
                    }
                    return vec![answer.to_json().to_string().into_bytes()];
                }
                Some(op @ ("unlock_get" | "unlock_answer")) => {
                    // A stand-in for the real host's carrier (the runtime's is
                    // a later row): the refusals in the core's order, the
                    // pending request of an open unlock, and an answer's
                    // outcome (any grant ends the unlock here: checking it is
                    // the host's acceptance, not the wire's), a resend's first
                    // outcome again. An unlock it asked about stays known in
                    // its memo after it ended (`unlocks` is its run record,
                    // which a test may drop), until expiry + 300 s.
                    use atem_client::custody::unlock::Step;
                    use atem_client::session::unlock::{
                        AnswerBody, Final, UnlockAnswer, UnlockError, UnlockGet, UnlockPending,
                        UnlockResult, may_unlock,
                    };
                    let refuse = |e: UnlockError| vec![e.to_error(Some(&id)).to_bytes()];
                    if !core.unlock_listed {
                        return refuse(UnlockError::UnsupportedVersion);
                    }
                    if op == "unlock_get" {
                        let get = match UnlockGet::decode(plain) {
                            Ok(get) => get,
                            Err(why) => return refuse(UnlockError::InvalidRequest(why)),
                        };
                        if !may_unlock(&core.log, &authority.principal) {
                            return refuse(UnlockError::Forbidden);
                        }
                        let Some(unlock) = core.unlocks.get(&get.unlock_id).filter(|u| u.open)
                        else {
                            return refuse(UnlockError::StaleTarget);
                        };
                        let mut pending = UnlockPending::new(
                            &get.id,
                            &get.unlock_id,
                            &unlock.request,
                            &unlock.signature,
                            asked_by_a_person(),
                        )
                        .unwrap();
                        if let Some(rewrite) = core.unlock_pending_override {
                            rewrite(&mut pending);
                        }
                        return vec![pending.to_json().to_string().into_bytes()];
                    }
                    let answer = match UnlockAnswer::decode(plain) {
                        Ok(answer) => answer,
                        Err(why) => return refuse(UnlockError::InvalidRequest(why)),
                    };
                    if !may_unlock(&core.log, &authority.principal) {
                        return refuse(UnlockError::Forbidden);
                    }
                    let custodian = authority.name();
                    let now = core.now.wall_ms;
                    core.unlock_memo.prune(now);
                    let outcome = match core.unlock_memo.first(&custodian, &answer) {
                        Some(first) => first,
                        None => {
                            if !core.unlock_memo.knows(&answer.unlock_id, now) {
                                return refuse(UnlockError::StaleTarget);
                            }
                            let step = match core.unlocks.get_mut(&answer.unlock_id) {
                                Some(unlock) if unlock.open => match &answer.body {
                                    AnswerBody::Grant(_) => Step::Ended,
                                    AnswerBody::Denied(d) if d.code.ends_unlock() => Step::Ended,
                                    AnswerBody::Denied(_) => Step::Recorded,
                                },
                                _ => Step::Closed,
                            };
                            if step == Step::Ended
                                && let Some(unlock) = core.unlocks.get_mut(&answer.unlock_id)
                            {
                                unlock.open = false;
                            }
                            let judged = Final::of_step(step);
                            core.unlock_memo.record(&custodian, &answer, judged);
                            judged.outcome()
                        }
                    };
                    let mut result =
                        UnlockResult::new(&answer.id, &answer.unlock_id, outcome).unwrap();
                    if let Some(rewrite) = core.unlock_result_override {
                        rewrite(&mut result);
                    }
                    return vec![result.to_json().to_string().into_bytes()];
                }
                Some("cred_requests" | "cred_answer" | "host_lock" | "unlock_begin") => {
                    // A stand-in for the real host (a later step): the
                    // refusals in the core's order, then its state.
                    use atem_client::credentials::{RefusalClass, verify_host_lock_for_host};
                    use atem_client::session::creds::{
                        CredAnswerOutcome, CredAnswerResult, CredRequestsResult, CredsError,
                        CredsRequest, HostLockResult,
                    };
                    use atem_client::session::unlock::{UnlockPending, may_unlock};
                    let refuse = |e: CredsError| vec![e.to_error(Some(&id)).to_bytes()];
                    let (list, host_id) = (core.log.clone(), core.host_id.clone());
                    let Some(creds) = core.creds.as_mut() else {
                        return refuse(CredsError::UnsupportedVersion);
                    };
                    let request = match CredsRequest::decode(plain) {
                        Ok(request) => request,
                        Err(why) => return refuse(CredsError::InvalidRequest(why.into())),
                    };
                    if !may_unlock(&list, &authority.principal) {
                        return refuse(CredsError::Forbidden);
                    }
                    let mut answer = match &request {
                        CredsRequest::Requests { id } => {
                            CredRequestsResult::new(id, creds.open.clone())
                                .unwrap()
                                .to_json()
                        }
                        CredsRequest::Answer {
                            id,
                            request_id,
                            answer,
                        } => {
                            let open = creds.open.iter().position(|r| r.request_id == *request_id);
                            let outcome = match open {
                                Some(at) => {
                                    creds.open.remove(at);
                                    creds.answered.push((request_id.clone(), *answer));
                                    CredAnswerOutcome::Recorded
                                }
                                None => CredAnswerOutcome::Ended,
                            };
                            CredAnswerResult::new(id, request_id, outcome)
                                .unwrap()
                                .to_json()
                        }
                        CredsRequest::HostLock { id, lock } => {
                            match verify_host_lock_for_host(
                                &list,
                                &lock.statement,
                                &lock.signature,
                                &host_id,
                                creds.lock,
                            ) {
                                Ok(applied) => creds.lock = applied.counter,
                                // One it applied, or an older one: the
                                // answer names the newest.
                                Err(why) if why.class == RefusalClass::CounterRefused => {}
                                Err(why) => {
                                    return refuse(CredsError::InvalidRequest(why.to_string()));
                                }
                            }
                            HostLockResult::new(id, creds.lock).unwrap().to_json()
                        }
                        CredsRequest::UnlockBegin { id } => match &creds.unlock {
                            Some((unlock_id, unlock)) => UnlockPending::new(
                                id,
                                unlock_id,
                                &unlock.request,
                                &unlock.signature,
                                asked_by_a_person(),
                            )
                            .unwrap()
                            .to_json(),
                            None => {
                                return refuse(CredsError::StaleTarget("the host is unlocked"));
                            }
                        },
                    };
                    if let Some(rewrite) = core.creds_answer_override {
                        rewrite(&mut answer["data"]);
                    }
                    return vec![answer.to_string().into_bytes()];
                }
                Some(op @ ("key_get" | "key_put")) => {
                    // A stand-in for the real host's carrier (PR B's): the
                    // refusals in the core's order, `key_info` from its book,
                    // and each item judged by the book, a grant opened with
                    // its device key (state before grants, no memo).
                    use atem_client::account_key::{
                        GrantStep, HostKeyIdentity, Installed, Outcome,
                    };
                    use atem_client::session::keys::{
                        BUSY_AGENT, ItemResult, KeyGet, KeyInfo, KeyPut, KeyPutResult, KeysError,
                        may_keys,
                    };
                    let refuse = |e: KeysError| vec![e.to_error(Some(&id)).to_bytes()];
                    if !core.keys_listed {
                        return refuse(KeysError::Unsupported);
                    }
                    let decoded = if op == "key_get" {
                        KeyGet::decode(plain).map(|_| None)
                    } else {
                        KeyPut::decode(plain).map(Some)
                    };
                    let put = match decoded {
                        Ok(put) => put,
                        Err(why) => return refuse(KeysError::InvalidRequest(why)),
                    };
                    if !may_keys(&core.log, &authority.principal) {
                        return refuse(KeysError::Forbidden);
                    }
                    let log = core.log.clone();
                    let host_id = core.host_id.clone();
                    let now = core.now.wall_ms;
                    let override_info = core.key_info_override;
                    let Some(agent) = core.key_agent.as_mut() else {
                        return refuse(KeysError::Busy(BUSY_AGENT));
                    };
                    let Some(put) = put else {
                        let mut info = KeyInfo::of_status(
                            &id,
                            &host_id,
                            &agent.device_pub(),
                            &agent.status(&log, now),
                            agent.book.migration(&log),
                        )
                        .unwrap();
                        if let Some(rewrite) = override_info {
                            rewrite(&mut info);
                        }
                        return vec![info.to_json().to_string().into_bytes()];
                    };
                    let host = HostKeyIdentity {
                        account_id: log.account_id().to_owned(),
                        device_id: host_id,
                        device_pub: agent.device_pub(),
                    };
                    let state = put
                        .state
                        .as_ref()
                        .map(|s| ItemResult::of(&agent.book.offer_state(&log, s, now)));
                    let mut grants = Vec::new();
                    for wire in &put.grants {
                        let outcome =
                            match agent.book.offer_grant(&log, &host, wire, agent.locked, now) {
                                GrantStep::Done(outcome) => outcome,
                                GrantStep::Open(checked) => {
                                    let outcome = match checked
                                        .open_with_secret(&agent.device_secret)
                                    {
                                        Err(refusal) => Outcome::Refused(refusal),
                                        Ok(key) => {
                                            let key = *key.bytes();
                                            let installed = match agent.held.get(checked.kid()) {
                                                None => {
                                                    agent
                                                        .held
                                                        .insert(checked.kid().to_owned(), key);
                                                    Installed::New
                                                }
                                                Some(held) if *held == key => Installed::Same,
                                                Some(_) => Installed::Conflict,
                                            };
                                            Outcome::of_installed(installed)
                                        }
                                    };
                                    // The install is durable here: settled.
                                    agent.book.settle_grant(wire, &outcome);
                                    outcome
                                }
                            };
                        grants.push(ItemResult::of(&outcome));
                    }
                    let result = KeyPutResult::new(&put.id, state, grants).unwrap();
                    return vec![result.to_json().to_string().into_bytes()];
                }
                Some("approval_seen") => {
                    let approval_id = data["approval_id"].as_str().unwrap_or_default();
                    let target = &data["binding"]["target"];
                    let Some(approval) = core.approvals.get_mut(approval_id) else {
                        return vec![error(code::STALE_TARGET, None)];
                    };
                    let device = match &authority.principal {
                        Principal::Native { device_id } | Principal::Service { device_id } => {
                            device_id.clone()
                        }
                        Principal::Browser { grant_id, .. } => grant_id.clone(),
                    };
                    let outcome = approval
                        .seen(
                            &core.keys,
                            &core.host_key,
                            &device,
                            authority.allows(Need::Seen),
                            target["session_id"].as_str().unwrap_or_default(),
                            target["process_gen"].as_str().unwrap_or_default(),
                            core.now.wall_ms,
                        )
                        .unwrap();
                    return match outcome {
                        SeenOutcome::Signed(object) => {
                            let seen = push::Seen::verify(&object, &core.log).unwrap();
                            let expires = approval.expires_at;
                            let m = core.outbox.send_seen(&seen, expires, core.now.mono_ms);
                            core.relay_sent.push(m);
                            vec![r9::seen(&uuid(0x9002), &id).to_string().into_bytes()]
                        }
                        SeenOutcome::Repeat => {
                            vec![r9::seen(&uuid(0x9003), &id).to_string().into_bytes()]
                        }
                        SeenOutcome::Forbidden => vec![error(code::FORBIDDEN, None)],
                        SeenOutcome::StaleTarget => vec![error(code::STALE_TARGET, None)],
                    };
                }
                _ => {}
            }
        }
        let env = match wire::decode(plain) {
            Ok(e) => e,
            Err(_) => return vec![error(code::INVALID_REQUEST, None)],
        };
        let reply = |op: WireOp| {
            wire::encode(&Envelope::Session(SessionMessage {
                id: uuid(0xa000 + core_rand()),
                re: Some(id.clone()),
                op,
            }))
        };
        let event = |op: WireOp| {
            wire::encode(&Envelope::Session(SessionMessage {
                id: uuid(0xc000 + core_rand()),
                re: None,
                op,
            }))
        };
        let wire_error = |code: ErrorCode, detail: Option<&str>| {
            wire::encode(&Envelope::Session(SessionMessage {
                id: uuid(0xb000 + core_rand()),
                re: Some(id.clone()),
                op: WireOp::Error {
                    code,
                    detail: detail.map(str::to_owned),
                    controller: None,
                    file_ids: Vec::new(),
                },
            }))
        };
        let file_key = |session_id: &str, file_id: &str| -> FileKey {
            (authority.name(), session_id.to_owned(), file_id.to_owned())
        };
        let file_reply = |state: Result<FileState, ErrorCode>| match state {
            Ok(state) => vec![reply(WireOp::FileState(state))],
            Err(code) => vec![wire_error(code, None)],
        };
        match env {
            Envelope::Session(msg) => match msg.op {
                WireOp::List {} => {
                    let sessions = core
                        .sessions
                        .iter()
                        .filter(|s| core.in_scope(&authority, s))
                        .map(|s| core.descriptor(s))
                        .collect();
                    let mut sent = vec![reply(WireOp::Sessions {
                        runtime_gen: core.runtime_gen.clone(),
                        runtime_epoch: 1,
                        seq: 1,
                        sessions,
                    })];
                    if authority.client_kind == ClientKind::Native {
                        let cards = core.cards.iter().cloned();
                        sent.extend(cards.map(|c| event(WireOp::ApprovalRequest(c))));
                    }
                    sent
                }
                WireOp::Acquire { binding, .. } => match self.grant(core, &binding) {
                    Ok((epoch, _)) => {
                        let mut b = binding.clone();
                        b.lease_epoch = Some(epoch);
                        vec![reply(WireOp::Lease {
                            binding: b,
                            ms_left: LEASE_MS,
                        })]
                    }
                    Err(e) => vec![wire_error(e, None)],
                },
                WireOp::FileOpen { binding, file } => {
                    let key = file_key(&binding.target.session_id, &file.file_id);
                    file_reply(core.file_open(&key, file))
                }
                WireOp::FilePut {
                    binding,
                    file_id,
                    offset,
                    data,
                } => {
                    let key = file_key(&binding.target.session_id, &file_id);
                    file_reply(core.file_put(&key, offset, &data))
                }
                WireOp::FileDrop { binding, file_id } => {
                    core.files
                        .remove(&file_key(&binding.target.session_id, &file_id));
                    file_reply(Ok(FileState {
                        file_id,
                        received: 0,
                        ready: false,
                    }))
                }
                WireOp::FileGet {
                    file_id, offset, ..
                } => match core.file_get(&file_id, offset) {
                    Ok(piece) => vec![reply(piece)],
                    Err(code) => vec![wire_error(code, None)],
                },
                WireOp::Submit {
                    binding,
                    request_id,
                    kind,
                    payload,
                    acquire,
                    deliver,
                    ..
                } => {
                    let text = payload["text"].as_str().unwrap_or_default();
                    if is_chat_command(text) || payload.get(wire::COMMAND_FIELD).is_some() {
                        let scope = authority.scope.as_ref();
                        if scope.is_some_and(|scope| !scope.may_command()) {
                            let why = commands::CHAT_NEEDS_ALL_FIVE;
                            return vec![wire_error(ErrorCode::Forbidden, Some(why))];
                        }
                        let own_device = authority.client_kind == ClientKind::Native;
                        let signed =
                            match read_chat_command(&payload, deliver.is_some(), own_device) {
                                Ok(signed) => signed,
                                Err(why) => {
                                    return vec![wire_error(ErrorCode::InvalidRequest, Some(why))];
                                }
                            };
                        let submit = ChatSubmit {
                            request_id: &request_id,
                            session_id: &binding.target.session_id,
                            process_gen: &binding.target.process_gen,
                            text,
                        };
                        let (list, who) = (&core.log, &authority.principal);
                        let channel_id = &core.attachments[&self.id].channel_id;
                        if let Some(signed) = signed
                            && let Err(refusal) = verify_chat_command(
                                list,
                                who,
                                &core.host_id,
                                channel_id,
                                &signed,
                                &submit,
                            )
                        {
                            return vec![refusal.to_error(Some(&id)).to_bytes()];
                        }
                    }
                    if let Some(files) = payload.get(wire::FILES_FIELD) {
                        let mut ids = wire::file_ids(files).unwrap_or_default();
                        if !check_file_ids(&ids) {
                            return vec![wire_error(ErrorCode::InvalidRequest, None)];
                        }
                        ids.retain(|id| {
                            let held = core.files.get(&file_key(&binding.target.session_id, id));
                            !held.is_some_and(HostFile::whole)
                        });
                        if !ids.is_empty() {
                            return vec![reply(WireOp::Error {
                                code: ErrorCode::FilesNotReady,
                                detail: None,
                                controller: None,
                                file_ids: ids,
                            })];
                        }
                    }
                    let mut closed = None;
                    if kind == ReceiptKind::Approval
                        && let Ok(answer) = ApprovalAnswer::parse(&payload)
                        && let Some(i) =
                            (core.cards.iter()).position(|c| c.approval_id == answer.approval_id)
                    {
                        if let Err(why) = core.cards[i].check(&answer) {
                            return vec![wire_error(ErrorCode::InvalidRequest, Some(why))];
                        }
                        core.cards.remove(i);
                        closed = Some(event(WireOp::ApprovalClosed {
                            approval_id: answer.approval_id,
                            reason: ApprovalCloseReason::AnsweredRemote,
                        }));
                    }
                    let mut lease = None;
                    if acquire == Some(true) && core.host_work && deliver.is_some() {
                        let waits = Receipt {
                            request_id: request_id.clone(),
                            target: binding.target.clone(),
                            kind,
                            state: ReceiptState::Accepted,
                            detail: None,
                            updated_at: core.now.wall_ms,
                            lease: None,
                            result: None,
                            task_id: None,
                            sender: None,
                        };
                        core.receipts.insert(request_id, waits.clone());
                        return vec![reply(WireOp::Receipt(waits))];
                    }
                    if acquire == Some(true) {
                        match self.grant(core, &binding) {
                            Ok((epoch, _)) => {
                                lease = Some(ReceiptLease {
                                    lease_epoch: epoch,
                                    ms_left: LEASE_MS,
                                })
                            }
                            Err(e) => return vec![wire_error(e, None)],
                        }
                    } else if kind != ReceiptKind::Approval {
                        let held = core.leases.get(&binding.target.session_id);
                        if held.map(|l| (l.conn, l.epoch))
                            != binding.lease_epoch.map(|e| (self.id, e))
                        {
                            return vec![wire_error(ErrorCode::StaleLease, None)];
                        }
                    }
                    let mut receipt = Receipt {
                        request_id: request_id.clone(),
                        target: binding.target.clone(),
                        kind,
                        state: ReceiptState::Accepted,
                        detail: None,
                        updated_at: core.now.wall_ms,
                        lease,
                        result: None,
                        task_id: None,
                        sender: None,
                    };
                    let accepted = reply(WireOp::Receipt(receipt.clone()));
                    receipt.state = ReceiptState::Completed;
                    // A `deliver: "queue"` as to a working agent: written,
                    // no turn of its own.
                    receipt.detail = Some(match deliver.as_deref() {
                        Some("queue") => "delivered while busy".into(),
                        _ => "done".into(),
                    });
                    receipt.lease = None;
                    core.receipts.insert(request_id, receipt.clone());
                    let mut sent = vec![accepted];
                    sent.extend(closed);
                    sent.push(event(WireOp::Receipt(receipt)));
                    sent
                }
                WireOp::Renew { binding } => {
                    let mono = core.now.mono_ms;
                    match core.leases.get_mut(&binding.target.session_id) {
                        Some(l) if l.conn == self.id && Some(l.epoch) == binding.lease_epoch => {
                            l.deadline_mono = mono + LEASE_MS;
                            vec![reply(WireOp::Lease {
                                binding,
                                ms_left: LEASE_MS,
                            })]
                        }
                        _ => vec![wire_error(ErrorCode::StaleLease, None)],
                    }
                }
                WireOp::Release { binding } => {
                    let session = binding.target.session_id.clone();
                    match core.leases.get(&session) {
                        Some(l) if l.conn == self.id && Some(l.epoch) == binding.lease_epoch => {
                            core.leases.remove(&session);
                            vec![reply(WireOp::LeaseReleased {})]
                        }
                        _ => vec![wire_error(ErrorCode::StaleLease, None)],
                    }
                }
                WireOp::ReceiptQuery {
                    binding,
                    request_ids,
                } => {
                    // Only that (in-scope, checked above) target's receipts.
                    let receipts = request_ids
                        .iter()
                        .filter_map(|r| core.receipts.get(r).cloned())
                        .filter(|r| r.target == binding.target)
                        .collect();
                    vec![reply(WireOp::Receipts { receipts })]
                }
                _ => vec![wire_error(ErrorCode::InvalidRequest, None)],
            },
            // Allowed terminal-v1/chat-v1 requests: the model has no
            // terminal or chat behind them.
            Envelope::Family(_) => Vec::new(),
        }
    }

    /// A lease for this connection: free, expired or its own.
    fn grant(&self, core: &mut HostCore, binding: &Binding) -> Result<(u64, String), ErrorCode> {
        let session = binding.target.session_id.clone();
        let mono = core.now.mono_ms;
        let a = &core.attachments[&self.id];
        if core.host_work {
            return Err(ErrorCode::LeaseHeld);
        }
        if let Some(l) = core.leases.get(&session)
            && l.conn != self.id
            && l.deadline_mono > mono
        {
            return Err(ErrorCode::LeaseHeld);
        }
        if let Some(l) = core.leases.get_mut(&session)
            && l.conn == self.id
        {
            return Ok((l.epoch, l.controller_session.clone()));
        }
        core.next_epoch += 1;
        let lease = Lease {
            conn: self.id,
            controller_session: a.controller_session.clone(),
            epoch: core.next_epoch,
            deadline_mono: mono + LEASE_MS,
        };
        let out = (lease.epoch, lease.controller_session.clone());
        core.leases.insert(session, lease);
        Ok(out)
    }
}

/// A family's error in the r8 host's shapes: terminal `error{terminal_id,
/// code, message}`, chat `error{conversationId, agentId, code, text}`.
fn family_error(family: &str, d: &Value, code: &str) -> Vec<u8> {
    let data = if family == "agentChat" {
        json!({"v": 1, "op": "error", "conversationId": d["conversationId"],
               "agentId": d["agentId"], "code": code, "text": code})
    } else {
        json!({"v": 1, "op": "error", "terminal_id": d["terminal_id"],
               "code": code, "message": code})
    };
    json!({"type": family, "data": data})
        .to_string()
        .into_bytes()
}

/// Distinct message ids within a process.
fn core_rand() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(1);
    N.fetch_add(1, Ordering::Relaxed)
}

/// The target a test client names (unused by the host model).
pub fn target(core: &HostCore, session: &HostSession) -> Target {
    Target {
        account_id: core.log.account_id().into(),
        atem_device_id: core.host_id.clone(),
        host_trust_gen: core.trust_gen,
        session_id: session.session_id.clone(),
        process_gen: session.process_gen.clone(),
    }
}
