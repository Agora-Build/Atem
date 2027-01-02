//! r9 admission on the host (atem-session-v1.md Appendix r9: §R9.6–§R9.8,
//! §R9.7a): the `atem-ch1` responder for every client channel the router
//! opens on Atem's link, carry before admission (§R9.3), principals with
//! scope and expiry (§R9.6, the `atem_client::principal` helpers), the
//! r9 `welcome`, `membership`/`membership_head`, `revoke_grant`,
//! `approval_seen`, and the fences: each attachment is fenced on its own
//! (its `attachment_gen`), a principal's attachments together (its §H
//! `control_gen`). An op of a feature the welcome doesn't list (such as
//! `host_enc_key_get` and `host_enc_key_new`, of `host.senders`, listed
//! with hosting on) is `unsupported_version`; with it listed, the two key
//! ops are served. With `host.unlock` listed (unlock
//! custody's carrier, session-v1 R9.15: the runtime's custody on a host with
//! a pinned list), `unlock_get` and `unlock_answer` of a custodian at the
//! committed head are handed to the runtime ([`UnlockCall`]), which holds
//! the unlock and answers them, and the unlock's hints are signed here
//! ([`R9Host::episode_opened`], [`R9Host::episodes_closed`]). The host's lock
//! state is in a native member's welcome, and each attached one is told when
//! it changes ([`R9Host::set_cred`]); while there is one, `host.creds` is
//! listed and its four requests go to the runtime the same way
//! ([`CredsCall`], R9.17).
//!
//! Sans-I/O. The transport seam is the channel envelope ([`envelope`]):
//! [`R9Host::link_up`]/[`R9Host::link_down`] for Atem's link, every
//! received envelope through [`R9Host::on_envelope`], and what Atem sends
//! drained with [`R9Host::flush`] (a `try_send` of envelope text that may
//! refuse when the link is full). What the transport must provide:
//!
//! - one ordered, reliable stream of JSON text messages per link
//!   generation, in both directions (Atem's existing outbound WebSocket);
//! - the router's `open` before a channel's first frame, and its `close`
//!   when the client goes away;
//! - a new link generation on every (re)authentication, and the drop of
//!   the old one (every channel on it closes);
//! - a bounded `try_send` (Atem queues per channel, bounded, and closes a
//!   channel that falls behind rather than dropping records).
//!
//! The session host (`SessionHost`) serves each admitted channel as an
//! attachment like any other: the runtime runs its effects, and hands the
//! messages for an r9 attachment back here ([`R9Host::deliver`]) to be
//! filtered by scope, sealed and queued.
//!
//! A `groups` scope (designs/groups.md §7) is compared with one copy
//! of the group each session belongs to, the session host's
//! ([`HostGroups`]): a request's authorization here, the filters of
//! [`R9Host::deliver`] and [`R9Host::deliver_family`] (the runtime passes
//! it) and the session host's own `session_changed` decisions.
#[cfg(test)]
mod commands_tests;
#[cfg(test)]
mod cred_request_tests;
#[cfg(test)]
mod creds_tests;
#[cfg(test)]
mod deny_text_tests;
pub mod envelope;
#[cfg(test)]
mod fixtures_tests;
#[cfg(test)]
mod hold_tests;
pub mod host_enc;
#[cfg(test)]
mod host_enc_rotation_tests;
#[cfg(test)]
mod host_enc_tests;
#[cfg(test)]
mod keys_tests;
#[cfg(test)]
mod needs_update_tests;
pub mod peek;
pub mod push;
#[cfg(test)]
mod push_tests;
#[cfg(test)]
mod recovery_wait_tests;
mod revoked;
pub mod route;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod unlock_tests;

use super::chat_command::{ChatCommand, Judged};
use super::host::{Attach, Effect, SessionHost};
use super::journal::Journal;
#[cfg(test)]
use super::membership::store;
use super::membership::store::Store;
use super::membership::{
    self, CarriageResult, Carried, DETAIL_NOT_RECONCILED, DETAIL_NOT_RECORDED, Fence, FenceReason,
    Hello as MHello, HostFences, Init as MInit, MembershipHost,
};
use super::wire::{self as r8, Envelope as R8Envelope, Op as R8Op};
use crate::paths::PairingPaths;
use atem_client::canonical::StrictValue;
use atem_client::channel::responder::{AwaitFinish, HostContext, InitLimiter, Responder};
use atem_client::channel::wire::{self as chwire, Frame};
use atem_client::channel::{Channel, ChannelError, ClearCode, Principal};
use atem_client::commands::{self, Command};
use atem_client::credentials::CredRequest;
use atem_client::membership::{Admission, HostNow, MemberStatus};
use atem_client::principal::{
    Authority, BrowserGrant, ClientKind, Denied, GRANT_ISSUED_AHEAD_MS, GRANT_MAX_LIFETIME_MS,
    Need, Op, Permission, Refusal, RevokedGrants, SessionRef, admission_error,
};
use atem_client::push::{KeyPlain, UnlockPlain};
use atem_client::session::commands::{COMMANDS_FEATURE, CommandsRequest};
use atem_client::session::load::Load;
use atem_client::session::r9::{
    self, Hello, PendingRecovery, R9_FEATURES, REVISION, SessionError, Welcome, code,
};
use atem_client::{KeyId, SoftwareKeys};
use envelope::{Event, Transport, reason};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// §R9.7a "Bounds".
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub open_channels: usize,
    pub handshakes: usize,
    pub queued_bytes: usize,
    pub unknown_handles: usize,
    /// `close`s refusing an `open` or a frame for an unknown handle, a
    /// second (together).
    pub unknown_closes_per_second: u32,
    /// `close`s queued outside any channel, at most.
    pub global_closes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            open_channels: 64,
            handshakes: 16,
            queued_bytes: 4 << 20,
            unknown_handles: 1024,
            unknown_closes_per_second: 16,
            global_closes: 1024,
        }
    }
}

/// The largest legal inner frame (a `finish`; a `rec` is 3 bytes shorter)
/// and `ct` (1 MiB + the 16-byte tag, base64url), §R9.7a.
pub const MAX_INNER_FRAME: usize = 1_398_162;
pub const MAX_CT_CHARS: usize = 1_398_123;
/// Approval ids remembered with their session (scope checks of
/// `approval_closed`).
const MAX_APPROVAL_SESSIONS: usize = 1024;

/// An opened channel waits this long for its `init` (as `accept` → `finish`).
const INIT_WAIT_MS: u64 = atem_client::channel::HANDSHAKE_STEP_MS;
/// `busy` detail when the device list was removed while the runtime ran.
const DETAIL_UNPAIRED: &str = "device list removed";
/// `busy` detail when the journal halted (r8 §I).
const DETAIL_JOURNAL_HALTED: &str = "journal halted; restart Atem";
/// `busy` when the session host runs under another identity than the list.
const DETAIL_IDENTITY: &str = "host identity differs from the device list";
/// The revoked grants journal (§R9.6), in the session journal's directory.
pub const REVOKED_GRANTS_FILE: &str = "revoked_grants";
/// `busy` for a browser while the revoked grants couldn't be read.
const DETAIL_REVOKED_UNREADABLE: &str = "revoked grants unreadable";
/// `busy` for a browser while the host's wall clock is below the revoked
/// grants' bound, `max(until, high_water)` (the clock went back).
const DETAIL_CLOCK_BACK: &str = "host clock went back";
/// `unauthorized` for a service a control record revoked on this host
/// (delegated host-work design I.5.5 step 2): its fenced attachments get it
/// before their close, and its later `hello`s.
pub const DETAIL_REVOKED: &str = "revoked";
/// `busy` for every service while the host's control state can't be
/// checked (damaged, or not loaded; ruling T35c): its `hello`s, and its
/// attachments closed when that state begins. The start check's text for the
/// same wait (host-work-v1 §11.6).
pub const DETAIL_UNCHECKED: &str = "revocations not yet checked";
/// `busy` for a service a control record holds on this host (a `hold` not
/// released since): its attachments get it before their close, and its later
/// `hello`s, until a `release`. The start check's text for its held tasks
/// (host-work-v1 §11.6).
pub const DETAIL_PAUSED: &str = "paused";

/// What the pairing directory vouches for, for the revoked grants (§R9.6).
pub struct PairingVouch {
    /// `pairing/revoked_floor`: a copy of the revoked grants' bound
    /// (`{"v":1,"until","high_water"}`, only ever raised), written before
    /// the journal's sidecar at every write that raises it.
    pub copy: PathBuf,
    /// With a pinned device list, the latest wall time the list vouches
    /// for (its clean checkpoint, the newest write in `pairing/`); `None`
    /// without one.
    pub pin_floor: Option<u64>,
}

/// Seeds the revoked-grants files when a device list is pinned (§R9.6):
/// the pairing's copy of the bound (`copy`), raised to the max of itself,
/// the journal's sidecar and `wall`, then the sidecar raised to the same
/// floor (or seeded with it), then an empty `revoked_grants` if the journal
/// has none, each durable. A pinned host then always has them, so their
/// loss is never read as a fresh host, and a re-pin over an existing
/// journal leaves the sidecar level with the copy. Damaged or lost journal
/// files (a host paired before) are kept as they are.
pub fn seed_revoked_journal(journal_dir: &Path, copy: &Path, wall: u64) -> std::io::Result<()> {
    let main = journal_dir.join(REVOKED_GRANTS_FILE);
    let sidecar = journal_dir.join(revoked::SIDECAR_FILE);
    let mut floor = revoked::Bound {
        until: 0,
        high_water: wall,
    };
    for path in [copy, sidecar.as_path()] {
        if let revoked::SidecarLoaded::Read(b) = revoked::load_sidecar(path) {
            floor = floor.max(b);
        }
    }
    if revoked::load_sidecar(copy) != revoked::SidecarLoaded::Read(floor) {
        revoked::write_atomic(copy, &revoked::encode_sidecar(floor), None)?;
    }
    // Then the journal's sidecar, to the same floor (never below the copy,
    // so a re-pin isn't read as a journal rolled back). A damaged or lost
    // one is left as it is (it fails closed at the next start).
    match revoked::load_sidecar(&sidecar) {
        revoked::SidecarLoaded::Read(b) => {
            if b != floor {
                revoked::write_atomic(&sidecar, &revoked::encode_sidecar(floor), None)?;
            }
            return Ok(());
        }
        revoked::SidecarLoaded::Unreadable => return Ok(()),
        revoked::SidecarLoaded::Missing => {}
    }
    if main.symlink_metadata().is_ok() || revoked::damaged_asides(journal_dir) {
        return Ok(());
    }
    revoked::write_atomic(&sidecar, &revoked::encode_sidecar(floor), None)?;
    revoked::write_atomic(&main, &revoked::encode(&BTreeMap::new(), None), None)
}

/// The host's `host_channel_key` behind a provider (plain, §R9.3).
pub struct HostKey {
    keys: SoftwareKeys,
    id: KeyId,
}

impl HostKey {
    pub fn new(seed: &[u8; 32]) -> Self {
        let mut keys = SoftwareKeys::new();
        let id = KeyId::new("host_channel_key");
        keys.insert_ed25519(id.clone(), seed);
        HostKey { keys, id }
    }

    /// The key's public half.
    pub fn public_key(&self) -> Option<atem_client::PublicKey> {
        use atem_client::KeyProvider;
        self.keys.public_key(&self.id).ok()
    }

    /// An `atem-envelope` this host signs as a host sender (delegated
    /// host-work II.4.2): `plain` sealed to `recipient_enc`, signed by this
    /// key (the shared core's `seal_envelope`).
    pub fn seal_envelope(
        &self,
        fields: &atem_client::host_mail::MailFields,
        plain: &atem_client::host_mail::EnvelopePlain,
        recipient_enc: &atem_client::PublicKey,
    ) -> atem_client::Result<atem_client::SignedObject> {
        atem_client::host_mail::seal_envelope(&self.keys, &self.id, fields, plain, recipient_enc)
    }

    /// An unlock custody copy the cred agent sealed (e2e-encryption.md
    /// "Unlock custody (#234)", "The signature"; plan ruling O2: the agent
    /// builds and seals the body, the runtime only signs it), signed by
    /// this key.
    pub fn sign_custody(
        &self,
        copy: &atem_client::custody::SealedCopy,
    ) -> atem_client::Result<atem_client::custody::CustodyObject> {
        copy.sign(&self.keys, &self.id)
    }

    /// An `atem-result` this host signs back to a host sender (delegated
    /// host-work II.4.4): an item's receipt sealed to `recipient_enc` (the
    /// shared core's `seal_result`).
    pub fn seal_result(
        &self,
        fields: &atem_client::host_mail::MailFields,
        receipt: &atem_client::session::items::Receipt,
        recipient_enc: &atem_client::PublicKey,
    ) -> atem_client::Result<atem_client::SignedObject> {
        atem_client::host_mail::seal_result(&self.keys, &self.id, fields, receipt, recipient_enc)
    }
}

impl std::fmt::Debug for HostKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HostKey")
    }
}

/// The runtime's device list, as admission sees it.
pub enum DeviceList<'a> {
    /// Not paired for r9: r9 is refused (`stale_target` at `init`).
    None,
    /// It exists but can't serve (damaged, unsynced, no host key): r9 is
    /// refused (`busy`), with why.
    Failed(&'a str),
    Open {
        m: &'a mut MembershipHost,
        key: &'a HostKey,
    },
}

/// The clocks: the session host's monotonic ms, and the host clock of
/// §R9.5 (wall time for expiry; its monotonic ms for channel timers). And the
/// boot-time counter in ms, which counts the machine's sleep.
#[derive(Debug, Clone)]
pub struct Now {
    pub mono: u64,
    pub host: HostNow,
    pub boot_ms: u64,
}

/// The group each session belongs to (its id; designs/groups.md §4),
/// which a service scope's `groups` are compared with (§7). `None` for a
/// session that belongs to none: it is out of such a scope.
pub trait SessionGroups {
    fn group(&self, session_id: &str) -> Option<&str>;
}

/// The session host's own copy of the group each session belongs to
/// (`SessionHost::session_group`): what [`R9Host::deliver`] filters the
/// registry and the rest of the session host's messages with, the copy the
/// session host decides its `session_changed` with, so a session a
/// snapshot lists is never one whose changes are held back, and a removal
/// reaches whoever saw the session.
pub struct HostGroups<'a, J: Journal>(pub &'a SessionHost<J>);

impl<J: Journal> SessionGroups for HostGroups<'_, J> {
    fn group(&self, session_id: &str) -> Option<&str> {
        self.0.session_group(session_id)
    }
}

/// No session belongs to a group: every `groups` scope leaves
/// sessions out. Tests.
#[cfg(test)]
pub struct NoGroups;

#[cfg(test)]
impl SessionGroups for NoGroups {
    fn group(&self, _: &str) -> Option<&str> {
        None
    }
}

/// What one call works on.
pub struct Parts<'a, J: Journal> {
    pub host: &'a mut SessionHost<J>,
    pub list: DeviceList<'a>,
    pub now: Now,
}

struct Attached {
    channel: Channel,
    attachment: String,
    authority: Authority,
    grant: Option<atem_client::SignedObject>,
    /// A native member's latest carriage (its `hello`'s, then each
    /// `membership` op's) left the host holding what it carried last (design
    /// I.5.8, "Native senders"): its tasks pass the revocation
    /// gate while this channel is open.
    caught_up: bool,
    /// When it was welcomed ([`Now::boot_ms`]).
    welcomed: u64,
    /// Its device sent `command_open` on a newer connection, and takes the
    /// answer as the truth: no statement that is read here later counts.
    ended: bool,
}

enum Phase {
    /// Opened; waiting for `init` until `deadline`.
    AwaitInit {
        deadline: u64,
    },
    AwaitFinish(AwaitFinish),
    Open(Box<Attached>),
    /// Atem closed it: what is queued goes, then the `close`.
    Closing,
}

struct Chan {
    transport: Transport,
    phase: Phase,
    queue: VecDeque<String>,
    queued: usize,
    /// Atem's `close` reason, sent once the queue drained.
    close: Option<&'static str>,
}

impl Chan {
    fn handshaking(&self) -> bool {
        matches!(self.phase, Phase::AwaitInit { .. } | Phase::AwaitFinish(_))
    }
}

/// What `atem status` shows of r9 admission.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct R9Status {
    pub link: bool,
    pub channels: usize,
    pub attachments: usize,
}

/// The r9 admission engine for one runtime (see the module docs).
pub struct HostWorkRequest {
    pub attachment: String,
    pub request: atem_client::session::host_work::Request,
}

/// A host-work request refused (host-work-v1 §7): its code, and the
/// `detail` its session `error` carries (none unless a refusal names one):
/// a fixed text, or one made for the refusal (a workspace's uncommitted
/// files and unpushed commits counted, `workspace_delete`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostWorkError {
    pub code: &'static str,
    pub detail: Option<std::borrow::Cow<'static, str>>,
}

impl From<&'static str> for HostWorkError {
    fn from(code: &'static str) -> Self {
        Self { code, detail: None }
    }
}

/// An unlock op of a custodian at the host's committed head (session-v1
/// R9.15, `host.unlock`), read strictly and checked here in
/// `host_enc_key_get`'s order (`unsupported_version`, `invalid_request`,
/// `forbidden`), waiting for the runtime, which holds the unlock and
/// answers it ([`R9Host::unlock_reply`]): `stale_target`, `unlock_pending`
/// or, once judged, `unlock_result`.
pub struct UnlockCall {
    pub attachment: String,
    /// The caller's device id: a custodian when it called.
    pub custodian: String,
    pub op: UnlockOp,
}

/// [`UnlockCall`]'s op.
pub enum UnlockOp {
    Get(atem_client::session::unlock::UnlockGet),
    Answer(Box<atem_client::session::unlock::UnlockAnswer>),
}

/// The most unlock calls waiting for the runtime (it takes them every
/// pass), and the most `host.creds` requests; one more is `busy`.
const MAX_UNLOCK_CALLS: usize = 64;

/// A request of `host.creds` by a custodian at the host's committed head
/// (session-v1 R9.17), read strictly and checked here in `unlock_get`'s
/// order, waiting for the runtime, which answers it
/// ([`R9Host::creds_reply`]).
pub struct CredsCall {
    pub attachment: String,
    pub request: atem_client::session::creds::CredsRequest,
}

/// A request of `host.commands` (session-v1 R9.19) by a device that may make
/// it at the host's committed head, read strictly and, where it is signed,
/// verified here. The runtime answers it ([`R9Host::send_commands`]).
pub struct CommandCall {
    pub attachment: String,
    pub device_id: String,
    pub request: CommandsRequest,
    /// What its statement says, if it has one.
    pub command: Option<Command>,
    /// How long before it came its channel was welcomed, the machine's sleep
    /// included.
    pub elapsed_ms: u64,
    /// Its device had sent `command_open` on a newer connection before.
    pub ended: bool,
}

/// A `!` command of the chat (session-v1 R9.19), judged here at the host's
/// committed head. The runtime lets it in (`runtime::command_pass`), before
/// the next message is read.
pub struct ChatCommandCall {
    pub attachment: String,
    /// The submit it came as.
    pub message: R8Envelope,
    pub command: ChatCommand,
    pub judged: Judged,
    /// As [`CommandCall`]'s.
    pub elapsed_ms: u64,
    pub ended: bool,
}

/// A `host.keys` op of a custodian at the host's committed head (K rotation
/// v2, session-v1 R9.16), read strictly and checked here in
/// `host_enc_key_get`'s order (`unsupported_version`, `invalid_request`,
/// `forbidden`, `busy` beyond [`atem_client::session::keys::MAX_KEY_CALLS`]
/// waiting), waiting for the runtime, which asks the cred agent and answers
/// it ([`R9Host::keys_reply`]): `key_info`, `key_put_result`, or `busy`
/// when the agent is unavailable.
pub struct KeysCall {
    pub attachment: String,
    /// The caller's device id: a custodian when it called.
    pub manager: String,
    pub op: KeysOp,
}

/// [`KeysCall`]'s op.
pub enum KeysOp {
    Get(atem_client::session::keys::KeyGet),
    Put(Box<atem_client::session::keys::KeyPut>),
}

pub struct R9Host {
    host_work_enabled: bool,
    /// Unlock custody's carrier (`host.unlock`, session-v1 R9.15): custody
    /// runs on this host (its gate, a pinned list), as the runtime says
    /// each pass ([`R9Host::set_unlock_feature`]).
    unlock: bool,
    /// The unlock ops waiting for the runtime, oldest first.
    unlock_calls: VecDeque<UnlockCall>,
    /// Hints signed by the pass for custodians promoted while an unlock is
    /// open, per unlock, not taken by the runtime yet.
    unlock_hinted: Vec<(String, Vec<String>)>,
    /// This host's lock state as its native members read it, none without a
    /// pinned list ([`R9Host::set_cred`]).
    cred: Option<atem_client::session::creds::CredState>,
    /// The `host.creds` requests waiting for the runtime, oldest first.
    creds_calls: VecDeque<CredsCall>,
    /// The `host.commands` requests waiting for the runtime.
    command_calls: VecDeque<CommandCall>,
    chat_commands: VecDeque<ChatCommandCall>,
    /// A custodian's channel was welcomed ([`R9Host::take_custodian_came`]).
    custodian_came: bool,
    /// K rotation v2's carrier (`host.keys`, session-v1 R9.16): served on a
    /// host with a pinned list, hosting on or off, as the runtime says each
    /// pass ([`R9Host::set_keys_feature`]).
    keys: bool,
    /// The key ops waiting for the runtime, oldest first.
    keys_calls: VecDeque<KeysCall>,
    /// Hints signed by the pass for custodians promoted while a key need's
    /// episode is open, per `need_id`, not taken by the runtime yet.
    key_hinted: Vec<(String, Vec<String>)>,
    host_work_requests: VecDeque<HostWorkRequest>,
    limits: Limits,
    /// The live link generation.
    link: Option<u64>,
    chans: BTreeMap<String, Chan>,
    by_attachment: HashMap<String, String>,
    /// Attachments that ended since [`R9Host::take_ended`].
    ended: Vec<String>,
    /// One `init` a second per link (§R9.7a: "per transport" is the link).
    limiter: InitLimiter,
    unknown: HashSet<String>,
    unknown_order: VecDeque<String>,
    /// (second, closes sent in it) for `unknown_channel`.
    unknown_rate: (u64, u32),
    unknown_dropped: u64,
    /// approval id → its session, from the requests delivered (in order).
    approval_sessions: HashMap<String, String>,
    approval_order: VecDeque<String>,
    /// `close`s queued outside any channel, in order: refusals (bounded by
    /// `global_closes` and the rate) and the `close{closed}`s of a restart
    /// (lifecycle closes, counted in `lifecycle`).
    global: VecDeque<(String, bool)>,
    /// Lifecycle closes in `global` (flagged `true` there): each holds its channel's slot until it
    /// is sent, so open channels plus these never pass `open_channels`.
    lifecycle: usize,
    /// Shared with the start check of browser grants' tasks
    /// ([`R9Host::revoked_grants`]).
    revoked: Arc<RevokedGrants>,
    revoked_until: BTreeMap<String, u64>,
    revoked_path: Option<PathBuf>,
    /// The bound's copy in `pairing/` (`revoked_floor`), outside the
    /// journal directory: it survives the loss of `runtime/`.
    pairing_copy: Option<PathBuf>,
    /// What that copy durably holds (only ever raised).
    copy_bound: revoked::Bound,
    /// The revoked-grants file couldn't be read (at this start, or at an
    /// earlier one whose record the file carries): browser grants are
    /// refused until it ends (`revoked::Quarantine::ended`). Fail closed.
    quarantine: Option<revoked::Quarantine>,
    /// The quarantine's record is durable in the file.
    quarantine_recorded: bool,
    /// A damaged file still at `revoked_path`, not kept aside yet.
    revoked_damaged: revoked::Damaged,
    /// A damaged sidecar (`revoked_quarantine`), not kept aside yet.
    sidecar_damaged: revoked::Damaged,
    /// The conservative bound durable in the sidecar (raised in memory
    /// only by a prune, written at the next write).
    bound: revoked::Bound,
    /// The clock-went-back refusal was logged (until it ends).
    clock_back_logged: bool,
    /// Monotonic time before which a failed record write isn't retried.
    quarantine_retry_at: u64,
    /// (approval id, device) pairs whose first `approval_seen` was taken.
    seen: HashSet<(String, String)>,
    /// The error a fenced principal's attachments get before their close.
    fence_errors: HashMap<String, SessionError>,
    /// The services a control record revoked on this host (design I.5.5
    /// step 2), as the runtime's committed control state has them: their
    /// `hello`s are refused.
    revoked_services: HashSet<String>,
    /// Of those, the ones [`R9Host::fence_revoked`] fenced in this run: a
    /// second fence of one with no attachment left does nothing (one §H
    /// fence per revoke).
    revoked_fenced: HashSet<String>,
    /// The host's control state can't be checked (damaged, or not loaded:
    /// ruling T35c): every service's `hello` is refused `busy`, as host work
    /// answers its requests.
    services_unchecked: bool,
    /// The services a control record holds on this host, as the runtime's
    /// committed control state has them: their `hello`s and requests are
    /// refused `busy`, `paused`.
    held_services: HashSet<String>,
    /// The `close` reason of an attachment the session host is about to
    /// close for a fence that ends its channel's lifetime (a service's or
    /// a browser grant's expiry): `expired`, not `closed`. Noted before the
    /// fence, gone at the end of the pass like `fence_errors`.
    closing: HashMap<String, &'static str>,
    /// Attachments whose channel Atem closed (overflow), for the session
    /// host to forget.
    dead: Vec<String>,
    /// The channel the link last refused (the next round starts after it).
    flush_cursor: Option<String>,
    /// Sealed push hints and seen for the relay (§R9.9).
    push: push::HostPush,
    /// The Station's messages to this host (host-work-v1 §11.4), as
    /// received, for the bridge's Station link (taken every pass).
    station_inbox: Vec<(String, Option<route::RouteContact>)>,
    /// Lines driven by the router's or the relay's input, rate-limited.
    input_log: LineLimit,
    /// The latest monotonic time seen (for lines without a clock at hand).
    last_mono: u64,
    /// Where the device-list store lives (the host encryption key's ops
    /// write there): the pairing paths and the journal directory.
    store_paths: Option<(PairingPaths, PathBuf)>,
    /// This host's display name, in every welcome that follows
    /// (designs/atem-identity.md; Atem's proposal, for Astation's
    /// agreement): set by the runtime at its start and at a `reload`.
    display_name: Option<atem_client::identity::DisplayName>,
    /// Tests: the next revoked-grants write "crashes" after this step.
    #[cfg(test)]
    pub(super) revoked_crash: Option<revoked::Step>,
    /// Tests: the next host-encryption-key write of a request fails here.
    #[cfg(test)]
    enc_fault: Option<store::Injected>,
}

fn log(line: &str) {
    eprintln!("atem runtime: r9: {line}");
}

/// `fact`'s device's `enc_key`, while it takes that hint: a native member at
/// `log`'s head holding `control` for a task's, `manage` for a message's.
/// None otherwise, with a line.
fn hint_recipient(
    log: &atem_client::membership::Membership,
    fact: &push::HintFact,
) -> Option<atem_client::PublicKey> {
    use atem_client::push::{astation_message_recipients, task_hint_recipient};
    let (key, role) = match fact.told {
        push::Told::Task(_) => (task_hint_recipient(log, &fact.device_id), "control"),
        push::Told::Message(_) => (
            astation_message_recipients(log)
                .into_iter()
                .find(|(device, _)| *device == fact.device_id)
                .map(|(_, key)| key),
            "manage",
        ),
    };
    if key.is_none() {
        eprintln!(
            "atem runtime: r9: push: task hint {}: {} is no recipient (no native member holding {role}); no hint",
            fact.hint_id, fact.device_id
        );
    }
    key
}

/// A native member holding `manage` at the head, with the key it was
/// admitted with (checked when each request is handled: roles change under
/// a live channel).
fn holds_manage(m: &MembershipHost, authority: &Authority) -> bool {
    authority
        .name()
        .strip_prefix("member:")
        .and_then(|device| m.membership().member(device))
        .is_some_and(|state| {
            state.status == MemberStatus::Active
                && state.member.is_manager()
                && state.member.auth_key == authority.key
        })
}

/// Whether `authority` is a native manager of the account now: an active
/// native member holding `manage` at the pinned list's head, with the key
/// it was admitted with (`host_launch_sign_in`, designs/agent-auth.md §3).
pub fn native_manager<J: Journal>(parts: &Parts<'_, J>, authority: &Authority) -> bool {
    match &parts.list {
        DeviceList::Open { m, .. } => holds_manage(m, authority),
        _ => false,
    }
}

/// At most this many input-driven lines per window (as `refusal_log`).
const INPUT_LOG_LINES: u32 = 20;
const INPUT_LOG_WINDOW_MS: u64 = 10_000;

/// A runtime.log rate limit for lines whose number the router or the relay
/// decides (refused envelopes, duplicate opens, closed channels, unmatched
/// acknowledgments): at most `INPUT_LOG_LINES` per `INPUT_LOG_WINDOW_MS`,
/// then one "… N more … suppressed" line when the next window starts.
#[derive(Debug, Default)]
struct LineLimit {
    window: u64,
    lines: u32,
    suppressed: u64,
    /// Lines written (tests: the bound holds).
    written: u64,
}

impl LineLimit {
    fn log(&mut self, now_ms: u64, line: impl FnOnce() -> String) {
        if now_ms >= self.window.saturating_add(INPUT_LOG_WINDOW_MS) || now_ms < self.window {
            if self.suppressed > 0 {
                log(&format!(
                    "… {} more input-driven line(s) suppressed",
                    self.suppressed
                ));
                self.written += 1;
            }
            self.window = now_ms;
            self.lines = 0;
            self.suppressed = 0;
        }
        if self.lines < INPUT_LOG_LINES {
            self.lines += 1;
            self.written += 1;
            log(&line());
        } else {
            self.suppressed += 1;
        }
    }
}

/// A Station's message to a host (host-work-v1 §11.4), by its `op`.
pub(crate) fn is_station_message(op: &str) -> bool {
    use atem_client::control::relay::op;
    [
        op::CONTROL_SYNC_RESULT,
        op::HEADS,
        op::MEMBERSHIP_FETCH_RESULT,
        op::CONTROL_SYNC_REFUSED,
        op::MEMBERSHIP_FETCH_REFUSED,
        op::CONTROL_ACK_REFUSED,
    ]
    .contains(&op)
}

/// Unlock custody's message the Station sends a host (e2e-encryption.md
/// "Unlock custody (#234)", "The Station"): the answer to its put, never
/// the host's own `custody_put`. The Station link takes it
/// ([`R9Host::relay_message_stamped`]).
pub(crate) fn is_custody_message_to_host(op: &str) -> bool {
    op == atem_client::control::relay::op::CUSTODY_PUT_RESULT
}

/// A mailbox message the Station sends a host (host-work-v1 §11.5): the
/// answers to its puts, syncs and dones, and their refusals; never the
/// host's own calls.
pub(crate) fn is_mailbox_message_to_host(op: &str) -> bool {
    use atem_client::host_mail::mailbox::op;
    [
        op::MAILBOX_STORED,
        op::MAILBOX_PUT_REFUSED,
        op::MAILBOX_SYNC_RESULT,
        op::MAILBOX_DONE_RESULT,
        op::MAILBOX_SYNC_REFUSED,
        op::MAILBOX_DONE_REFUSED,
    ]
    .contains(&op)
}

fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// A `hello` on a host paired during the account's recovery (#234 item
/// 2): `busy` with the wait's detail and, while it waits, the pending
/// recovery and when the host is usable on its clock (the fields
/// `recovery_pending` carries, which the shared core's reader takes on any
/// error: Atem's proposal, nothing an older reader refuses).
fn recovery_wait_error(
    wait: crate::session_protocol::membership::RecoveryWait,
    re: Option<&str>,
) -> SessionError {
    let mut e = error(code::BUSY, re, Some(wait.detail()));
    if let crate::session_protocol::membership::RecoveryWait::Waiting {
        entry_hash,
        effective_at,
    } = wait
    {
        e.entry_hash = Some(entry_hash);
        e.effective_at = Some(effective_at);
    }
    e
}

/// What a `hello` gets on a host whose device list is held at an action
/// its build doesn't know (designs/groups.md §8): `busy`, naming the
/// entry, so the client can say the host needs an update.
fn needs_update_error(
    at: &atem_client::membership::UnknownAction,
    re: Option<&str>,
) -> SessionError {
    SessionError {
        re: re.map(str::to_owned),
        ..SessionError::host_needs_update(at.clone())
    }
}

fn error(code: &str, re: Option<&str>, detail: Option<&str>) -> SessionError {
    SessionError {
        re: re.map(str::to_owned),
        detail: detail.map(str::to_owned),
        ..SessionError::new(code)
    }
}

/// The `close` reason for a channel step that failed (§R9.7a): a limit
/// reached (the lifetime, or 2^32 records or 2^36 bytes in a direction,
/// §R9.7 "Limits") ended the channel's life, `expired`; every other
/// failure (a gap, a replay, a failed tag) is `closed`.
fn close_reason(e: &ChannelError) -> &'static str {
    match e {
        ChannelError::Limit(_) => reason::EXPIRED,
        _ => reason::CLOSED,
    }
}

/// The features of an op a host may not serve, any one of which listed
/// serves it; the first is the one a refusal names: `host_enc_key_get` and
/// `host_enc_key_new` are `host.senders`'s and `host.native_mail`'s,
/// `unlock_get` and `unlock_answer` `host.unlock`'s (unlock custody,
/// session-v1 R9.15), `key_get` and `key_put` `host.keys`' (K rotation v2,
/// R9.16), `cred_requests`, `cred_answer`, `host_lock` and `unlock_begin`
/// `host.creds`' (R9.17), `commands_set`, `command_open`, `command_run`,
/// `command_stop` and `command_read` `host.commands`' (R9.19).
fn features_of(op: &str) -> Option<&'static [&'static str]> {
    use atem_client::session::host_work::{NATIVE_MAIL_FEATURE, SENDERS_FEATURE};
    use atem_client::session::unlock::UNLOCK_FEATURE;
    match op {
        "unlock_get" | "unlock_answer" => Some(&[UNLOCK_FEATURE]),
        "key_get" | "key_put" => Some(&[atem_client::session::keys::KEYS_FEATURE]),
        "cred_requests" | "cred_answer" | "host_lock" | "unlock_begin" => {
            Some(&[atem_client::session::creds::CREDS_FEATURE])
        }
        "host_enc_key_get" | "host_enc_key_new" => Some(&[SENDERS_FEATURE, NATIVE_MAIL_FEATURE]),
        op if CommandsRequest::is_op(op) => Some(&[COMMANDS_FEATURE]),
        _ => None,
    }
}

/// The session `error` a fence reason gives the fenced principal's
/// attachments (sent without `re`: the client closes, §R9.8).
fn fence_error(reason: FenceReason) -> SessionError {
    match reason {
        FenceReason::Removed => error(code::UNAUTHORIZED, None, Some("removed")),
        FenceReason::Revoked => error(code::UNAUTHORIZED, None, Some("roles changed")),
        FenceReason::HostRemoved => error(code::UNAUTHORIZED, None, Some("host removed")),
        FenceReason::Frozen => error(code::ACCOUNT_FROZEN, None, None),
        FenceReason::NotRecorded => error(code::BUSY, None, Some(DETAIL_NOT_RECORDED)),
    }
}

/// The details of an approval's answer whose text its principal may not send:
/// the text needs `prompt` (session-v1 §G, "Own words need `prompt`").
const DETAIL_DENY_TEXT: &str = "deny text needs the prompt permission";
const DETAIL_OWN_WORDS: &str = "own words need the prompt permission";

/// Why an approval's answer needs `prompt`, in a session-v1 `submit` of kind
/// `approval` or a chat-v1 `submit` with `approval`, as received: the `message`
/// of a `deny`, or a `text` in the `answers` to a question.
fn own_words(family: &str, data: &Value) -> Option<&'static str> {
    let answer = match family {
        "session"
            if data.get("op").and_then(Value::as_str) == Some("submit")
                && data.get("kind").and_then(Value::as_str) == Some("approval") =>
        {
            data.get("payload")?
        }
        "agentChat" if data.get("op").and_then(Value::as_str) == Some("submit") => {
            data.get("approval")?
        }
        _ => return None,
    };
    let given = |of: &Value, field: &str| of.get(field).is_some_and(|v| !v.is_null());
    match answer.get("decision")?.as_str()? {
        "deny" => given(answer, "message").then_some(DETAIL_DENY_TEXT),
        "answer" => {
            let mut answers = answer.get("answers")?.as_array()?.iter();
            answers
                .any(|a| given(a, "text"))
                .then_some(DETAIL_OWN_WORDS)
        }
        _ => None,
    }
}

/// The family error of a terminal-v1 or chat-v1 request (their r8 shapes).
fn family_error(family: &str, data: &Value, code: &str) -> Vec<u8> {
    let body = if family == "agentChat" {
        let mut body = serde_json::json!({"v": 1, "op": "error",
               "conversationId": data.get("conversationId"),
               "agentId": data.get("agentId"), "code": code, "text": code});
        if let Some(id) = data.get("requestId").filter(|_| data["op"] == "cancel") {
            body["requestId"] = id.clone();
        }
        body
    } else {
        serde_json::json!({"v": 1, "op": "error", "terminal_id": data.get("terminal_id"),
               "code": code, "message": code})
    };
    serde_json::json!({"type": family, "data": body})
        .to_string()
        .into_bytes()
}

impl Default for R9Host {
    fn default() -> Self {
        Self::new(Limits::default(), None)
    }
}

impl R9Host {
    pub fn enable_host_work(&mut self, enabled: bool) {
        self.host_work_enabled = enabled;
        if !self.host_work_enabled {
            self.push.drop_pending_tasks();
        }
    }

    /// Whether the welcome lists `host.unlock` and the unlock ops are
    /// served (session-v1 R9.15): unlock custody runs here (its gate on a
    /// host with a pinned list, `HostBridge::custody_runs`), set by the
    /// runtime each pass. Off, calls still waiting for the runtime are
    /// dropped (their unlock went with it).
    pub fn set_unlock_feature(&mut self, unlock: bool) {
        if !unlock {
            self.unlock_calls.clear();
            self.unlock_hinted.clear();
        }
        self.unlock = unlock;
    }

    /// Whether the welcome lists `host.keys` and the key ops are served (K
    /// rotation v2, session-v1 R9.16): a pinned list, set by the runtime
    /// each pass. Off, calls still waiting for the runtime are dropped.
    pub fn set_keys_feature(&mut self, keys: bool) {
        if !keys {
            self.keys_calls.clear();
            self.key_hinted.clear();
        }
        self.keys = keys;
    }

    /// This host's lock state (designs/credentials.md "Lock states"), set
    /// by the runtime while a list is pinned: `host.creds` is listed and
    /// served, a native member's welcome carries it, and each attached one is
    /// sent `cred_changed` when it is another than before. With none, calls
    /// still waiting for the runtime are dropped.
    pub fn set_cred(
        &mut self,
        cred: Option<atem_client::session::creds::CredState>,
        now_mono: u64,
    ) {
        if cred == self.cred {
            return;
        }
        let before = std::mem::replace(&mut self.cred, cred);
        let Some(cred) = &self.cred else {
            self.creds_calls.clear();
            return;
        };
        if before.is_none() {
            return;
        }
        let Ok(changed) = atem_client::session::creds::CredChanged::new(cred.clone()) else {
            return;
        };
        let changed = changed.to_json().to_string();
        let natives: Vec<String> = self
            .chans
            .values()
            .filter_map(|chan| match &chan.phase {
                Phase::Open(a) if a.authority.client_kind == ClientKind::Native => {
                    Some(a.attachment.clone())
                }
                _ => None,
            })
            .collect();
        for attachment in natives {
            self.seal_to(&attachment, changed.as_bytes(), now_mono);
        }
    }

    /// The features a welcome lists: the one source of what this host takes
    /// (an op of a feature not listed here is `unsupported_version`,
    /// session-v1 §A).
    pub(crate) fn advertised_features(&self) -> Vec<String> {
        let mut features: Vec<String> = crate::session_protocol::revision::FEATURES
            .iter()
            .map(|f| f.to_string())
            .collect();
        features.extend(R9_FEATURES.iter().map(|f| f.to_string()));
        // Commands of the owner (session-v1 R9.19); whether they are on is
        // the `commands` event's to say.
        features.push(COMMANDS_FEATURE.to_owned());
        if self.host_work_enabled {
            features.extend([
                atem_client::session::host_work::LAUNCH_FEATURE.to_owned(),
                atem_client::session::host_work::WORK_FEATURE.to_owned(),
                atem_client::session::host_work::REPLY_FEATURE.to_owned(),
                atem_client::session::items::MESSAGES_FEATURE.to_owned(),
                // For a native member holding `manage`, asked on each request
                // (designs/messages-and-tasks.md §12).
                atem_client::session::items::ACTIVITY_FEATURE.to_owned(),
                // For a native member holding `control` (§16 there).
                atem_client::session::items::SCHEDULES_FEATURE.to_owned(),
                atem_client::session::attachments::FEATURE.to_owned(),
                // `host_launch`'s required `workspace`
                // (designs/agent-workspaces.md §4): a client sends a launch
                // only to a host that lists it.
                atem_client::session::workspace::WORKSPACES_FEATURE.to_owned(),
                // Sign-in modes and models (designs/agent-auth.md §3).
                atem_client::session::host_work::AGENT_OPTIONS_FEATURE.to_owned(),
                // A host that reads natives' sealed objects from its native
                // mailbox: a phone may seal to it while it is offline
                // (designs/offline-tasks.md §3.1, §7.1).
                atem_client::session::host_work::NATIVE_MAIL_FEATURE.to_owned(),
                // `work_interrupt`'s `rollback` (owner decision 2026-12-15).
                atem_client::session::host_work::INTERRUPT_ROLLBACK_FEATURE.to_owned(),
                // A native task's `task_status` push hints to its sender
                // (designs/offline-tasks.md §4.4).
                atem_client::session::host_work::TASK_HINTS_FEATURE.to_owned(),
                atem_client::session::host_work::SENDERS_FEATURE.to_owned(),
            ]);
        }
        // Unlock custody's carrier (session-v1 R9.15), hosting on or off:
        // a custodian unlocks this host's keys, not its agents.
        if self.unlock {
            features.push(atem_client::session::unlock::UNLOCK_FEATURE.to_owned());
        }
        // K rotation v2's carrier (session-v1 R9.16), hosting on or off: a
        // custodian hands this host the account's key, not its agents' work.
        if self.keys {
            features.push(atem_client::session::keys::KEYS_FEATURE.to_owned());
        }
        // The host's lock state and its requests (session-v1 R9.17), on
        // every host with a pinned list.
        if self.cred.is_some() {
            features.push(atem_client::session::creds::CREDS_FEATURE.to_owned());
        }
        features
    }

    pub fn take_host_work(&mut self) -> Vec<HostWorkRequest> {
        self.host_work_requests.drain(..).collect()
    }

    pub fn current_work_authority<J: Journal>(
        &self,
        attachment: &str,
        parts: &Parts<'_, J>,
    ) -> Option<Authority> {
        let handle = self.by_attachment.get(attachment)?;
        let Phase::Open(a) = &self.chans.get(handle)?.phase else {
            return None;
        };
        let DeviceList::Open { m, .. } = &parts.list else {
            return None;
        };
        if m.is_frozen()
            || m.held().is_some()
            || m.needs_update().is_some()
            || m.faulted().is_some()
            || parts.host.journal_halted()
            || parts.now.host.mono_ms >= a.channel.deadline_ms()
        {
            return None;
        }
        let ctx = parts.host.context();
        if a.authority.client_kind == ClientKind::Browser
            && (self.quarantine.is_some()
                || parts.now.host.wall_ms < self.bound.high_water.max(self.bound.until))
        {
            return None;
        }
        let fresh = Authority::resolve(
            m.membership(),
            &a.authority.principal,
            a.grant.as_ref(),
            &ctx.atem_device_id,
            ctx.host_trust_gen,
            &parts.now.host,
            &|id| self.revoked.contains(id, parts.now.host.wall_ms),
        )
        .ok()?;
        if fresh.key != a.authority.key {
            return None;
        }
        Some(fresh)
    }

    pub fn host_work_reply(
        &mut self,
        attachment: &str,
        request: &atem_client::session::host_work::Request,
        result: Result<atem_client::session::host_work::ResultBody, HostWorkError>,
        now: u64,
    ) {
        let Some(handle) = self.by_attachment.get(attachment) else {
            return;
        };
        let Some(Phase::Open(a)) = self.chans.get(handle).map(|c| &c.phase) else {
            return;
        };
        let bytes = match result {
            Ok(body) => atem_client::session::host_work::result(
                &new_id(),
                request.id(),
                request.host(),
                attachment,
                a.channel.channel_id(),
                body,
            )
            .to_string()
            .into_bytes(),
            Err(e) => error(e.code, Some(request.id()), e.detail.as_deref()).to_bytes(),
        };
        self.seal_to(attachment, &bytes, now);
    }

    /// `activity_changed` on `attachment` (designs/messages-and-tasks.md
    /// §12): what the runtime sends there after an answered `activity_list`.
    /// Nothing when the attachment is gone.
    pub fn activity_changed(
        &mut self,
        attachment: &str,
        entry: atem_client::session::items::Entry,
        now: u64,
    ) {
        let changed = atem_client::session::items::ActivityChanged {
            id: new_id(),
            entry,
        };
        self.seal_to(attachment, changed.to_json().to_string().as_bytes(), now);
    }

    /// `schedule_changed` on `attachment` (§16.5 there): what the runtime
    /// sends there after an answered `schedule_list`. Nothing when the
    /// attachment is gone.
    pub fn schedule_changed(
        &mut self,
        attachment: &str,
        schedule: atem_client::session::items::Schedule,
        now: u64,
    ) {
        let changed = atem_client::session::items::ScheduleChanged {
            id: new_id(),
            schedule,
        };
        self.seal_to(attachment, changed.to_json().to_string().as_bytes(), now);
    }

    /// An engine with these bounds; revoked grants are journaled in
    /// `journal_dir/revoked_grants` (none: memory only, tests).
    pub fn new(limits: Limits, journal_dir: Option<&Path>) -> Self {
        Self::with_pairing(limits, journal_dir, None)
    }

    /// [`R9Host::new`] on a host with a pairing directory: the revoked
    /// grants' bound is also kept in `pairing.copy` (see [`PairingVouch`]),
    /// and with a pinned list, finding none of the revoked-grants files
    /// means they were lost (the journal directory removed), never a fresh
    /// host: browsers are quarantined from the pairing's floor.
    pub fn with_pairing(
        limits: Limits,
        journal_dir: Option<&Path>,
        pairing: Option<PairingVouch>,
    ) -> Self {
        let revoked_path = journal_dir.map(|d| d.join(REVOKED_GRANTS_FILE));
        let mut host = R9Host {
            host_work_enabled: false,
            unlock: false,
            unlock_calls: VecDeque::new(),
            unlock_hinted: Vec::new(),
            cred: None,
            creds_calls: VecDeque::new(),
            command_calls: VecDeque::new(),
            chat_commands: VecDeque::new(),
            custodian_came: false,
            keys: false,
            keys_calls: VecDeque::new(),
            key_hinted: Vec::new(),
            host_work_requests: VecDeque::new(),
            limits,
            link: None,
            chans: BTreeMap::new(),
            by_attachment: HashMap::new(),
            ended: Vec::new(),
            limiter: InitLimiter::new(),
            unknown: HashSet::new(),
            unknown_order: VecDeque::new(),
            unknown_rate: (0, 0),
            unknown_dropped: 0,
            approval_sessions: HashMap::new(),
            approval_order: VecDeque::new(),
            global: VecDeque::new(),
            lifecycle: 0,
            revoked: Default::default(),
            revoked_until: BTreeMap::new(),
            revoked_path,
            quarantine: None,
            quarantine_recorded: false,
            revoked_damaged: revoked::Damaged::default(),
            sidecar_damaged: revoked::Damaged::default(),
            bound: revoked::Bound::default(),
            pairing_copy: pairing.as_ref().map(|p| p.copy.clone()),
            copy_bound: revoked::Bound::default(),
            clock_back_logged: false,
            quarantine_retry_at: 0,
            seen: HashSet::new(),
            fence_errors: HashMap::new(),
            revoked_services: HashSet::new(),
            revoked_fenced: HashSet::new(),
            services_unchecked: false,
            held_services: HashSet::new(),
            closing: HashMap::new(),
            dead: Vec::new(),
            flush_cursor: None,
            push: push::HostPush::default(),
            station_inbox: Vec::new(),
            input_log: LineLimit::default(),
            last_mono: 0,
            store_paths: None,
            display_name: None,
            #[cfg(test)]
            revoked_crash: None,
            #[cfg(test)]
            enc_fault: None,
        };
        host.load_revoked(pairing.and_then(|p| p.pin_floor));
        host
    }

    /// This host's display name for the welcomes that follow, a native
    /// member's (none: the welcome carries none). A channel already
    /// welcomed keeps what it was told.
    pub fn set_display_name(&mut self, name: Option<atem_client::identity::DisplayName>) {
        self.display_name = name;
    }

    /// The display name the next welcomes carry.
    #[cfg(test)]
    pub(crate) fn display_name(&self) -> Option<&atem_client::identity::DisplayName> {
        self.display_name.as_ref()
    }

    /// Where the device-list store is (the host encryption key's ops write
    /// there).
    pub fn set_store_paths(&mut self, pairing: PairingPaths, journal_dir: PathBuf) {
        self.store_paths = Some((pairing, journal_dir));
    }

    /// Tests: the next host-encryption-key write of a `host_enc_key_get`
    /// fails at `fault`.
    #[cfg(test)]
    pub fn inject_enc_fault(&mut self, fault: store::Injected) {
        self.enc_fault = Some(fault);
    }

    /// Input-driven runtime.log lines written so far (tests: the rate
    /// limit holds).
    #[cfg(test)]
    pub fn input_lines_written(&self) -> u64 {
        self.input_log.written
    }

    pub fn status(&self) -> R9Status {
        R9Status {
            link: self.link.is_some(),
            channels: self.chans.len(),
            attachments: self.by_attachment.len(),
        }
    }

    /// The r9 attachments (debug builds: the fixture state dump).
    #[cfg(any(test, debug_assertions))]
    pub fn attachment_ids(&self) -> Vec<String> {
        self.by_attachment.keys().cloned().collect()
    }

    /// A channel is mid-admission (its handshake runs): the broker doesn't
    /// reconnect the link under it to prove its route (§R9.7b).
    pub fn admitting(&self) -> bool {
        self.chans.values().any(Chan::handshaking)
    }

    /// Whether `att` is an r9 attachment (its messages go back here).
    pub fn owns(&self, att: &str) -> bool {
        self.by_attachment.contains_key(att)
    }

    /// Design I.5.8 ("Native senders"): `principal` (a native member, with
    /// the auth key `key`, its raw bytes) holds an open channel whose
    /// `hello` carriage brought this host up to the native's own head: its
    /// tasks pass the revocation gate while it lasts. (The
    /// runtime reads them all at once, `caught_up_natives`.)
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn native_caught_up(&self, principal: &str, key: &[u8]) -> bool {
        self.chans.values().any(|c| match &c.phase {
            Phase::Open(a) => {
                a.caught_up
                    && a.authority.client_kind == ClientKind::Native
                    && a.authority.name() == principal
                    && a.authority.key.as_bytes() == key
            }
            _ => false,
        })
    }

    /// Every native member [`R9Host::native_caught_up`] holds for, with
    /// the key of its channel.
    pub fn caught_up_natives(&self) -> Vec<(String, Vec<u8>)> {
        self.chans
            .values()
            .filter_map(|c| match &c.phase {
                Phase::Open(a) if a.caught_up && a.authority.client_kind == ClientKind::Native => {
                    Some((a.authority.name(), a.authority.key.as_bytes().to_vec()))
                }
                _ => None,
            })
            .collect()
    }

    /// The revoked browser grants, for the start check of their tasks: none
    /// while they couldn't be read (the quarantine), when nobody knows
    /// whether a grant was revoked.
    pub fn revoked_grants(&self) -> Option<Arc<RevokedGrants>> {
        self.quarantine.is_none().then(|| self.revoked.clone())
    }

    /// The r9 attachments, with their principals.
    pub fn attachments(&self) -> Vec<(String, String)> {
        self.chans
            .values()
            .filter_map(|c| match &c.phase {
                Phase::Open(a) => Some((a.attachment.clone(), a.authority.name())),
                _ => None,
            })
            .collect()
    }

    /// The attachments that ended since the last call, however they did.
    pub fn take_ended(&mut self) -> Vec<String> {
        std::mem::take(&mut self.ended)
    }

    // ── The link ──

    /// Atem's link authenticated (generation `link_gen`): channels may
    /// open. Anything of an earlier link is gone already
    /// ([`R9Host::link_down`]).
    pub fn link_up<J: Journal>(&mut self, link_gen: u64, parts: &mut Parts<'_, J>) -> Vec<Effect> {
        let mut effects = Vec::new();
        if self.link.is_some_and(|g| g != link_gen) {
            effects = self.link_down(parts);
        }
        if self.link.is_none() {
            self.link = Some(link_gen);
            self.limiter = InitLimiter::new();
            self.unknown.clear();
            self.unknown_order.clear();
            // §R9.9: everything unacknowledged goes again at a reconnect
            // (to the recipients at the head).
            self.push_recipients(parts);
            self.push
                .link_up(push_suppressed(parts), parts.now.host.wall_ms);
            // The tasks' facts kept while the link was down: signed now, as
            // room allows (the rest wait for it, `sign_waiting_tasks`).
            self.sign_waiting_tasks(parts);
        }
        effects
    }

    /// Atem's link dropped: every channel on it closes and its attachment
    /// is fenced (no lease is carried; §R9.7a 6). Nothing is sent.
    pub fn link_down<J: Journal>(&mut self, parts: &mut Parts<'_, J>) -> Vec<Effect> {
        let had_link = self.link.is_some();
        let effects = self.end_channels(parts);
        self.global.clear();
        self.lifecycle = 0;
        if had_link {
            log("the link dropped; every channel on it closed");
        }
        effects
    }

    /// Every channel ends and its attachment is fenced; the link is no
    /// longer up. What is queued outside a channel is the caller's.
    fn end_channels<J: Journal>(&mut self, parts: &mut Parts<'_, J>) -> Vec<Effect> {
        let mut effects = Vec::new();
        for (_, chan) in std::mem::take(&mut self.chans) {
            if let Phase::Open(a) = chan.phase {
                effects.extend(parts.host.disconnect(&a.attachment));
            }
        }
        self.ended
            .extend(self.by_attachment.drain().map(|(att, _)| att));
        self.unknown.clear();
        self.unknown_order.clear();
        self.link = None;
        self.push.link_down();
        effects
    }

    /// The link generation ends while the socket stays up (the link no
    /// longer carries channels, e.g. a Station switch's block; never an
    /// unchanged re-authentication, §R9.7a 6 as amended): every channel
    /// ends as in [`R9Host::restart`], and its closes (with those
    /// already queued) are handed to `send` now, before anything of a new
    /// generation. Whatever the socket doesn't take now is dropped and
    /// counted: a handle is scoped to its generation (§R9.7a "Scope of a
    /// handle"), so a late close could end a new channel that reused it.
    /// The caller brings the new generation up ([`R9Host::link_up`]).
    pub fn end_generation<J: Journal>(
        &mut self,
        parts: &mut Parts<'_, J>,
        send: &mut dyn FnMut(String) -> bool,
    ) -> Vec<Effect> {
        let effects = self.restart(parts);
        self.flush_closes(send);
        let left = std::mem::take(&mut self.global).len();
        self.lifecycle = 0;
        if left > 0 {
            self.unknown_dropped += left as u64;
            log(&format!(
                "{left} close(s) of an ended link generation dropped (the link was backed up)"
            ));
        }
        effects
    }

    // ── Envelopes in ──

    /// One envelope from the router (§R9.7a).
    pub fn on_envelope<J: Journal>(&mut self, text: &str, parts: &mut Parts<'_, J>) -> Vec<Effect> {
        if self.link.is_none() {
            return Vec::new();
        }
        let mono = parts.now.host.mono_ms;
        self.last_mono = mono;
        let event = match envelope::parse(text) {
            Ok(event) => event,
            Err(refused) => {
                self.input_log.log(mono, || {
                    format!("refused an envelope ({})", refused.reason())
                });
                if let Some(handle) = refused.channel().map(str::to_owned) {
                    return self.fail(&handle, refused.reason(), parts);
                }
                return Vec::new();
            }
        };
        match event {
            Event::Open { channel, transport } => {
                self.open(channel, transport, parts);
                Vec::new()
            }
            Event::Close { channel, reason } => {
                // A reason of the router's own is named in runtime.log
                // (R9.7a; a suspension's, the delegated host-work design
                // III.5); any other reads as a plain router close.
                if let Some(why) = reason
                    .as_deref()
                    .filter(|r| envelope::reason::ROUTER.contains(r))
                    && self.chans.contains_key(&channel)
                {
                    self.input_log
                        .log(mono, || format!("the router closed a channel ({why})"));
                }
                self.router_closed(&channel, parts)
            }
            Event::Frame { channel, frame } => {
                if !self.chans.contains_key(&channel) {
                    self.unknown_frame(&channel, parts.now.host.mono_ms);
                    return Vec::new();
                }
                self.on_frame(&channel, &frame, parts)
            }
        }
    }

    fn open<J: Journal>(&mut self, handle: String, transport: Transport, parts: &Parts<'_, J>) {
        if self.chans.contains_key(&handle) {
            // Never replaces a live handshake, keys or attachment.
            self.input_log.log(parts.now.host.mono_ms, || {
                format!(
                    "ignored a duplicate open of a live channel ({})",
                    transport.as_str()
                )
            });
            return;
        }
        let handshakes = self.chans.values().filter(|c| c.handshaking()).count();
        // A restart's pending `close{closed}` still holds its channel's
        // slot (§R9.7a "Overload"): opens wait for the link to take it.
        if self.chans.len() + self.lifecycle >= self.limits.open_channels
            || handshakes >= self.limits.handshakes
        {
            self.refuse_outside(&handle, reason::BUSY, parts.now.host.mono_ms);
            return;
        }
        if self.unknown.remove(&handle) {
            self.unknown_order.retain(|h| *h != handle);
        }
        self.chans.insert(
            handle,
            Chan {
                transport,
                phase: Phase::AwaitInit {
                    deadline: parts.now.host.mono_ms + INIT_WAIT_MS,
                },
                queue: VecDeque::new(),
                queued: 0,
                close: None,
            },
        );
    }

    /// The router closed `handle`: that channel ends (its attachment is
    /// fenced); nothing answers a close.
    fn router_closed<J: Journal>(&mut self, handle: &str, parts: &mut Parts<'_, J>) -> Vec<Effect> {
        let Some(chan) = self.chans.remove(handle) else {
            return Vec::new();
        };
        match chan.phase {
            Phase::Open(a) => {
                self.by_attachment.remove(&a.attachment);
                self.ended.push(a.attachment.clone());
                parts.host.disconnect(&a.attachment)
            }
            _ => Vec::new(),
        }
    }

    /// A frame for a handle Atem doesn't hold: one `unknown_channel` close
    /// per handle per link, at most 16 a second (§R9.7a 3).
    fn unknown_frame(&mut self, handle: &str, now_mono: u64) {
        if self.unknown.contains(handle) {
            return;
        }
        if self.unknown_order.len() >= self.limits.unknown_handles {
            // Remembers no more: dropped, never a second close (§R9.7a 3).
            self.dropped("frames for unknown channels");
            return;
        }
        if self.refuse_outside(handle, reason::UNKNOWN_CHANNEL, now_mono) {
            self.unknown.insert(handle.to_string());
            self.unknown_order.push_back(handle.to_string());
        }
    }

    /// A `close` outside any channel (a refused `open`, an unknown handle):
    /// at most 16 a second and 1024 queued (§R9.7a "Bounds"); beyond either
    /// dropped and counted. Whether it was queued.
    fn refuse_outside(&mut self, handle: &str, why: &'static str, now_mono: u64) -> bool {
        let second = now_mono / 1000;
        if self.unknown_rate.0 != second {
            self.unknown_rate = (second, 0);
        }
        if self.unknown_rate.1 >= self.limits.unknown_closes_per_second
            || self.global.len() - self.lifecycle >= self.limits.global_closes
        {
            self.dropped("refusals outside a channel");
            return false;
        }
        self.unknown_rate.1 += 1;
        self.global
            .push_back((envelope::close(handle, Some(why)), false));
        true
    }

    fn dropped(&mut self, what: &str) {
        self.unknown_dropped += 1;
        if self.unknown_dropped.is_power_of_two() {
            log(&format!("{} {what} dropped so far", self.unknown_dropped));
        }
    }

    /// Tests: the fixture runners connect clients back to back; the
    /// per-link `init` rate is checked by the engine tests and the envelope
    /// fixtures. Debug builds: the real runtime's fixture hook
    /// (`ATEM_TEST_NO_INIT_LIMIT`).
    #[cfg(any(test, debug_assertions))]
    pub fn reset_init_limiter(&mut self) {
        self.limiter = InitLimiter::new();
    }

    /// `close`s queued outside any channel (tests: the bound holds).
    #[cfg(test)]
    pub fn queued_closes(&self) -> usize {
        self.global.len()
    }

    /// Bytes of the `close`s queued outside any channel (tests: the bound
    /// holds).
    #[cfg(test)]
    pub fn queued_close_bytes(&self) -> usize {
        self.global.iter().map(|(t, _)| t.len()).sum()
    }

    /// Restart closes not yet taken by the link (tests).
    #[cfg(test)]
    pub fn pending_lifecycle_closes(&self) -> usize {
        self.lifecycle
    }

    /// Hands the closes queued outside a channel to `send`, in order;
    /// false when it refused one (the rest waits).
    fn flush_closes(&mut self, send: &mut dyn FnMut(String) -> bool) -> bool {
        while let Some((text, lifecycle)) = self.global.pop_front() {
            if !send(text.clone()) {
                self.global.push_front((text, lifecycle));
                return false;
            }
            if lifecycle {
                self.lifecycle -= 1;
            }
        }
        true
    }

    /// Ends every channel while the socket stays up (a re-pin, an unpair, a
    /// re-authentication under another host identity; an unchanged one
    /// keeps them, §R9.7a 6 as amended): as [`R9Host::link_down`], but the
    /// closes already queued stay and a `close{closed}` is queued for each
    /// live handle (past the outside-channel bounds: they end channels the
    /// router holds open), all sent on the same socket (§R9.7a 6). Each
    /// such close holds its channel's slot until the link takes it, so
    /// across any number of restarts at most 64 are pending (opens are
    /// refused `busy` while the slots are taken). The caller brings the
    /// link up again.
    pub fn restart<J: Journal>(&mut self, parts: &mut Parts<'_, J>) -> Vec<Effect> {
        let live: Vec<String> = self.chans.keys().cloned().collect();
        let effects = self.end_channels(parts);
        if !live.is_empty() {
            log(&format!(
                "every channel ended ({}); the link stays up",
                live.len()
            ));
        }
        // Each holds its channel's slot until sent (see `open`): at most
        // `open_channels` are ever pending, however many restarts come.
        self.lifecycle += live.len();
        self.global.extend(
            live.iter()
                .map(|h| (envelope::close(h, Some(reason::CLOSED)), true)),
        );
        effects
    }

    /// Closes `handle` now with `reason` (no record first); its attachment,
    /// if any, is fenced.
    fn fail<J: Journal>(
        &mut self,
        handle: &str,
        why: &'static str,
        parts: &mut Parts<'_, J>,
    ) -> Vec<Effect> {
        let Some(chan) = self.chans.get_mut(handle) else {
            return Vec::new();
        };
        let phase = std::mem::replace(&mut chan.phase, Phase::Closing);
        chan.queue.clear();
        chan.queued = 0;
        chan.close.get_or_insert(why);
        match phase {
            Phase::Open(mut a) => {
                a.channel.close();
                self.by_attachment.remove(&a.attachment);
                self.ended.push(a.attachment.clone());
                parts.host.disconnect(&a.attachment)
            }
            _ => Vec::new(),
        }
    }

    /// An envelope of `handle` was refused unread (the broker's inbox was
    /// full: `busy`; over its bound: `too_large`): that channel closes,
    /// never short of a frame.
    pub fn refuse_unread<J: Journal>(
        &mut self,
        handle: &str,
        why: &'static str,
        parts: &mut Parts<'_, J>,
    ) -> Vec<Effect> {
        if self.chans.contains_key(handle) {
            return self.fail(handle, why, parts);
        }
        self.refuse_outside(handle, why, parts.now.host.mono_ms);
        Vec::new()
    }

    /// Sends `frame` (an `atem-ch1` frame's bytes) on `handle`, then closes
    /// it with `why`.
    fn reply_and_close(&mut self, handle: &str, frame: Option<Vec<u8>>, why: &'static str) {
        if let Some(chan) = self.chans.get_mut(handle) {
            chan.phase = Phase::Closing;
            if let Some(frame) = frame {
                let text = envelope::frame(handle, &frame);
                chan.queued += text.len();
                chan.queue.push_back(text);
            }
            chan.close.get_or_insert(why);
        }
    }

    fn on_frame<J: Journal>(
        &mut self,
        handle: &str,
        frame: &[u8],
        parts: &mut Parts<'_, J>,
    ) -> Vec<Effect> {
        if inner_too_large(frame) {
            self.input_log.log(parts.now.host.mono_ms, || {
                "a channel's frame is over the inner-frame bound; closed (too_large)".into()
            });
            return self.fail(handle, reason::TOO_LARGE, parts);
        }
        let chan = self.chans.get_mut(handle).expect("checked");
        let phase = std::mem::replace(&mut chan.phase, Phase::Closing);
        match phase {
            Phase::Closing => {
                // Atem is closing it: anything more is dropped.
                chan.phase = Phase::Closing;
                Vec::new()
            }
            Phase::AwaitInit { .. } => {
                self.on_init(handle, frame, parts);
                Vec::new()
            }
            Phase::AwaitFinish(await_finish) => self.on_finish(handle, await_finish, frame, parts),
            Phase::Open(mut a) => {
                let plain = match a.channel.open(frame, parts.now.host.mono_ms) {
                    Ok(plain) => plain,
                    Err(e) => {
                        // A gap, replay, failed tag or wrong direction: that
                        // channel closes without a reply (§R9.7 "Records").
                        let mono = parts.now.host.mono_ms;
                        self.input_log
                            .log(mono, || format!("a channel closed: {}", e.code()));
                        let chan = self.chans.get_mut(handle).expect("checked");
                        chan.phase = Phase::Open(a);
                        return self.fail(handle, close_reason(&e), parts);
                    }
                };
                let attachment = a.attachment.clone();
                let authority = a.authority.clone();
                self.chans.get_mut(handle).expect("checked").phase = Phase::Open(a);
                self.on_record(&attachment, &authority, &plain, parts)
            }
        }
    }

    // ── The handshake ──

    fn on_init<J: Journal>(&mut self, handle: &str, frame: &[u8], parts: &mut Parts<'_, J>) {
        let clear = |code: ClearCode| Some(chwire::clear_error(code));
        let init = match chwire::parse_frame(frame) {
            Ok(Frame::Init(init)) => init,
            Ok(Frame::Error { .. }) => {
                // The client gave up (advisory): close quietly.
                self.reply_and_close(handle, None, reason::CLOSED);
                return;
            }
            _ => {
                self.reply_and_close(
                    handle,
                    clear(ClearCode::HandshakeFailed),
                    reason::HANDSHAKE_FAILED,
                );
                return;
            }
        };
        if !self.limiter.admit(parts.now.host.mono_ms) {
            self.reply_and_close(handle, InitLimiter::busy().reply, reason::BUSY);
            return;
        }
        let ctx = parts.host.context().clone();
        let (m, key) = match &mut parts.list {
            DeviceList::None => {
                // No device list: nothing of this host is pinned.
                self.reply_and_close(handle, clear(ClearCode::StaleTarget), reason::CLOSED);
                return;
            }
            DeviceList::Failed(why) => {
                log(&format!(
                    "refused an init: the device list failed to open ({why})"
                ));
                self.reply_and_close(handle, clear(ClearCode::Busy), reason::BUSY);
                return;
            }
            DeviceList::Open { m, key } => (m, key),
        };
        let pin = m.pin_of().clone();
        // §R9.7 step 2: the target first (stale_target), then frozen.
        if init.genesis_hash != m.membership().genesis_hash()
            || init.host_id != pin.host_id
            || init.host_trust_gen != pin.host_trust_gen
        {
            self.reply_and_close(handle, clear(ClearCode::StaleTarget), reason::CLOSED);
            return;
        }
        match m.init() {
            MInit::Frozen => {
                self.reply_and_close(handle, clear(ClearCode::AccountFrozen), reason::CLOSED);
                return;
            }
            MInit::Busy => {
                self.reply_and_close(handle, clear(ClearCode::Busy), reason::BUSY);
                return;
            }
            MInit::Accept => {}
        }
        if ctx.account_id != m.membership().account_id()
            || ctx.atem_device_id != pin.host_id
            || ctx.host_trust_gen != pin.host_trust_gen
        {
            log(DETAIL_IDENTITY);
            self.reply_and_close(handle, clear(ClearCode::Busy), reason::BUSY);
            return;
        }
        let hctx = HostContext {
            log: m.membership(),
            host_id: &pin.host_id,
            host_trust_gen: pin.host_trust_gen,
            provider: &key.keys,
            key: &key.id,
        };
        match Responder::on_init(&hctx, frame, parts.now.host.mono_ms) {
            Ok((next, accept)) => {
                let chan = self.chans.get_mut(handle).expect("checked");
                chan.phase = Phase::AwaitFinish(next);
                let text = envelope::frame(handle, &accept);
                chan.queued += text.len();
                chan.queue.push_back(text);
            }
            Err(refused) => {
                let why = match refused.reply.is_some() {
                    true => reason::HANDSHAKE_FAILED,
                    false => reason::CLOSED,
                };
                self.reply_and_close(handle, refused.reply, why);
            }
        }
    }

    fn on_finish<J: Journal>(
        &mut self,
        handle: &str,
        await_finish: AwaitFinish,
        frame: &[u8],
        parts: &mut Parts<'_, J>,
    ) -> Vec<Effect> {
        let mono = parts.now.host.mono_ms;
        let opened = match await_finish.on_finish(frame, mono) {
            Ok(opened) => opened,
            Err(refused) => {
                self.reply_and_close(handle, refused.reply, reason::HANDSHAKE_FAILED);
                return Vec::new();
            }
        };
        let Some(hello) = Hello::parse(opened.hello()) else {
            let refused = opened.malformed();
            self.reply_and_close(handle, refused.reply, reason::HANDSHAKE_FAILED);
            return Vec::new();
        };
        let keyed = opened.key(&hello.proof);
        let re = hello.id.clone();
        let mut effects = Vec::new();
        let refuse =
            |me: &mut Self, keyed: atem_client::channel::responder::Keyed, e: SessionError| {
                log(&format!(
                    "refused a hello: {}{}",
                    e.code,
                    e.detail
                        .as_deref()
                        .map(|d| format!(" ({d})"))
                        .unwrap_or_default()
                ));
                let frame = keyed.refuse(&e.to_bytes(), mono).ok();
                me.reply_and_close(handle, frame, reason::CLOSED);
            };
        let membership = match hello.check() {
            Ok(m) => m.clone(),
            Err(r) => {
                refuse(self, keyed, r.to_error(re.as_deref()));
                return effects;
            }
        };
        if !matches!(parts.list, DeviceList::Open { .. }) {
            refuse(
                self,
                keyed,
                error(code::BUSY, re.as_deref(), Some(DETAIL_UNPAIRED)),
            );
            return effects;
        }
        // §R9.7 step 6: the carriage before judging the sender (§R9.3).
        let carriage = match (&mut parts.list, membership.entries.is_empty()) {
            (DeviceList::Open { m, .. }, false) => {
                let mut fences = HostFences::new(parts.host);
                let result = m.apply_carriage(&membership.entries, &parts.now.host, &mut fences);
                effects.extend(fences.effects);
                Some(result)
            }
            _ => None,
        };
        if let Some(result) = &carriage {
            // Every live attachment learns the new head now, whatever the
            // carrier's own admission (its welcome names it).
            effects.extend(self.carried(result, None, parts));
            let refused = match result.carried {
                Carried::NotRecorded | Carried::Refused | Carried::Crashed => {
                    Some(error(code::BUSY, re.as_deref(), Some(DETAIL_NOT_RECORDED)))
                }
                Carried::Unpaired => Some(error(code::BUSY, re.as_deref(), Some(DETAIL_UNPAIRED))),
                Carried::Frozen => Some(error(code::ACCOUNT_FROZEN, re.as_deref(), None)),
                Carried::Committed | Carried::Unchanged => None,
            };
            if let Some(e) = refused {
                refuse(self, keyed, e);
                return effects;
            }
        }
        let DeviceList::Open { m, .. } = &mut parts.list else {
            unreachable!("checked above");
        };
        let pin = m.pin_of().clone();
        let now = parts.now.host.clone();
        let wall = now.wall_ms;
        // A `hello` that would lift a hold (a manager's reconciliation)
        // does so only after its `sig_c` is verified below: nothing of the
        // hold changes for an unauthenticated `finish`.
        let mut reconciles: Option<String> = None;
        let resolved: Result<Authority, SessionError> = match &hello.proof.principal {
            Principal::Native { device_id } | Principal::Service { device_id } => {
                let decided = match m.decide_hello(
                    device_id,
                    Some(membership.head),
                    carriage.as_ref(),
                    membership.more,
                    &now,
                ) {
                    MHello::Reconcile(admission) => {
                        reconciles = Some(device_id.clone());
                        MHello::Admit(admission)
                    }
                    other => other,
                };
                match decided {
                    MHello::Frozen => Err(error(code::ACCOUNT_FROZEN, re.as_deref(), None)),
                    // A pairing's held tail (#234 item 2): this host's own
                    // `add_host` waits behind the account's recovery.
                    MHello::RecoveryWait(wait) => Err(recovery_wait_error(wait, re.as_deref())),
                    // Held at an action this build doesn't know
                    // (designs/groups.md §8): every `hello` refused, the
                    // carriage it brought kept or left unread.
                    MHello::NeedsUpdate(at) => Err(needs_update_error(&at, re.as_deref())),
                    MHello::NotRecorded => {
                        Err(error(code::BUSY, re.as_deref(), Some(DETAIL_NOT_RECORDED)))
                    }
                    MHello::NotReconciled => Err(error(
                        code::BUSY,
                        re.as_deref(),
                        Some(DETAIL_NOT_RECONCILED),
                    )),
                    MHello::Admit(Admission::Member { state, .. }) => Authority::of_member(
                        &hello.proof.principal,
                        &state.member,
                        &pin.host_id,
                        wall,
                    )
                    .map_err(|r| r.to_error(re.as_deref())),
                    MHello::Admit(other) => Err(admission_error(&other, re.as_deref())
                        .unwrap_or_else(|| error(code::UNAUTHORIZED, re.as_deref(), None))),
                    MHello::Reconcile(_) => unreachable!("mapped above"),
                }
            }
            Principal::Browser { .. } => {
                if let Some(detail) = self.browsers_refused(wall, now.mono_ms) {
                    Err(error(code::BUSY, re.as_deref(), Some(detail)))
                } else if m.is_frozen() {
                    Err(error(code::ACCOUNT_FROZEN, re.as_deref(), None))
                } else if m.faulted().is_some() {
                    Err(error(code::BUSY, re.as_deref(), Some(DETAIL_NOT_RECORDED)))
                } else if m.held().is_some() {
                    Err(error(
                        code::BUSY,
                        re.as_deref(),
                        Some(DETAIL_NOT_RECONCILED),
                    ))
                } else if let Some(wait) = m.recovery_wait(&now) {
                    Err(recovery_wait_error(wait, re.as_deref()))
                } else if let Some(at) = m.needs_update() {
                    Err(needs_update_error(at, re.as_deref()))
                } else if membership.more
                    && hello
                        .grant
                        .as_ref()
                        .and_then(|g| BrowserGrant::parse(g.clone()).ok())
                        .is_some_and(|g| m.membership().member(&g.issuer).is_none())
                {
                    // §R9.3 step 5: the issuer may be in the next window.
                    Err(
                        admission_error(&Admission::Incomplete { head: m.head() }, re.as_deref())
                            .unwrap_or_else(|| error(code::UNAUTHORIZED, re.as_deref(), None)),
                    )
                } else {
                    let revoked = &self.revoked;
                    Authority::resolve(
                        m.membership(),
                        &hello.proof.principal,
                        hello.grant.as_ref(),
                        &pin.host_id,
                        pin.host_trust_gen,
                        &now,
                        &|id| revoked.contains(id, wall),
                    )
                    .map_err(|r| match r {
                        Refusal::Membership(a) => admission_error(&a, re.as_deref())
                            .unwrap_or_else(|| error(code::UNAUTHORIZED, re.as_deref(), None)),
                        r => r.to_error(re.as_deref()),
                    })
                }
            }
        };
        let authority = match resolved {
            Ok(a) => a,
            Err(e) => {
                refuse(self, keyed, e);
                return effects;
            }
        };
        // A service the device list admits (its own final refusals first:
        // removed, expired, out of scope; review N1): one a control record
        // revoked here (design I.5.5 step 2: the host refuses all its
        // future requests, its `hello` first), then any while the control
        // state can't be checked (ruling T35c: whether a record revoked it
        // isn't known).
        if matches!(authority.principal, Principal::Service { .. }) {
            let refused = if self.revoked_services.contains(&authority.name()) {
                Some(error(
                    code::UNAUTHORIZED,
                    re.as_deref(),
                    Some(DETAIL_REVOKED),
                ))
            } else if self.services_unchecked {
                Some(error(code::BUSY, re.as_deref(), Some(DETAIL_UNCHECKED)))
            } else if self.held_services.contains(&authority.name()) {
                // A control record holds it (host-work-v1 §11.1, the hold's
                // fence): until its release.
                Some(error(code::BUSY, re.as_deref(), Some(DETAIL_PAUSED)))
            } else {
                None
            };
            if let Some(e) = refused {
                refuse(self, keyed, e);
                return effects;
            }
        }
        let mut channel = match keyed.admit(&authority.key, authority.channel_deadline_ms(&now)) {
            Ok(channel) => channel,
            Err(refusal) => {
                log("refused a hello: handshake_failed (sig_c)");
                let e = error(code::HANDSHAKE_FAILED, re.as_deref(), None);
                let frame = refusal.reply(&e.to_bytes(), mono).ok();
                self.reply_and_close(handle, frame, reason::CLOSED);
                return effects;
            }
        };
        // The proof is verified: a manager's reconciliation lifts the hold
        // now (§R9.3 "Held"), or the hello is refused and the host stays held.
        if let Some(device_id) = reconciles
            && !m.reconcile(&device_id)
        {
            log("refused a hello: busy (device list not reconciled)");
            let e = error(code::BUSY, re.as_deref(), Some(DETAIL_NOT_RECONCILED));
            let frame = channel.seal(&e.to_bytes(), mono).ok();
            channel.close();
            self.reply_and_close(handle, frame, reason::CLOSED);
            return effects;
        }
        // Design I.5.8 ("Native senders"): a native member whose `hello`
        // carriage left this host holding its own head (the host was there
        // already, or the carriage brought it there).
        let caught_up = authority.client_kind == ClientKind::Native
            && m.membership()
                .entry(membership.head.seq)
                .is_some_and(|e| e.hash() == membership.head.hash);
        // The session host's attachment: one per channel (its own client),
        // speaking for the principal (r8 §H).
        let attachment = new_id();
        let permissions: Vec<r8::Permission> = authority
            .permissions
            .iter()
            .map(|p| match p {
                Permission::Control => r8::Permission::Control,
                Permission::View => r8::Permission::View,
            })
            .collect();
        let channel_ms_left = channel.deadline_ms().saturating_sub(mono);
        let ms_left = authority.authorization_ms_left(wall, channel_ms_left);
        let attach = Attach {
            client: attachment.clone(),
            principal: authority.name(),
            attachment_gen: attachment.clone(),
            permissions,
            authorization_ms: ms_left,
        };
        if let Err(why) = parts.host.connect(attach) {
            log(&format!(
                "refused a hello: the session host refused the attachment ({why})"
            ));
            let e = error(code::BUSY, re.as_deref(), None);
            let frame = channel.seal(&e.to_bytes(), mono).ok();
            channel.close();
            self.reply_and_close(handle, frame, reason::CLOSED);
            return effects;
        }
        // Its scope decides which sessions' changes the session host
        // announces to it (`scoped`'s rule, §R9.6).
        parts.host.scope_attachment(&attachment, authority.clone());
        let (controller_session, _) = match parts.host.welcome_r9(&attachment, parts.now.mono) {
            Ok(welcomed) => welcomed,
            Err(code) => {
                effects.extend(parts.host.disconnect(&attachment));
                let detail = (code == r8::ErrorCode::Busy).then_some(DETAIL_JOURNAL_HALTED);
                let e = error(&super::host::code_name(code), re.as_deref(), detail);
                let frame = channel.seal(&e.to_bytes(), mono).ok();
                channel.close();
                self.reply_and_close(handle, frame, reason::CLOSED);
                return effects;
            }
        };
        effects.extend(parts.host.take_effects());
        let ctx = parts.host.context().clone();
        let features = self.advertised_features();
        let welcome = Welcome {
            id: new_id(),
            re: re.clone(),
            account_id: ctx.account_id.clone(),
            atem_device_id: ctx.atem_device_id.clone(),
            host_trust_gen: ctx.host_trust_gen,
            runtime_gen: ctx.runtime_gen.clone(),
            controller_session,
            attachment_gen: attachment.clone(),
            client_kind: authority.client_kind,
            permissions: authority.permissions.iter().copied().collect(),
            authorization_ms_left: ms_left,
            server_time: wall,
            revision: REVISION,
            features,
            principal: authority.name(),
            scope: authority.scope.clone(),
            head: m.head(),
            pending_recovery: m
                .membership()
                .pending_recovery(&now)
                .iter()
                .map(PendingRecovery::of)
                .collect(),
            channel_id: channel.channel_id().to_owned(),
            // The host's device-list verifier, in every welcome (R9.2 "How
            // a verifier reports itself"; Atem's proposal, for Astation's
            // agreement).
            verifier: Some(atem_client::membership::VerifierInventory::ours()),
            // What a person calls this host (designs/atem-identity.md;
            // Atem's proposal, for Astation's agreement), to native members
            // only: by default it is the machine's full hostname, which
            // often names a person; a scoped service or a browser grant
            // has the host's id.
            display_name: (authority.client_kind == ClientKind::Native)
                .then(|| self.display_name.clone())
                .flatten(),
            // The host's lock state, to native members only (R9.17).
            cred: (authority.client_kind == ClientKind::Native)
                .then(|| self.cred.clone())
                .flatten(),
        };
        let frame = match channel.seal(&welcome.to_bytes(), mono) {
            Ok(frame) => frame,
            Err(e) => {
                effects.extend(parts.host.disconnect(&attachment));
                self.reply_and_close(handle, None, close_reason(&e));
                return effects;
            }
        };
        let transport = self.chans.get(handle).map(|c| c.transport);
        log(&format!(
            "welcomed {} ({}, {})",
            authority.name(),
            authority.client_kind.as_str(),
            transport.map_or("?", Transport::as_str)
        ));
        self.custodian_came |= unlock_custodian(m.membership(), &authority).is_some();
        let chan = self.chans.get_mut(handle).expect("checked");
        let text = envelope::frame(handle, &frame);
        chan.queued += text.len();
        chan.queue.push_back(text);
        chan.phase = Phase::Open(Box::new(Attached {
            channel,
            attachment: attachment.clone(),
            authority,
            grant: hello.grant.clone(),
            caught_up,
            welcomed: parts.now.boot_ms,
            ended: false,
        }));
        self.by_attachment.insert(attachment, handle.to_string());
        effects
    }

    /// Everything a carriage requires beyond the device list itself, the
    /// same on every route that advances the head while channels are live
    /// (a `hello`'s carriage, the `membership` op, the host's own fetch),
    /// so the routes can't drift: the fenced principals' errors noted, the
    /// browsers whose issuer was removed or lost its roles fenced with them
    /// (§R9.6 "issuer fenced"), push recipients re-derived (§R9.9: a
    /// removed or demoted device's hints stop at once), and, when the head
    /// moved, `membership_head` to every live attachment but `except` (the
    /// carrier that gets its own reply) and those being fenced. Restart
    /// replay has no live channel: its fences reach the session host
    /// through `MembershipHost::open`, and a browser of a fenced issuer is
    /// refused at admission ("issuer fenced").
    pub fn carried<J: Journal>(
        &mut self,
        result: &CarriageResult,
        except: Option<&str>,
        parts: &mut Parts<'_, J>,
    ) -> Vec<Effect> {
        self.note_fences(&result.fences);
        self.push_recipients(parts);
        let mut effects = self.fence_issued(&result.fences, parts);
        if result.announce {
            self.announce_except(except, parts);
        }
        effects.extend(self.close_for_update(parts));
        effects
    }

    /// Held at an action this build doesn't know (designs/groups.md §8):
    /// every channel open when the hold begins closes with the refusal a
    /// `hello` gets. Nobody is fenced: an attachment ends as with its link
    /// lost, and a turn that runs runs on.
    fn close_for_update<J: Journal>(&mut self, parts: &mut Parts<'_, J>) -> Vec<Effect> {
        let DeviceList::Open { m, .. } = &parts.list else {
            return Vec::new();
        };
        let Some(at) = m.needs_update().cloned() else {
            return Vec::new();
        };
        let mono = parts.now.host.mono_ms;
        let mut effects = Vec::new();
        for (handle, chan) in self.chans.iter_mut() {
            if !matches!(chan.phase, Phase::Open(_)) {
                continue;
            }
            let Phase::Open(mut a) = std::mem::replace(&mut chan.phase, Phase::Closing) else {
                continue;
            };
            if let Ok(frame) = a
                .channel
                .seal(&needs_update_error(&at, None).to_bytes(), mono)
            {
                let text = envelope::frame(handle, &frame);
                chan.queued += text.len();
                chan.queue.push_back(text);
            }
            a.channel.close();
            chan.close.get_or_insert(reason::CLOSED);
            self.by_attachment.remove(&a.attachment);
            self.ended.push(a.attachment.clone());
            log(&format!(
                "{} closed: the device list is held at entry {} (action `{}`), which this build doesn't know",
                a.authority.name(),
                at.seq,
                at.action
            ));
            effects.extend(parts.host.disconnect(&a.attachment));
        }
        effects
    }

    /// The fences a carriage made: each fenced principal's attachments get
    /// its error before their close; browsers whose issuer was removed or
    /// lost its roles are fenced with them (§R9.6 "issuer fenced").
    fn note_fences(&mut self, fences: &[Fence]) {
        for f in fences {
            self.fence_errors
                .entry(f.principal.clone())
                .or_insert_with(|| fence_error(f.reason));
        }
    }

    /// The browsers whose issuer `fences` fenced (removed or roles
    /// changed): fenced too, through §H, also one that is away and whose
    /// message waits.
    fn fence_issued<J: Journal>(
        &mut self,
        fences: &[Fence],
        parts: &mut Parts<'_, J>,
    ) -> Vec<Effect> {
        let issuers: HashSet<&str> = fences
            .iter()
            .filter(|f| matches!(f.reason, FenceReason::Removed | FenceReason::Revoked))
            .filter_map(|f| f.principal.strip_prefix("member:"))
            .collect();
        let mut effects = Vec::new();
        for b in parts.host.issued_by(&issuers) {
            self.fence_errors
                .entry(b.clone())
                .or_insert_with(|| error(code::UNAUTHORIZED, None, Some("issuer fenced")));
            effects.extend(parts.host.fence_principal(&b, 0));
        }
        effects
    }

    /// The end of a pass: fence errors don't outlive the effects they were
    /// noted for.
    pub fn end_pass(&mut self) {
        self.fence_errors.clear();
        self.closing.clear();
    }

    /// The services a control record revoked on this host, as the
    /// runtime's committed control state has them (design I.5.5 step 2): their
    /// `hello`s are refused `unauthorized`, `revoked`. A live one's
    /// attachments are fenced by [`R9Host::fence_revoked`].
    pub fn set_revoked_services(&mut self, revoked: HashSet<String>) {
        self.revoked_fenced.retain(|p| revoked.contains(p));
        self.revoked_services = revoked;
    }

    /// The services whose `hello`s are refused as revoked.
    pub fn revoked_services(&self) -> &HashSet<String> {
        &self.revoked_services
    }

    /// The service `principal` was revoked by a control record (design
    /// I.5.5 step 2): session-v1's §H fence, once, whether or not it has
    /// attachments (its `control_gen` raised, its leases revoked, its queued
    /// work rejected, and each attachment it has closed after
    /// `unauthorized`, `revoked`; host-work-v1 §11.1), and its later
    /// `hello`s refused.
    ///
    /// Once per revoke in a run: a principal it fenced already, with no
    /// attachment left, is fenced no more (its `control_gen` raised once;
    /// review m1).
    pub fn fence_revoked<J: Journal>(
        &mut self,
        principal: &str,
        parts: &mut Parts<'_, J>,
    ) -> Vec<Effect> {
        self.revoked_services.insert(principal.to_string());
        let live = self.attachments().iter().any(|(_, p)| p == principal);
        if self.revoked_fenced.contains(principal) && !live {
            return Vec::new();
        }
        self.revoked_fenced.insert(principal.to_string());
        self.fence_errors.insert(
            principal.to_string(),
            error(code::UNAUTHORIZED, None, Some(DETAIL_REVOKED)),
        );
        parts.host.fence_principal(principal, 0)
    }

    /// Whether every service's `hello` is refused `busy` now (the control
    /// state can't be checked; ruling T35c).
    pub fn services_unchecked(&self) -> bool {
        self.services_unchecked
    }

    /// At construction, before any channel: the control state starts
    /// unchecked, until the runtime loads it (fail closed from the start).
    pub fn start_services_unchecked(&mut self) {
        self.services_unchecked = true;
    }

    /// The host's control state can (`false`) or can't (`true`) be checked now
    /// (ruling T35c). While it can't, every service's `hello` is refused
    /// `busy`, `revocations not yet checked`; entering that state fences every
    /// service the session host knows through §H, connected or not (its
    /// `control_gen` raised, its queued work rejected), each attachment closed
    /// after the same error. Natives and
    /// browser grants are untouched. Leaving it lifts the refusal: the revoked
    /// services ([`R9Host::set_revoked_services`]) decide again.
    pub fn set_services_unchecked<J: Journal>(
        &mut self,
        unchecked: bool,
        parts: &mut Parts<'_, J>,
    ) -> Vec<Effect> {
        let entering = unchecked && !self.services_unchecked;
        self.services_unchecked = unchecked;
        if !entering {
            return Vec::new();
        }
        let mut services = parts.host.remote_principals();
        services.retain(|p| p.starts_with("service:"));
        let mut effects = Vec::new();
        for principal in services {
            self.fence_errors.insert(
                principal.clone(),
                error(code::BUSY, None, Some(DETAIL_UNCHECKED)),
            );
            effects.extend(parts.host.fence_principal(&principal, 0));
        }
        effects
    }

    /// The services a control record holds on this host (a `hold` not
    /// released since), as the runtime's committed control state has them
    /// (a revoked one is never held: its revoke wins). The hold's reversible
    /// session-v1 fence (host-work-v1 §11.1, **Atem's reading of Astation's
    /// item 7 on #120, 2026-11-14**):
    /// - a service newly held that the session host still knows as a
    ///   remote principal (an attachment, a lease, accepted work, or
    ///   `control`) is fenced ([`R9Host::fence_held`]): normally the hold's
    ///   followup fenced it already, so this writes only a fence a crash
    ///   lost (its `control_gen` raised, so nothing it queued is
    ///   dispatched: its accepted work is rejected, `control revoked`, and
    ///   its raw input queued at the PTY writer is dropped at the write
    ///   boundary, its lease revoked; each attachment it has closed after
    ///   `busy`, `paused`);
    /// - while held, its `hello`s are refused `busy`, `paused` (after the
    ///   device list's own refusals, a revoke and the unchecked control
    ///   state), and any request of an attachment of it is refused so before
    ///   anything of it is read;
    /// - a release (the service gone from the set) lifts the refusal: a
    ///   fresh `hello` is admitted after the normal checks; no attachment,
    ///   lease or command of before comes back.
    ///
    /// Only services: a native member or a browser grant named here is
    /// ignored (a hold is signed by the service's own key). Nothing here
    /// touches a task: their attempts run under the `host-work`
    /// principal, which no fence names, and the hold's own effects on them
    /// are the record's.
    pub fn set_held_services<J: Journal>(
        &mut self,
        held: HashSet<String>,
        parts: &mut Parts<'_, J>,
    ) -> Vec<Effect> {
        let held: HashSet<String> = held
            .into_iter()
            .filter(|p| p.starts_with("service:"))
            .collect();
        let newly: std::collections::BTreeSet<String> =
            held.difference(&self.held_services).cloned().collect();
        self.held_services = held;
        if newly.is_empty() {
            return Vec::new();
        }
        let mut effects = Vec::new();
        for principal in newly {
            effects.extend(self.fence_held(&principal, parts));
        }
        effects
    }

    /// A control record held the service `principal` (its record's
    /// followup, at once after the commit and before its result goes, held
    /// still or released since): session-v1's §H fence when the session
    /// host knows it as a remote principal (an attachment, a lease,
    /// accepted work or `control`), each attachment closed after `busy`,
    /// `paused`; nothing for one it doesn't know (fenced already, or never
    /// seen), so a hold raises its `control_gen` at most once. Its refusal
    /// is [`R9Host::set_held_services`]'s, from the committed standings.
    pub fn fence_held<J: Journal>(
        &mut self,
        principal: &str,
        parts: &mut Parts<'_, J>,
    ) -> Vec<Effect> {
        if !principal.starts_with("service:")
            || !parts
                .host
                .remote_principals()
                .iter()
                .any(|p| p == principal)
        {
            return Vec::new();
        }
        self.fence_errors.insert(
            principal.to_string(),
            error(code::BUSY, None, Some(DETAIL_PAUSED)),
        );
        parts.host.fence_principal(principal, 0)
    }

    /// The services whose `hello`s are refused as held.
    pub fn held_services(&self) -> &HashSet<String> {
        &self.held_services
    }

    /// Every r9 attachment gets `membership_head` (the head moved, or a
    /// pending entry changed state).
    pub fn announce<J: Journal>(&mut self, parts: &mut Parts<'_, J>) {
        self.announce_except(None, parts);
    }

    // ── Records ──

    fn on_record<J: Journal>(
        &mut self,
        att: &str,
        authority: &Authority,
        plain: &[u8],
        parts: &mut Parts<'_, J>,
    ) -> Vec<Effect> {
        let mono = parts.now.host.mono_ms;
        let value: Value = serde_json::from_slice(plain).unwrap_or(Value::Null);
        let family = value
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let data = value.get("data").cloned().unwrap_or(Value::Null);
        let re = data.get("id").and_then(Value::as_str).map(str::to_owned);
        let refuse = |me: &mut Self, code: &str, detail: Option<&str>| {
            let bytes = match family.as_str() {
                "terminal" | "agentChat" => family_error(&family, &data, code),
                _ => error(code, re.as_deref(), detail).to_bytes(),
            };
            me.seal_to(att, &bytes, mono);
        };
        // A service a control record holds: nothing of it is admitted,
        // whatever it asks (its fence closes its attachments; this refuses
        // what reaches the host before that close: host-work-v1 §11.1).
        if matches!(authority.principal, Principal::Service { .. })
            && self.held_services.contains(&authority.name())
        {
            refuse(self, code::BUSY, Some(DETAIL_PAUSED));
            return Vec::new();
        }
        // The one authority check for every request (§R9.6), before any
        // field is decoded: the named session first, then the op.
        let need = match Need::of_request(&family, &data) {
            Ok(need) => need,
            Err(denied) => {
                refuse(self, denied.code(), None);
                return Vec::new();
            }
        };
        let verdict = match Need::session_of(&data) {
            None => authority.authorize(need, None),
            Some(sid) => {
                // Out of scope and nonexistent take the same path: the
                // scope is evaluated either way, then existence decides.
                let host_id = parts.host.context().atem_device_id.clone();
                // The session host's copy of the session's group, the one
                // its registry is listed and announced with.
                let r = SessionRef {
                    host_id: &host_id,
                    session_id: sid,
                    group_id: parts.host.session_group(sid),
                };
                let in_scope = authority.session_in_scope(r.host_id, r.session_id, r.group_id);
                // A session out of the list is still there for a sender that
                // asks what became of its own requests (session-v1 §6).
                let asks = || {
                    data.get("op").and_then(Value::as_str) == Some("receipt_query")
                        && parts.host.has_sent(&authority.name(), sid)
                };
                let exists = parts.host.descriptor_of(sid).is_some() || asks();
                if exists && in_scope {
                    authority.authorize(need, Some(Some(&r)))
                } else {
                    Err(Denied::UnknownSession)
                }
            }
        };
        if let Err(denied) = verdict {
            // Only a device is told what a command needs.
            let device = matches!(authority.principal, Principal::Native { .. });
            let detail =
                (device && need == Need::Command).then(|| commands::Refusal::NeedsControl.detail());
            refuse(self, denied.code(), detail);
            return Vec::new();
        }
        // Owner decision 2026-11-08 (#129): a deny's text reaches the agent
        // as the denial reason, and own words in an answer as the person's, so
        // only a principal that also holds `prompt` may attach them. Refused,
        // not dropped, after the op scope check; nothing is recorded and the
        // approval stays pending.
        if let Some(why) = own_words(&family, &data)
            && !authority.allows(Need::Op(Op::Prompt))
        {
            refuse(self, code::INVALID_REQUEST, Some(why));
            return Vec::new();
        }
        if family == "session" {
            if matches!(
                data.get("op").and_then(Value::as_str),
                Some(
                    "host_profiles"
                        | "host_launch"
                        | "host_launch_query"
                        | "host_agent_options"
                        | "host_launch_report"
                        | "host_launch_sign_in"
                        | "work_enqueue"
                        | "message_publish"
                        | "work_query"
                        | "message_query"
                        | "reply_query"
                        | "work_cancel"
                        | "work_interrupt"
                        | "work_resume"
                        | "work_done"
                        | "activity_list"
                        | "schedule_list"
                        | "schedule_get"
                        | "schedule_put"
                        | "schedule_act"
                        | "attachment_put"
                        | "workspace_list"
                        | "workspace_browse"
                        | "workspace_delete"
                )
            ) {
                // Queued for the runtime; one the host can't take is `busy`
                // (host-work v1 §7), never decoded or queued.
                if !self.host_work_enabled || self.host_work_requests.len() >= 64 {
                    refuse(self, code::BUSY, Some("agent hosting is disabled or busy"));
                } else {
                    use atem_client::session::host_work::Request;
                    match Request::decode(plain) {
                        Ok(request) => self.host_work_requests.push_back(HostWorkRequest {
                            attachment: att.to_owned(),
                            request,
                        }),
                        Err(code) => refuse(self, code, None),
                    }
                }
                return Vec::new();
            }
            // The feature of an op this host doesn't advertise, if it is such
            // an op: after the authority check (a principal outside the op's
            // right still learns `forbidden`), before anything is read.
            let unadvertised = data
                .get("op")
                .and_then(Value::as_str)
                .and_then(features_of)
                .filter(|features| {
                    let advertised = self.advertised_features();
                    !features
                        .iter()
                        .any(|feature| advertised.iter().any(|f| f == feature))
                })
                .map(|features| features[0]);
            if let Some(feature) = unadvertised {
                refuse(
                    self,
                    code::UNSUPPORTED_VERSION,
                    Some(&format!("{feature} is not advertised")),
                );
                return Vec::new();
            }
            match data.get("op").and_then(Value::as_str) {
                Some("membership") => return self.membership_op(att, plain, re.as_deref(), parts),
                Some("revoke_grant") => {
                    return self.revoke_grant(att, authority, &data, re.as_deref(), parts);
                }
                Some("approval_seen") => {
                    self.approval_seen(att, authority, &data, re.as_deref(), parts);
                    return Vec::new();
                }
                // Only with either feature listed (refused above otherwise).
                Some("host_enc_key_get") => {
                    self.host_enc_key_op(att, authority, plain, re.as_deref(), parts);
                    return Vec::new();
                }
                Some("host_enc_key_new") => {
                    self.host_enc_key_new_op(att, authority, plain, re.as_deref(), parts);
                    return Vec::new();
                }
                // Only with `host.unlock` listed (refused above otherwise).
                Some(op @ ("unlock_get" | "unlock_answer")) => {
                    let get = op == "unlock_get";
                    self.unlock_op(att, authority, plain, get, re.as_deref(), parts);
                    return Vec::new();
                }
                // Only with `host.keys` listed (refused above otherwise).
                Some(op @ ("key_get" | "key_put")) => {
                    let get = op == "key_get";
                    self.keys_op(att, authority, plain, get, re.as_deref(), parts);
                    return Vec::new();
                }
                // Only with `host.creds` listed (refused above otherwise).
                Some("cred_requests" | "cred_answer" | "host_lock" | "unlock_begin") => {
                    self.creds_op(att, authority, plain, re.as_deref(), parts);
                    return Vec::new();
                }
                Some(op) if CommandsRequest::is_op(op) => {
                    self.commands_op(att, authority, plain, re.as_deref(), parts);
                    return Vec::new();
                }
                _ => {}
            }
        }
        let message = r8::decode(plain);
        if let Ok(message) = &message
            && let Some(command) = ChatCommand::of(message)
        {
            self.chat_command(att, authority, message.clone(), command, parts);
            return Vec::new();
        }
        parts.host.receive_decoded(att, message, parts.now.mono)
    }

    /// A `!` command of the chat: judged, then handed to the runtime.
    fn chat_command<J: Journal>(
        &mut self,
        att: &str,
        authority: &Authority,
        message: R8Envelope,
        command: ChatCommand,
        parts: &mut Parts<'_, J>,
    ) {
        let Some(channel) = self.attached(att) else {
            return;
        };
        let list = match &parts.list {
            DeviceList::Open { m, .. } => Some(m.membership()),
            _ => None,
        };
        let host_id = &parts.host.context().atem_device_id;
        let judged = command.judge(authority, list, host_id, channel.channel.channel_id());
        self.chat_commands.push_back(ChatCommandCall {
            attachment: att.to_owned(),
            message,
            command,
            judged,
            elapsed_ms: parts.now.boot_ms.saturating_sub(channel.welcomed),
            ended: channel.ended,
        });
    }

    /// The `!` commands that came with the last message.
    pub fn take_chat_commands(&mut self) -> Vec<ChatCommandCall> {
        std::mem::take(&mut self.chat_commands).into()
    }

    /// `host_enc_key_get` → `host_enc_key{re}` (session-v1 R9.14 item 8;
    /// only while the welcome lists `host.senders` or `host.native_mail`,
    /// designs/offline-tasks.md §3.1): the host encryption key
    /// of the welcome's trust generation and its `enc_sig`, for a native
    /// member holding `manage` at the current head, checked here on every
    /// request (roles change under a live channel; services and browsers
    /// never reach here, `forbidden` before decoding). Its id is in the
    /// record before the answer goes ([`host_enc::hand_out`]); no key, or a
    /// record that couldn't be written, is `busy`, nothing handed out.
    fn host_enc_key_op<J: Journal>(
        &mut self,
        att: &str,
        authority: &Authority,
        plain: &[u8],
        re: Option<&str>,
        parts: &mut Parts<'_, J>,
    ) {
        let mono = parts.now.host.mono_ms;
        let refuse = |me: &mut Self, code: &str, detail: Option<&str>| {
            me.seal_to(att, &error(code, re, detail).to_bytes(), mono);
        };
        let request = match atem_client::session::r9::HostEncKeyGet::decode(plain) {
            Ok(request) => request,
            Err(_) => return refuse(self, code::INVALID_REQUEST, None),
        };
        let DeviceList::Open { m, key } = &parts.list else {
            return refuse(self, code::BUSY, Some(DETAIL_UNPAIRED));
        };
        if m.held().is_some() {
            return refuse(self, code::BUSY, Some(DETAIL_NOT_RECONCILED));
        }
        if !holds_manage(m, authority) {
            return refuse(self, code::FORBIDDEN, None);
        }
        let Some((pairing, journal)) = self.store_paths.clone() else {
            return refuse(self, code::BUSY, Some(host_enc::DETAIL_UNAVAILABLE));
        };
        let ctx = parts.host.context();
        let (host_id, generation) = (ctx.atem_device_id.clone(), ctx.host_trust_gen);
        let mut store = Store::new(&pairing, &journal);
        #[cfg(test)]
        if let Some(fault) = self.enc_fault.take() {
            store.inject(fault);
        }
        let handed = host_enc::hand_out(
            &mut store,
            &pairing,
            m.membership(),
            key,
            &host_id,
            generation,
        );
        let (enc, enc_sig, line) = match handed {
            Ok(handed) => handed,
            Err(why) => {
                // A client may ask again and again: the r9 limit for
                // input-driven lines.
                self.input_log
                    .log(mono, || format!("host encryption key: {why}"));
                return refuse(self, code::BUSY, Some(host_enc::DETAIL_UNAVAILABLE));
            }
        };
        if let Some(line) = line {
            log(&format!("host encryption key: {line}"));
        }
        let answer = atem_client::session::r9::HostEncKey {
            id: new_id(),
            re: request.id,
            request_id: None,
            host_id,
            host_trust_gen: generation,
            enc_key: enc.public,
            enc_sig,
        };
        self.seal_to(att, answer.to_json().to_string().as_bytes(), mono);
    }

    /// `host_enc_key_new{request_id}` → `host_enc_key{re, request_id,
    /// state: "pending"}` (the routine rotation, agreed with Astation on
    /// 2026-11-23, #120 comment 7089435308; only while the welcome lists
    /// `host.senders` or `host.native_mail`): the welcome's trust
    /// generation's one pending key
    /// and its `enc_sig`, for a native member holding `manage` at the
    /// current head, checked here on every request and retry, as for
    /// `host_enc_key_get`. The first request makes the key, its id in the
    /// record and the key file written before the answer goes
    /// ([`host_enc::new_pending`]); every later one, another manager's or a
    /// retry, gets the same key, each answer echoing its own request. A
    /// write that fails, a key file that can't be read, or a pending key
    /// whose entry the list committed and the host hasn't promoted yet, is
    /// `busy`, nothing handed out.
    fn host_enc_key_new_op<J: Journal>(
        &mut self,
        att: &str,
        authority: &Authority,
        plain: &[u8],
        re: Option<&str>,
        parts: &mut Parts<'_, J>,
    ) {
        let mono = parts.now.host.mono_ms;
        let refuse = |me: &mut Self, code: &str, detail: Option<&str>| {
            me.seal_to(att, &error(code, re, detail).to_bytes(), mono);
        };
        let request = match atem_client::session::r9::HostEncKeyNew::decode(plain) {
            Ok(request) => request,
            Err(_) => return refuse(self, code::INVALID_REQUEST, None),
        };
        let DeviceList::Open { m, key } = &parts.list else {
            return refuse(self, code::BUSY, Some(DETAIL_UNPAIRED));
        };
        if m.held().is_some() {
            return refuse(self, code::BUSY, Some(DETAIL_NOT_RECONCILED));
        }
        if !holds_manage(m, authority) {
            return refuse(self, code::FORBIDDEN, None);
        }
        let Some((pairing, journal)) = self.store_paths.clone() else {
            return refuse(self, code::BUSY, Some(host_enc::DETAIL_UNAVAILABLE));
        };
        let ctx = parts.host.context();
        let (host_id, generation) = (ctx.atem_device_id.clone(), ctx.host_trust_gen);
        let mut store = Store::new(&pairing, &journal);
        #[cfg(test)]
        if let Some(fault) = self.enc_fault.take() {
            store.inject(fault);
        }
        let handed = host_enc::new_pending(
            &mut store,
            &pairing,
            m.membership(),
            key,
            &host_id,
            generation,
            &request.request_id,
        );
        let (enc, enc_sig, lines) = match handed {
            Ok(handed) => handed,
            Err(why) => {
                self.input_log
                    .log(mono, || format!("host encryption key: {why}"));
                return refuse(self, code::BUSY, Some(host_enc::DETAIL_UNAVAILABLE));
            }
        };
        for line in lines {
            log(&format!("host encryption key: {line}"));
        }
        let answer = atem_client::session::r9::HostEncKey {
            id: new_id(),
            re: request.id,
            request_id: Some(request.request_id),
            host_id,
            host_trust_gen: generation,
            enc_key: enc.public,
            enc_sig,
        };
        self.seal_to(att, answer.to_json().to_string().as_bytes(), mono);
    }

    /// `unlock_get` or `unlock_answer` (session-v1 R9.15; only with
    /// `host.unlock` listed, else `unsupported_version` above): read
    /// strictly (`invalid_request`, with the reader's reason), then the
    /// caller a custodian at the committed head (`may_unlock`: a native
    /// member in effect holding `manage` with a P-256 `auth_key`, and the key
    /// it was admitted with; `forbidden` otherwise, on a frozen list too),
    /// as `host_enc_key_get` checks `manage` on every request. Then handed
    /// to the runtime, which holds the unlock ([`UnlockCall`]).
    fn unlock_op<J: Journal>(
        &mut self,
        att: &str,
        authority: &Authority,
        plain: &[u8],
        get: bool,
        re: Option<&str>,
        parts: &mut Parts<'_, J>,
    ) {
        use atem_client::session::unlock::{UnlockAnswer, UnlockError, UnlockGet};
        let mono = parts.now.host.mono_ms;
        let refuse = |me: &mut Self, refusal: UnlockError| {
            me.seal_to(att, &refusal.to_error(re).to_bytes(), mono);
        };
        let op = if get {
            UnlockGet::decode(plain).map(UnlockOp::Get)
        } else {
            UnlockAnswer::decode(plain).map(|a| UnlockOp::Answer(Box::new(a)))
        };
        let op = match op {
            Ok(op) => op,
            Err(why) => return refuse(self, UnlockError::InvalidRequest(why)),
        };
        let custodian = match &parts.list {
            DeviceList::Open { m, .. } => unlock_custodian(m.membership(), authority),
            _ => None,
        };
        let Some(custodian) = custodian else {
            return refuse(self, UnlockError::Forbidden);
        };
        if self.unlock_calls.len() >= MAX_UNLOCK_CALLS {
            self.input_log.log(mono, || {
                "an unlock op refused busy (too many waiting)".into()
            });
            return self.seal_to(att, &error(code::BUSY, re, None).to_bytes(), mono);
        }
        self.unlock_calls.push_back(UnlockCall {
            attachment: att.to_owned(),
            custodian,
            op,
        });
    }

    /// The unlock ops waiting for the runtime, oldest first.
    pub fn take_unlock_calls(&mut self) -> Vec<UnlockCall> {
        self.unlock_calls.drain(..).collect()
    }

    /// One of `host.creds`' four requests (session-v1 R9.17; only with it
    /// listed, else `unsupported_version` above), judged as `unlock_get` is:
    /// read strictly, then the caller a custodian at the committed head.
    /// Then handed to the runtime ([`CredsCall`]).
    fn creds_op<J: Journal>(
        &mut self,
        att: &str,
        authority: &Authority,
        plain: &[u8],
        re: Option<&str>,
        parts: &mut Parts<'_, J>,
    ) {
        use atem_client::session::creds::{CredsError, CredsRequest};
        let mono = parts.now.host.mono_ms;
        let custodian = match &parts.list {
            DeviceList::Open { m, .. } => unlock_custodian(m.membership(), authority),
            _ => None,
        };
        let refusal = match CredsRequest::decode(plain) {
            Err(why) => CredsError::InvalidRequest(why.into()),
            Ok(_) if custodian.is_none() => CredsError::Forbidden,
            Ok(_) if self.creds_calls.len() >= MAX_UNLOCK_CALLS => {
                self.input_log.log(mono, || {
                    "a credentials request refused busy (too many waiting)".into()
                });
                return self.seal_to(att, &error(code::BUSY, re, None).to_bytes(), mono);
            }
            Ok(request) => {
                return self.creds_calls.push_back(CredsCall {
                    attachment: att.to_owned(),
                    request,
                });
            }
        };
        self.seal_to(att, &refusal.to_error(re).to_bytes(), mono);
    }

    /// The `host.creds` requests waiting for the runtime, oldest first.
    pub fn take_creds_calls(&mut self) -> Vec<CredsCall> {
        self.creds_calls.drain(..).collect()
    }

    /// One of `host.commands`' five requests (session-v1 R9.19): read
    /// strictly, then judged at the committed head by the core, a statement
    /// with its signature, for this channel only. Then handed to the runtime
    /// ([`CommandCall`]).
    fn commands_op<J: Journal>(
        &mut self,
        att: &str,
        authority: &Authority,
        plain: &[u8],
        re: Option<&str>,
        parts: &mut Parts<'_, J>,
    ) {
        let mono = parts.now.host.mono_ms;
        let Some(channel) = self.attached(att) else {
            return;
        };
        let (channel_id, welcomed) = (channel.channel.channel_id(), channel.welcomed);
        let ended = channel.ended;
        let judge = |request: &CommandsRequest| {
            let principal = &authority.principal;
            let (DeviceList::Open { m, .. }, Principal::Native { device_id }) =
                (&parts.list, principal)
            else {
                return Err(commands::Refusal::NeedsControl);
            };
            let signed = match request {
                CommandsRequest::Run { signed, .. }
                | CommandsRequest::Set {
                    on: Some(signed), ..
                } => signed,
                _ => {
                    let manage = matches!(request, CommandsRequest::Set { .. });
                    commands::check_rights(m.membership(), principal, manage)?;
                    return Ok((device_id.clone(), None));
                }
            };
            let host_id = &parts.host.context().atem_device_id;
            let list = m.membership();
            let command = commands::verify_command(list, principal, host_id, channel_id, signed)?;
            Ok((device_id.clone(), Some(command)))
        };
        let judged = CommandsRequest::decode(plain)
            .map_err(commands::Refusal::Invalid)
            .and_then(|request| judge(&request).map(|by| (request, by)));
        // At once, and whatever becomes of the request: nothing that is read
        // after it on an older connection may still run.
        if matches!(judged, Ok((CommandsRequest::Open { .. }, _))) {
            self.end_earlier_of_device(att);
        }
        let calls = self.command_calls.iter();
        let waiting = calls.filter(|call| !call.request.only_stops()).count();
        let refusal = match judged {
            Err(refusal) => refusal.to_error(re),
            // What stops a command always gets a place. So does a statement:
            // once verified it counts as come, whatever becomes of it.
            Ok((request, (_, None))) if !request.only_stops() && waiting >= MAX_UNLOCK_CALLS => {
                error(code::BUSY, re, None)
            }
            Ok((request, (device_id, command))) => {
                return self.command_calls.push_back(CommandCall {
                    attachment: att.to_owned(),
                    device_id,
                    request,
                    command,
                    elapsed_ms: parts.now.boot_ms.saturating_sub(welcomed),
                    ended,
                });
            }
        };
        self.seal_to(att, &refusal.to_bytes(), mono);
    }

    /// The `host.commands` requests waiting for the runtime, oldest first. Not
    /// those of a channel that closed since: its device may have been removed
    /// or lost its roles, which closes it.
    pub fn take_command_calls(&mut self) -> Vec<CommandCall> {
        let mut calls = std::mem::take(&mut self.command_calls);
        calls.retain(|call| self.by_attachment.contains_key(&call.attachment));
        calls.into()
    }

    /// On the attachments of `attachment`'s device that were there before it no
    /// statement counts from now on ([`Attached::ended`]).
    fn end_earlier_of_device(&mut self, attachment: &str) {
        let Some(this) = self.attached(attachment) else {
            return;
        };
        let (device, welcomed) = (this.authority.name(), this.welcomed);
        for chan in self.chans.values_mut() {
            if let Phase::Open(a) = &mut chan.phase
                && a.attachment != attachment
                && a.authority.name() == device
                && a.welcomed <= welcomed
            {
                a.ended = true;
            }
        }
    }

    /// Whether `attachment` may see the owner's commands at the committed
    /// head.
    pub fn sees_commands<J: Journal>(&self, attachment: &str, parts: &Parts<'_, J>) -> bool {
        let DeviceList::Open { m, .. } = &parts.list else {
            return false;
        };
        self.authority_of(attachment).is_some_and(|authority| {
            commands::check_rights(m.membership(), &authority.principal, false).is_ok()
        })
    }

    /// An answer or an event of `host.commands` to `attachment`. Nothing when
    /// it is gone.
    pub fn send_commands(&mut self, attachment: &str, bytes: &[u8], now_mono: u64) {
        self.seal_to(attachment, bytes, now_mono);
    }

    /// Whether an unlock custodian's channel was welcomed since the last
    /// call.
    pub fn take_custodian_came(&mut self) -> bool {
        std::mem::take(&mut self.custodian_came)
    }

    /// The runtime's answer to a `host.creds` request that came on
    /// `attachment`. Nothing when the attachment is gone.
    pub fn creds_reply(&mut self, attachment: &str, bytes: &[u8], now_mono: u64) {
        self.seal_to(attachment, bytes, now_mono);
    }

    /// Whether `attachment` is a native member's.
    pub fn is_native(&self, attachment: &str) -> bool {
        self.authority_of(attachment)
            .is_some_and(|authority| authority.client_kind == ClientKind::Native)
    }

    /// The machine's numbers to `attachment` (R9.18). Nothing when it is
    /// gone.
    pub fn send_load(&mut self, attachment: &str, load: &Load, now_mono: u64) {
        self.seal_to(attachment, load.to_json().to_string().as_bytes(), now_mono);
    }

    /// `key_get` or `key_put` (K rotation v2, session-v1 R9.16; only with
    /// `host.keys` listed, else `unsupported_version` above): read strictly
    /// (`invalid_request`, with the reader's reason), then the caller a
    /// custodian at the committed head (`may_keys`: a native member in
    /// effect holding `manage` with a P-256 `auth_key`, and the key it was
    /// admitted with; `forbidden` otherwise, on a frozen list too), checked
    /// on every request (a demoted manager is refused at its next one).
    /// Then handed to the runtime, which asks the cred agent ([`KeysCall`];
    /// `busy` beyond `MAX_KEY_CALLS` waiting).
    fn keys_op<J: Journal>(
        &mut self,
        att: &str,
        authority: &Authority,
        plain: &[u8],
        get: bool,
        re: Option<&str>,
        parts: &mut Parts<'_, J>,
    ) {
        use atem_client::session::keys::{BUSY_CALLS, KeyGet, KeyPut, KeysError, MAX_KEY_CALLS};
        let mono = parts.now.host.mono_ms;
        let refuse = |me: &mut Self, refusal: KeysError| {
            me.seal_to(att, &refusal.to_error(re).to_bytes(), mono);
        };
        let op = if get {
            KeyGet::decode(plain).map(KeysOp::Get)
        } else {
            KeyPut::decode(plain).map(|p| KeysOp::Put(Box::new(p)))
        };
        let op = match op {
            Ok(op) => op,
            Err(why) => return refuse(self, KeysError::InvalidRequest(why)),
        };
        let manager = match &parts.list {
            DeviceList::Open { m, .. } => keys_manager(m.membership(), authority),
            _ => None,
        };
        let Some(manager) = manager else {
            return refuse(self, KeysError::Forbidden);
        };
        if self.keys_calls.len() >= MAX_KEY_CALLS {
            self.input_log
                .log(mono, || "a key op refused busy (too many waiting)".into());
            return refuse(self, KeysError::Busy(BUSY_CALLS));
        }
        self.keys_calls.push_back(KeysCall {
            attachment: att.to_owned(),
            manager,
            op,
        });
    }

    /// The key ops waiting for the runtime, oldest first.
    pub fn take_keys_calls(&mut self) -> Vec<KeysCall> {
        self.keys_calls.drain(..).collect()
    }

    /// The runtime's answer to a key op that came on `attachment`
    /// (`key_info`, `key_put_result`, or a session `error`). Nothing when
    /// the attachment is gone.
    pub fn keys_reply(&mut self, attachment: &str, bytes: &[u8], now_mono: u64) {
        self.seal_to(attachment, bytes, now_mono);
    }

    /// The runtime's answer to an unlock op that came on `attachment`
    /// (`unlock_pending`, `unlock_result`, or a session `error`). Nothing
    /// when the attachment is gone.
    pub fn unlock_reply(&mut self, attachment: &str, bytes: &[u8], now_mono: u64) {
        self.seal_to(attachment, bytes, now_mono);
    }

    /// `membership{entries}` → `membership_head{re}` (§R9.8): the entries
    /// carried on an open channel, applied as any carriage (§R9.3).
    fn membership_op<J: Journal>(
        &mut self,
        att: &str,
        plain: &[u8],
        re: Option<&str>,
        parts: &mut Parts<'_, J>,
    ) -> Vec<Effect> {
        let mono = parts.now.host.mono_ms;
        // The record's own bytes, parsed strictly once (duplicate keys,
        // exact numbers), as the `hello` route judges its carriage.
        let entries: Option<Vec<StrictValue>> = StrictValue::parse(plain, usize::MAX)
            .ok()
            .and_then(|v| v.get("data"))
            .and_then(|d| d.get("entries"))
            .and_then(|e| e.items());
        let Some(entries) = entries else {
            self.seal_to(
                att,
                &error(code::INVALID_REQUEST, re, None).to_bytes(),
                mono,
            );
            return Vec::new();
        };
        let DeviceList::Open { m, .. } = &mut parts.list else {
            self.seal_to(
                att,
                &error(code::BUSY, re, Some(DETAIL_UNPAIRED)).to_bytes(),
                mono,
            );
            return Vec::new();
        };
        let mut fences = HostFences::new(parts.host);
        let result = m.apply_carriage(&entries, &parts.now.host, &mut fences);
        let mut effects = fences.effects;
        // Design I.5.8 ("whose carriage"): a native's standing follows its
        // latest carriage, as its `hello`'s did. Caught up when the host now
        // holds the last entry it carried; an empty carriage changes nothing.
        if let Some(last) = entries
            .last()
            .map(|e| atem_client::membership::Entry::from_strict(e).ok())
        {
            let holds = last.is_some_and(|e| {
                m.membership()
                    .entry(e.seq)
                    .is_some_and(|ours| ours.hash() == e.hash())
            });
            if let Some(Phase::Open(a)) = self
                .by_attachment
                .get(att)
                .and_then(|handle| self.chans.get_mut(handle))
                .map(|c| &mut c.phase)
                && a.authority.client_kind == ClientKind::Native
            {
                a.caught_up = holds;
            }
        }
        let reply = match result.carried {
            Carried::NotRecorded | Carried::Refused | Carried::Crashed => {
                error(code::BUSY, re, Some(DETAIL_NOT_RECORDED)).to_bytes()
            }
            Carried::Unpaired => error(code::BUSY, re, Some(DETAIL_UNPAIRED)).to_bytes(),
            Carried::Frozen => error(code::ACCOUNT_FROZEN, re, None).to_bytes(),
            Carried::Committed | Carried::Unchanged => {
                match result.evaluation.as_ref().and_then(|e| invalid_of(e, re)) {
                    Some(e) => e.to_bytes(),
                    None => {
                        let pending: Vec<PendingRecovery> = m
                            .membership()
                            .pending_recovery(&parts.now.host)
                            .iter()
                            .map(PendingRecovery::of)
                            .collect();
                        r9::membership_head(&new_id(), re, m.head(), &pending)
                            .to_string()
                            .into_bytes()
                    }
                }
            }
        };
        self.seal_to(att, &reply, mono);
        // The carrier got its reply; everyone else the event.
        effects.extend(self.carried(&result, Some(att), parts));
        effects
    }

    fn announce_except<J: Journal>(&mut self, except: Option<&str>, parts: &mut Parts<'_, J>) {
        let DeviceList::Open { m, .. } = &parts.list else {
            return;
        };
        let pending: Vec<PendingRecovery> = m
            .membership()
            .pending_recovery(&parts.now.host)
            .iter()
            .map(PendingRecovery::of)
            .collect();
        let message = r9::membership_head(&new_id(), None, m.head(), &pending)
            .to_string()
            .into_bytes();
        // Not to principals being fenced in this pass: their fence error
        // is their last record.
        let atts: Vec<String> = self
            .chans
            .values()
            .filter_map(|c| match &c.phase {
                Phase::Open(a)
                    if Some(a.attachment.as_str()) != except
                        && !self.fence_errors.contains_key(&a.authority.name()) =>
                {
                    Some(a.attachment.clone())
                }
                _ => None,
            })
            .collect();
        for att in atts {
            self.seal_to(&att, &message, parts.now.host.mono_ms);
        }
    }

    /// `revoke_grant{grant_id}` → `grant_revoked{re}` (§R9.6, §R9.8): the
    /// grant id is journaled until its grant's expiry (≤ 256), then the
    /// browser's attachments are fenced through §H.
    fn revoke_grant<J: Journal>(
        &mut self,
        att: &str,
        _authority: &Authority,
        data: &Value,
        re: Option<&str>,
        parts: &mut Parts<'_, J>,
    ) -> Vec<Effect> {
        let mono = parts.now.host.mono_ms;
        let wall = parts.now.host.wall_ms;
        let Some(grant_id) = data
            .get("grant_id")
            .and_then(Value::as_str)
            .filter(|g| atem_client::session::wire::is_uuid_v4(g))
            .map(str::to_owned)
        else {
            self.seal_to(
                att,
                &error(code::INVALID_REQUEST, re, None).to_bytes(),
                mono,
            );
            return Vec::new();
        };
        let principal = format!("browser:{grant_id}");
        let until = self
            .chans
            .values()
            .find_map(|c| match &c.phase {
                Phase::Open(a) if a.authority.name() == principal => a.authority.expires_at,
                _ => None,
            })
            // Not live: the latest a grant of that id could still live,
            // after the host's trusted time (a wall clock that went back
            // can't shorten it).
            .unwrap_or(self.trusted_now(wall) + GRANT_MAX_LIFETIME_MS + GRANT_ISSUED_AHEAD_MS);
        if Arc::make_mut(&mut self.revoked)
            .revoke(&grant_id, until, wall)
            .is_err()
        {
            // Not recorded (a later hello with that grant isn't refused),
            // but a live browser is fenced at once anyway (fail closed).
            log("revoked grants journal full; a live browser is fenced in memory only");
            self.fence_errors.insert(
                principal.clone(),
                error(code::UNAUTHORIZED, None, Some("grant revoked")),
            );
            let effects = parts.host.fence_principal(&principal, 0);
            self.seal_to(
                att,
                &error(code::BUSY, re, Some("revoked grants journal full")).to_bytes(),
                mono,
            );
            return effects;
        }
        self.revoked_until.retain(|_, t| wall < *t);
        let t = self.revoked_until.entry(grant_id.clone()).or_insert(until);
        *t = (*t).max(until);
        let trusted = self.trusted_now(wall);
        if let Some(q) = &mut self.quarantine {
            q.anchor(trusted, mono);
        }
        // During a quarantine the write carries its record (§R9.6).
        let recorded = self.save_revoked(wall);
        // In effect at once, recorded or not (fail closed).
        self.fence_errors.insert(
            principal.clone(),
            error(code::UNAUTHORIZED, None, Some("grant revoked")),
        );
        let effects = parts.host.fence_principal(&principal, 0);
        let reply = match recorded {
            Ok(()) => r9::grant_revoked(&new_id(), re.unwrap_or_default())
                .to_string()
                .into_bytes(),
            Err(e) => {
                log(&format!("cannot record a revoked grant: {e}"));
                error(code::BUSY, re, Some("revocation not recorded")).to_bytes()
            }
        };
        self.seal_to(att, &reply, mono);
        effects
    }

    /// `approval_seen{binding, approval_id}` → `seen{re}` (§R9.9): the
    /// attachment has `control` (and `approval` for a scoped principal,
    /// checked by the authority), the approval is pending for exactly that
    /// session and process. Only the first seen of a device counts; later
    /// ones are answered `seen` too. A native device's first one is signed
    /// and sent to the relay (`push_seen`) until acknowledged; services and
    /// browsers are never hint recipients, so their seen suppresses
    /// nothing and nothing is signed.
    fn approval_seen<J: Journal>(
        &mut self,
        att: &str,
        authority: &Authority,
        data: &Value,
        re: Option<&str>,
        parts: &mut Parts<'_, J>,
    ) {
        let mono = parts.now.host.mono_ms;
        let target = data.get("binding").and_then(|b| b.get("target"));
        let session = target
            .and_then(|t| t.get("session_id"))
            .and_then(Value::as_str);
        let process = target
            .and_then(|t| t.get("process_gen"))
            .and_then(Value::as_str);
        let approval = data.get("approval_id").and_then(Value::as_str);
        let (Some(session), Some(process), Some(approval)) = (session, process, approval) else {
            self.seal_to(
                att,
                &error(code::INVALID_REQUEST, re, None).to_bytes(),
                mono,
            );
            return;
        };
        let current = parts
            .host
            .descriptor_of(session)
            .is_some_and(|d| d.process_gen == process);
        let pending = current
            && parts
                .host
                .pending_approvals(session)
                .iter()
                .any(|a| a == approval);
        if !pending {
            self.seal_to(att, &error(code::STALE_TARGET, re, None).to_bytes(), mono);
            return;
        }
        let device = match &authority.principal {
            Principal::Native { device_id } | Principal::Service { device_id } => device_id.clone(),
            Principal::Browser { grant_id, .. } => grant_id.clone(),
        };
        if self.seen.insert((approval.to_string(), device)) {
            log(&format!("{} saw approval {approval}", authority.name()));
        }
        if let Principal::Native { device_id } = &authority.principal {
            self.push.suppress(push_suppressed(parts));
            let wall = parts.now.host.wall_ms;
            self.push.seen(
                approval,
                session,
                process,
                device_id,
                signer_of(&parts.list),
                wall,
            );
        }
        let reply = r9::seen(&new_id(), re.unwrap_or_default())
            .to_string()
            .into_bytes();
        self.seal_to(att, &reply, mono);
    }

    // ── Push (§R9.9) ──

    /// An approval opened (`Effect::PushApproval`): its open hints, sealed
    /// per recipient. `created_at` is the `approval_request`'s (one clock
    /// for the card and the hint), `expires_at` = `created_at` + `wait_ms`
    /// (the hook's wait, at most what a hint may last).
    pub fn approval_opened<J: Journal>(
        &mut self,
        request: &r8::ApprovalRequest,
        wait_ms: u64,
        parts: &mut Parts<'_, J>,
    ) {
        self.push.suppress(push_suppressed(parts));
        let wall = parts.now.host.wall_ms;
        let Some(key) = approval_key(&parts.list, request) else {
            return;
        };
        let plain = atem_client::push::HintPlain {
            tool: request.tool.clone(),
            summary: request.summary.clone(),
        };
        self.push.opened(
            key,
            request.created_at,
            request.created_at.saturating_add(wait_ms),
            &plain,
            signer_of(&parts.list),
            wall,
        );
    }

    /// An approval stopped being pending (`Effect::PushResolved`): its
    /// resolved hint.
    pub fn approval_resolved<J: Journal>(
        &mut self,
        approval_id: &str,
        reason: r8::ApprovalCloseReason,
        parts: &mut Parts<'_, J>,
    ) {
        // Its `approval_closed` went out before this (the session host's
        // order): the scope check needs its session no longer, so the
        // bounded map only ever drops ended approvals' entries first.
        if self.approval_sessions.remove(approval_id).is_some() {
            self.approval_order.retain(|a| a != approval_id);
        }
        // Its first-seen marks too (a seen after it is `stale_target`).
        self.seen.retain(|(a, _)| a != approval_id);
        self.push.suppress(push_suppressed(parts));
        let reason = serde_json::to_value(reason)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let wall = parts.now.host.wall_ms;
        self.push
            .resolved(approval_id, &reason, signer_of(&parts.list), wall);
    }

    /// A native's task was admitted or settled (designs/offline-
    /// tasks.md §4.4; the bridge hands it over once its record is committed,
    /// so it is durable before any hint shows it): one `task_status` hint to
    /// its sender device, while that device is a native member holding
    /// `control` at the head (`push::task_hint_recipient`), the task, its
    /// status and its reason sealed to it (R9.9). Only while the welcome
    /// lists `host.task_hints` ([`R9Host::task_hints_advertised`]), and never
    /// while push is suppressed (`push_suppressed`). A task admitted or
    /// settled while either holds is never hinted for it later. While the
    /// link is down nothing is signed: the task's latest fact waits and is
    /// signed when the link returns ([`R9Host::link_up`]), its `created_at`
    /// then, so the relay's skew bound never refuses it for the outage. A
    /// new task's fact finding no room waits too, signed as room frees
    /// ([`R9Host::sign_waiting_tasks`]). Only a recipient's fact waits.
    pub fn task_status<J: Journal>(&mut self, fact: &push::HintFact, parts: &mut Parts<'_, J>) {
        if !self.host_work_enabled {
            return;
        }
        if let Some(why) = push_suppressed(parts) {
            self.push.suppress(Some(why));
            eprintln!(
                "atem runtime: r9: push: task hint {}: no hint ({why})",
                fact.hint_id
            );
            return;
        }
        self.push.suppress(None);
        let DeviceList::Open { m, .. } = &parts.list else {
            return;
        };
        if hint_recipient(m.membership(), fact).is_none() {
            self.push.drop_pending_task(fact);
            return;
        }
        if !self.push.task_signable(&fact.slot()) {
            self.push.defer_task(fact.clone());
            return;
        }
        self.sign_task(fact, parts);
    }

    /// A message to the people in Astation was recorded
    /// (designs/messages-and-tasks.md §4.3): one `astation_message` hint to
    /// each native member holding `manage` at the head, `plain` sealed to it,
    /// all of one fresh `hint_id`. Each goes as a `task_status` hint does
    /// ([`R9Host::task_status`]).
    pub fn astation_message<J: Journal>(
        &mut self,
        plain: &atem_client::push::AstationMessagePlain,
        parts: &mut Parts<'_, J>,
    ) {
        let DeviceList::Open { m, .. } = &parts.list else {
            return;
        };
        let hint_id = uuid::Uuid::new_v4().to_string();
        for (device_id, _) in atem_client::push::astation_message_recipients(m.membership()) {
            let fact = push::HintFact {
                hint_id: hint_id.clone(),
                device_id,
                told: push::Told::Message(plain.clone()),
            };
            self.task_status(&fact, parts);
        }
    }

    /// The facts waiting ([`push::HostPush::defer_task`]) that can be
    /// signed now, each signed in turn: at the link's return and at each
    /// pass, a tracked task's at once and new tasks' in order while there is
    /// room (an acknowledged task's slot, or one whose window ended). Only
    /// while the welcome lists `host.task_hints`.
    fn sign_waiting_tasks<J: Journal>(&mut self, parts: &mut Parts<'_, J>) {
        if !self.host_work_enabled {
            self.push.drop_pending_tasks();
            return;
        }
        while let Some(fact) = self.push.next_pending_task() {
            self.sign_task(&fact, parts);
        }
    }

    /// Signs `fact`'s hint now (the link is up and there is room): its
    /// recipient read again at the head.
    fn sign_task<J: Journal>(&mut self, fact: &push::HintFact, parts: &mut Parts<'_, J>) {
        let wall = parts.now.host.wall_ms;
        let DeviceList::Open { m, .. } = &parts.list else {
            return;
        };
        let pin = m.pin_of();
        let key = atem_client::push::TaskHintKey::new(
            m.membership(),
            &pin.host_id,
            pin.host_trust_gen,
            &fact.hint_id,
        );
        let Some(enc_key) = hint_recipient(m.membership(), fact) else {
            return;
        };
        self.push.task_status(
            key,
            &fact.device_id,
            &enc_key,
            fact.told.clone(),
            signer_of(&parts.list),
            wall,
        );
    }

    /// An episode `id` opened at `created_at` (§R9.9's `unlock_requested`,
    /// `key_needed` and `cred_requested`): its open hints, one per custodian
    /// at the committed head but those in `had`, who had theirs, `plain`
    /// sealed to each. `created_at` is on the host clock; the runtime hands an
    /// episode over only while the link can carry its hints
    /// ([`HostPush::episode_opened`]). Gives the custodians hinted, or why no
    /// hint goes (suppressed, no list, ...).
    pub fn episode_opened<P: push::HostKind, J: Journal>(
        &mut self,
        id: &str,
        created_at: u64,
        plain: P,
        had: &[String],
        parts: &mut Parts<'_, J>,
    ) -> Result<Vec<String>, String> {
        self.push.suppress(push_suppressed(parts));
        let wall = parts.now.host.wall_ms;
        let Some(key) = episode_key(&parts.list, id) else {
            return Err(push::NO_LIST.to_string());
        };
        self.push
            .episode_opened(key, created_at, plain, had, signer_of(&parts.list), wall)
    }

    /// These episodes ended (`reason`): each one's resolved hint, once.
    pub fn episodes_closed<P: push::HostKind, J: Journal>(
        &mut self,
        ids: &[String],
        reason: P::Reason,
        parts: &mut Parts<'_, J>,
    ) {
        self.push.suppress(push_suppressed(parts));
        let wall = parts.now.host.wall_ms;
        self.push
            .episodes_closed::<P>(ids, reason, signer_of(&parts.list), wall);
    }

    /// The episodes tracked, each with the custodians whose open hint the
    /// relay acknowledged.
    pub fn episodes_delivered<P: push::HostKind>(&mut self) -> Vec<(String, Vec<String>)> {
        self.push.episodes_delivered::<P>()
    }

    /// Why no hint may be signed now (push's own reasons: a halted journal, a
    /// frozen, faulted or held list, the recovery wait), so the runtime opens
    /// no episode of a key need or an access request meanwhile (review 2 of
    /// PR B, M2).
    pub fn hints_suppressed<J: Journal>(&self, parts: &Parts<'_, J>) -> Option<&'static str> {
        push_suppressed(parts)
    }

    /// Hints the pass signed for custodians promoted while a key need's
    /// episode is open, per `need_id`.
    pub fn take_key_hinted(&mut self) -> Vec<(String, Vec<String>)> {
        std::mem::take(&mut self.key_hinted)
    }

    /// Hints the pass signed for custodians promoted while their unlock is
    /// open, per unlock.
    pub fn take_unlock_hinted(&mut self) -> Vec<(String, Vec<String>)> {
        std::mem::take(&mut self.unlock_hinted)
    }

    /// Whether Atem's link carries relay messages now (an unlock's first
    /// hints are handed over only then).
    pub fn relay_up(&self) -> bool {
        self.link.is_some()
    }

    /// A relay message on Atem's link (`{"type":"relay",…}`): a `push_ack`
    /// ends the resends of what it names; a Station's message to this host
    /// (host-work-v1 §11.4) goes to the Station link, as received
    /// ([`R9Host::take_station_messages`]).
    #[cfg(test)]
    pub fn relay_message(&mut self, text: &str) {
        self.relay_message_stamped(text, None);
    }

    /// [`R9Host::relay_message`], a Station's message kept with `stamp`:
    /// the route counts on its socket when the host read it, so the Station
    /// link judges it at its place on the socket (designs/offline-tasks.md
    /// §3.7; [`R9Host::take_station_stamped`]).
    pub fn relay_message_stamped(&mut self, text: &str, stamp: Option<route::RouteContact>) {
        // The `op` alone is peeked with no whole-value parse: a Station
        // page that isn't strict JSON elsewhere (a lone surrogate) still
        // reaches the Station link, whose strict reader refuses it as a
        // Station fault (host-work-v1 §11.4; Task 30 review 5); one the
        // peek can't read (a duplicate `op` key, a page cut short) by its
        // top-level names, scanned (`peek`, Task 33 review m2). The
        // Station's custody put answers among them (#234), and its mailbox
        // messages to this host (host-work-v1 §11.5).
        #[derive(serde::Deserialize)]
        struct Peek {
            op: Option<String>,
        }
        let is_station = |op: &str| {
            is_station_message(op)
                || is_custody_message_to_host(op)
                || is_mailbox_message_to_host(op)
        };
        let station = match serde_json::from_str::<Peek>(text) {
            Ok(Peek { op }) => op.as_deref().is_some_and(is_station),
            Err(_) => peek::relay_op(text, is_station),
        };
        if station {
            // At most the App's relay messages of a pass (`RELAY_LIMIT`).
            self.station_inbox.push((text.to_owned(), stamp));
            return;
        }
        let Ok(value) = serde_json::from_str::<Value>(text) else {
            return;
        };
        let matched = self.push.ack(&value);
        if matched == 0 && value.get("op").and_then(Value::as_str) == Some("push_ack") {
            self.input_log.log(self.last_mono, || {
                "a push_ack acknowledged nothing pending".into()
            });
        }
    }

    /// The Station's messages received since the last call, in order (the
    /// bridge reads them with the shared reader, or drops them while the
    /// host has no Station link: no device list pinned).
    #[cfg(test)]
    pub fn take_station_messages(&mut self) -> Vec<String> {
        self.take_station_stamped()
            .into_iter()
            .map(|(text, _)| text)
            .collect()
    }

    /// [`R9Host::take_station_messages`], each with its stamp
    /// ([`R9Host::relay_message_stamped`]).
    pub fn take_station_stamped(&mut self) -> Vec<(String, Option<route::RouteContact>)> {
        std::mem::take(&mut self.station_inbox)
    }

    /// The head may have moved: open hints of devices no longer recipients
    /// (removed, or lost `control`) are never sent again (§R9.9, §R9.6).
    fn push_recipients<J: Journal>(&mut self, parts: &Parts<'_, J>) {
        let wall = parts.now.host.wall_ms;
        if let Some(signer) = signer_of(&parts.list) {
            self.push.sync_recipients(signer.log, wall);
        }
    }

    /// Hands the relay messages due now to `send` (Atem's link).
    pub fn flush_relay(&mut self, send: &mut dyn FnMut(String) -> bool) {
        self.push.flush(send);
    }

    /// The relay delivery's health for `atem status`.
    pub fn push_status(&self, now_wall: u64) -> push::PushStatus {
        self.push.status(now_wall)
    }

    /// The device list changed (a re-pin or unpair): the old identity's
    /// hints are dropped.
    pub fn reset_push(&mut self) {
        self.push.reset();
    }

    // ── Out ──

    /// A session-host message for the r9 attachment `att`: what its scope
    /// doesn't cover is left out (§R9.6: out-of-scope sessions don't
    /// exist for it), the rest sealed and queued.
    pub fn deliver(
        &mut self,
        att: &str,
        message: &R8Envelope,
        groups: &dyn SessionGroups,
        host_id: &str,
        now_mono: u64,
    ) {
        if let R8Envelope::Session(m) = message
            && let R8Op::ApprovalRequest(r) = &m.op
            && !self.approval_sessions.contains_key(&r.approval_id)
        {
            if self.approval_order.len() >= MAX_APPROVAL_SESSIONS
                && let Some(old) = self.approval_order.pop_front()
            {
                self.approval_sessions.remove(&old);
            }
            self.approval_order.push_back(r.approval_id.clone());
            self.approval_sessions
                .insert(r.approval_id.clone(), r.session_id.clone());
        }
        let Some(authority) = self.authority_of(att).cloned() else {
            return;
        };
        let approvals = &self.approval_sessions;
        let session_of = |id: &str| approvals.get(id).cloned();
        let Some(message) = scoped(&authority, message, groups, host_id, &session_of) else {
            return;
        };
        let bytes = r8::encode(&message);
        self.seal_to(att, &bytes, now_mono);
    }

    /// A terminal-v1 or chat-v1 message (raw JSON) for the r9 attachment
    /// `att`, about session `sid` (left out when out of its scope).
    pub fn deliver_family(
        &mut self,
        att: &str,
        sid: &str,
        text: &str,
        groups: &dyn SessionGroups,
        host_id: &str,
        now_mono: u64,
    ) {
        let Some(authority) = self.authority_of(att) else {
            return;
        };
        if !authority.session_in_scope(host_id, sid, groups.group(sid)) {
            return;
        }
        self.seal_to(att, text.as_bytes(), now_mono);
    }

    /// Bytes queued for `att`'s channel (terminal frames hold back while
    /// they wait).
    pub fn backlog(&self, att: &str) -> usize {
        self.by_attachment
            .get(att)
            .and_then(|h| self.chans.get(h))
            .map_or(0, |c| c.queued)
    }

    /// Whether the r9 attachment `att` may see approvals (cards, rules):
    /// unscoped principals may; a scoped one only with the `approval` op.
    pub fn sees_approvals(&self, att: &str) -> bool {
        self.authority_of(att).is_some_and(|a| {
            a.scope
                .as_ref()
                .is_none_or(|scope| scope.ops.contains(&Op::Approval))
        })
    }

    fn authority_of(&self, att: &str) -> Option<&Authority> {
        self.attached(att).map(|a| &a.authority)
    }

    fn attached(&self, att: &str) -> Option<&Attached> {
        let handle = self.by_attachment.get(att)?;
        match &self.chans.get(handle)?.phase {
            Phase::Open(a) => Some(a),
            _ => None,
        }
    }

    /// The session host closed the r9 attachment `att` (a fence): its
    /// error (a fence's, if one was noted for its principal) is the last
    /// record, then the channel closes.
    pub fn close_attachment(&mut self, att: &str, now_mono: u64) {
        let Some((ended, handle)) = self.by_attachment.remove_entry(att) else {
            return;
        };
        self.ended.push(ended);
        let Some(chan) = self.chans.get_mut(&handle) else {
            return;
        };
        let Phase::Open(mut a) = std::mem::replace(&mut chan.phase, Phase::Closing) else {
            return;
        };
        if let Some(e) = self.fence_errors.get(&a.authority.name())
            && let Ok(frame) = a.channel.seal(&e.to_bytes(), now_mono)
        {
            let text = envelope::frame(&handle, &frame);
            chan.queued += text.len();
            chan.queue.push_back(text);
        }
        a.channel.close();
        let why = self.closing.remove(att).unwrap_or(reason::CLOSED);
        chan.close.get_or_insert(why);
    }

    fn seal_to(&mut self, att: &str, plain: &[u8], now_mono: u64) {
        let Some(handle) = self.by_attachment.get(att).cloned() else {
            return;
        };
        let limit = self.limits.queued_bytes;
        let Some(chan) = self.chans.get_mut(&handle) else {
            return;
        };
        let Phase::Open(a) = &mut chan.phase else {
            return;
        };
        match a.channel.seal(plain, now_mono) {
            Ok(frame) => {
                let text = envelope::frame(&handle, &frame);
                chan.queued += text.len();
                chan.queue.push_back(text);
                if chan.queued > limit {
                    // Fallen behind: closed explicitly, never a silent drop.
                    log("a channel's output passed its bound; closed (busy)");
                    self.overflow(&handle, reason::BUSY);
                }
            }
            Err(e) => {
                // A limit reached (its lifetime, or its records or bytes,
                // §R9.7 "Limits") ends the channel `expired`; anything else
                // Atem can't seal is `busy`.
                let why = if close_reason(&e) == reason::EXPIRED {
                    reason::EXPIRED
                } else {
                    reason::BUSY
                };
                log(&format!(
                    "a channel can't take a record ({}); closing it with {why}",
                    e.code()
                ));
                self.overflow(&handle, why);
            }
        }
    }

    /// Closes `handle` at once with `why` (its queue goes); the attachment
    /// is gone from the session host by the next pass ([`R9Host::reap`]).
    fn overflow(&mut self, handle: &str, why: &'static str) {
        if let Some(chan) = self.chans.get_mut(handle) {
            chan.queue.clear();
            chan.queued = 0;
            chan.close = Some(why);
            if let Phase::Open(a) = std::mem::replace(&mut chan.phase, Phase::Closing) {
                self.dead.push(a.attachment.clone());
                self.by_attachment.remove(&a.attachment);
                self.ended.push(a.attachment.clone());
            }
        }
    }

    /// Attachments whose channel closed on Atem's side (overflow): the
    /// session host forgets them.
    pub fn reap<J: Journal>(&mut self, parts: &mut Parts<'_, J>) -> Vec<Effect> {
        let mut effects = Vec::new();
        for att in std::mem::take(&mut self.dead) {
            effects.extend(parts.host.disconnect(&att));
        }
        effects
    }

    /// Hands what is queued to the link: the `unknown_channel` closes, then
    /// each channel's queue in turn, and each closing channel's `close`
    /// once its queue drained. `send` refuses when the link is full; the
    /// rest waits.
    pub fn flush(&mut self, send: &mut dyn FnMut(String) -> bool) {
        if !self.flush_closes(send) {
            return;
        }
        // Fair service: one message per channel per round, the rounds
        // starting with the channel the link last refused, so a busy
        // channel can't hold the others back (§R9.7a "Bounds").
        let mut handles: Vec<String> = self.chans.keys().cloned().collect();
        if let Some(cursor) = &self.flush_cursor {
            // Resume at the refused channel (it goes first next time).
            let at = handles.partition_point(|h| h < cursor);
            handles.rotate_left(at);
        }
        loop {
            let mut progressed = false;
            for handle in &handles {
                let Some(chan) = self.chans.get_mut(handle) else {
                    continue;
                };
                if let Some(text) = chan.queue.pop_front() {
                    let len = text.len();
                    if !send(text.clone()) {
                        chan.queue.push_front(text);
                        self.flush_cursor = Some(handle.clone());
                        return;
                    }
                    chan.queued = chan.queued.saturating_sub(len);
                    progressed = true;
                } else if let Some(why) = chan.close {
                    if !send(envelope::close(handle, Some(why))) {
                        self.flush_cursor = Some(handle.clone());
                        return;
                    }
                    self.chans.remove(handle);
                    progressed = true;
                }
            }
            if !progressed {
                return;
            }
        }
    }

    // ── Time ──

    /// The pass: handshakes past their step (10 s), channels past their
    /// lifetime (24 h, or the expiry), and principals whose expiry passed
    /// (fenced through §H: a revocation, §R9.6).
    pub fn tick<J: Journal>(&mut self, parts: &mut Parts<'_, J>) -> Vec<Effect> {
        let mono = parts.now.host.mono_ms;
        let wall = parts.now.host.wall_ms;
        self.last_mono = mono;
        self.browsers_refused(wall, mono);
        let mut effects = self.reap(parts);
        // A hold a carriage outside any channel began (the host's own
        // fetch): the open channels close with it.
        effects.extend(self.close_for_update(parts));
        let mut timeouts = Vec::new();
        let mut ended = Vec::new();
        let mut expired = Vec::new();
        for (handle, chan) in &self.chans {
            match &chan.phase {
                Phase::AwaitInit { deadline } if mono > *deadline => timeouts.push(handle.clone()),
                Phase::AwaitFinish(f) if mono > f.deadline_ms() => timeouts.push(handle.clone()),
                Phase::Open(a) if a.authority.expired(wall) => expired.push(a.authority.name()),
                Phase::Open(a) if mono >= a.channel.deadline_ms() => ended.push(handle.clone()),
                _ => {}
            }
        }
        for handle in timeouts {
            let frame = Some(chwire::clear_error(ClearCode::HandshakeFailed));
            self.reply_and_close(&handle, frame, reason::HANDSHAKE_FAILED);
        }
        for handle in ended {
            effects.extend(self.fail(&handle, reason::EXPIRED, parts));
        }
        expired.sort();
        expired.dedup();
        for principal in expired {
            log(&format!("{principal} expired; fenced"));
            self.fence_errors.insert(
                principal.clone(),
                error(code::UNAUTHORIZED, None, Some("expired")),
            );
            // The principal's expiry is its channels' lifetime ending
            // (§R9.7 "Limits"): their close says so, chosen before the
            // fence closes them.
            for chan in self.chans.values() {
                if let Phase::Open(a) = &chan.phase
                    && a.authority.name() == principal
                {
                    self.closing.insert(a.attachment.clone(), reason::EXPIRED);
                }
            }
            effects.extend(parts.host.fence_principal(&principal, 0));
        }
        let before = self.revoked.len();
        Arc::make_mut(&mut self.revoked).prune(wall);
        if self.revoked.len() < before {
            // An entry pruned at this wall time would name a valid grant
            // again if the clock went back below it.
            self.bound.high_water = self.bound.high_water.max(wall);
        }
        self.push_recipients(parts);
        self.push.tick(push_suppressed(parts), wall);
        // Task facts waiting for room: signed as acknowledgments and ended
        // windows free it.
        self.sign_waiting_tasks(parts);
        // A custodian promoted while an unlock is open gets its hint
        // (unlock custody: "the host resends the hints when its custodian
        // set changes").
        let hinted = self
            .push
            .episode_custodians::<UnlockPlain>(signer_of(&parts.list), wall);
        self.unlock_hinted.extend(hinted);
        // So does one promoted while a key need's episode is open (K
        // rotation v2).
        let hinted = self
            .push
            .episode_custodians::<KeyPlain>(signer_of(&parts.list), wall);
        self.key_hinted.extend(hinted);
        // And one promoted while an access request is open.
        self.push
            .episode_custodians::<CredRequest>(signer_of(&parts.list), wall);
        effects
    }

    // ── Revoked grants journal ──

    fn load_revoked(&mut self, pin_floor: Option<u64>) {
        let Some(path) = self.revoked_path.clone() else {
            return;
        };
        let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
        let sidecar = path.with_file_name(revoked::SIDECAR_FILE);
        let main = revoked::load(&path);
        let side = revoked::load_sidecar(&sidecar);
        let asides = revoked::damaged_asides(&dir);
        // The pairing's copy of the bound (§R9.6): a floor alongside
        // everything else. Unreadable on a pinned host, or above the
        // journal's sidecar (a journal restored or rolled back), the
        // journal can't be vouched for.
        let copy = self.pairing_copy.as_deref().map(revoked::load_sidecar);
        let copy_bound = match &copy {
            Some(revoked::SidecarLoaded::Read(b)) => *b,
            _ => revoked::Bound::default(),
        };
        let copy_lost =
            pin_floor.is_some() && matches!(copy, Some(revoked::SidecarLoaded::Unreadable));
        self.copy_bound = copy_bound;
        // The files vouch for each other (§R9.6): every write leaves both
        // (the sidecar first), and damage leaves a copy aside. A pinned
        // device list vouches for them too (the pin seeds them). Only a
        // host with none of them and no pinned list is fresh.
        if matches!(main, revoked::Loaded::Missing)
            && side == revoked::SidecarLoaded::Missing
            && !asides
        {
            let Some(floor) = pin_floor else {
                // Fresh; the pairing's copy (an earlier pairing's) still
                // floors the bound.
                self.bound = copy_bound;
                self.write_pairing_copy();
                return;
            };
            // Lost: the floor is the pairing's copy of the bound (the
            // trusted time, kept outside the journal directory), the
            // pinned list's floor and the journal directory's newest write.
            self.bound = copy_bound.max(revoked::Bound {
                until: 0,
                high_water: floor.max(revoked::newest_mtime(&dir)),
            });
            log(&format!(
                "the revoked grants are missing on a host with a pinned device list (the \
                 journal directory was removed?); browser grants are refused for at least \
                 65 min and until the wall clock passes {}",
                self.bound.floor()
            ));
            self.quarantine = Some(revoked::Quarantine::starting(self.bound.floor()));
            self.write_pairing_copy();
            return;
        }
        let mut record = None;
        let main_lost = match main {
            revoked::Loaded::Missing => true,
            revoked::Loaded::Unreadable => {
                self.revoked_damaged = revoked::Damaged::found();
                true
            }
            revoked::Loaded::Read {
                revoked: map,
                quarantine,
            } => {
                for (id, until) in map {
                    self.revoked_until.insert(id.clone(), until);
                    let _ = Arc::make_mut(&mut self.revoked).revoke(&id, until, 0);
                }
                record = quarantine;
                false
            }
        };
        let mut copy_ahead = copy_lost;
        let (mut bound, side_lost) = match side {
            revoked::SidecarLoaded::Read(b) => {
                copy_ahead |= copy_bound.high_water > b.high_water || copy_bound.until > b.until;
                (b, false)
            }
            other => {
                if other == revoked::SidecarLoaded::Unreadable {
                    self.sidecar_damaged = revoked::Damaged::found();
                }
                // The bound is lost: rebuilt from what is there (below),
                // and, as an extra floor, the newest write time left in the
                // journal directory (each write left its wall time there).
                (
                    revoked::Bound {
                        until: 0,
                        high_water: revoked::newest_mtime(&dir).max(pin_floor.unwrap_or(0)),
                    },
                    true,
                )
            }
        };
        bound.until = bound.until.max(record.map_or(0, |(_, u)| u));
        bound.cover(self.revoked_until.values().copied());
        let bound = bound.max(copy_bound);
        self.bound = bound;
        self.write_pairing_copy();
        if main_lost || side_lost || copy_ahead {
            // A revocation a lost file held can't be told from none
            // (§R9.6, fail closed): every browser grant is refused until
            // any grant it could name has expired, no earlier than the
            // previous end or the high-water mark + the window (a wall
            // clock set back can't shorten it), and for the window on this
            // process's monotonic clock. A damaged file is kept aside at
            // the first pass, and every write carries the quarantine.
            let what = match (main_lost, side_lost) {
                (true, true) => "revoked_grants and revoked_quarantine are unreadable or missing",
                (true, false) => "revoked_grants is unreadable or missing",
                (false, true) => "revoked_quarantine is unreadable or missing",
                (false, false) => {
                    "pairing/revoked_floor is unreadable or above the journal's bound (the \
                     journal restored or rolled back?)"
                }
            };
            log(&format!(
                "{what}; browser grants are refused for at least 65 min and until the wall \
                 clock passes {}",
                bound.floor()
            ));
            self.quarantine = Some(revoked::Quarantine::starting(bound.floor()));
        } else if let Some((started_at, until)) = record {
            let until = until.max(bound.until);
            log(&format!(
                "revoked_grants records a quarantine until {until}; browser grants \
                 are refused until then and for 65 min of this process"
            ));
            self.quarantine = Some(revoked::Quarantine::restored(started_at, until));
            self.quarantine_recorded = true;
        }
    }

    /// Raises the pairing's copy of the bound to the bound in memory, best
    /// effort (at load; every write does it before the sidecar). Without a
    /// pairing directory there is nothing to write.
    fn write_pairing_copy(&mut self) {
        match self.raise_pairing_copy(self.bound) {
            Ok(merged) => self.bound = merged,
            Err(e) => log(&format!("cannot write pairing/revoked_floor: {e}")),
        }
    }

    /// The pairing's copy raised to `bound`, durably, and never lowered:
    /// the file is read each time (a pin may have raised it while this
    /// engine runs), and the result is the max of what it holds, what this
    /// engine last wrote and `bound`. Returns that max, which the caller
    /// writes to the sidecar too (so the sidecar is never below the copy).
    fn raise_pairing_copy(&mut self, bound: revoked::Bound) -> std::io::Result<revoked::Bound> {
        let Some(copy) = self.pairing_copy.clone() else {
            return Ok(bound);
        };
        if !copy.parent().is_some_and(Path::is_dir) {
            return Ok(bound);
        }
        let on_disk = revoked::load_sidecar(&copy);
        let mut want = self.copy_bound.max(bound);
        if let revoked::SidecarLoaded::Read(b) = on_disk {
            want = want.max(b);
        }
        if on_disk != revoked::SidecarLoaded::Read(want) {
            revoked::write_atomic(&copy, &revoked::encode_sidecar(want), None)?;
        }
        self.copy_bound = want;
        Ok(want)
    }

    /// The host's trusted time: its wall clock, never below the high-water
    /// mark (a wall clock that went back). Every revocation, quarantine and
    /// retention bound is computed from it.
    fn trusted_now(&self, wall: u64) -> u64 {
        wall.max(self.bound.high_water)
    }

    /// Why browser grants are refused now, if they are: the revoked grants
    /// couldn't be read (see `quarantine`), or the wall clock is below the
    /// high-water mark (it went back). Anchors a quarantine found at this
    /// start, records it durably (retried once a second), and ends it
    /// (dropping the record from the file).
    fn browsers_refused(&mut self, wall: u64, mono: u64) -> Option<&'static str> {
        let trusted = self.trusted_now(wall);
        if let Some(q) = &mut self.quarantine {
            q.anchor(trusted, mono);
            if !q.ended(wall, mono) {
                if !self.quarantine_recorded && mono >= self.quarantine_retry_at {
                    match self.save_revoked(wall) {
                        Ok(()) => log("the revoked-grants quarantine is recorded"),
                        Err(e) => {
                            if self.quarantine_retry_at == 0 {
                                log(&format!("cannot record the revoked-grants quarantine: {e}"));
                            }
                            self.quarantine_retry_at = mono + 1_000;
                        }
                    }
                }
                return Some(DETAIL_REVOKED_UNREADABLE);
            }
            self.quarantine = None;
            self.quarantine_recorded = false;
            log("the revoked-grants quarantine ended; browser grants are admitted again");
            if let Err(e) = self.save_revoked(wall) {
                // The record (or the damaged file) stays: the next start is
                // quarantined again (fail closed).
                log(&format!(
                    "cannot drop the revoked-grants quarantine record: {e}"
                ));
            }
        }
        if wall < self.bound.behind() {
            if !self.clock_back_logged {
                self.clock_back_logged = true;
                log(&format!(
                    "the host wall clock is behind the revoked grants' high-water mark ({}); \
                     browser grants are refused until it catches up (there is no override: \
                     wait for the clock; removing runtime/ or the revoked grants' files doesn't \
                     lift it, pairing/revoked_floor keeps the bound)",
                    self.bound.behind()
                ));
            }
            return Some(DETAIL_CLOCK_BACK);
        }
        self.clock_back_logged = false;
        None
    }

    /// Writes the file: the known revocations and, during a quarantine,
    /// its record. Damaged files still in place are kept aside first (and
    /// never replaced unless that worked); the sidecar's bound (the record's
    /// end, the high-water mark raised to `wall`) is durable before the
    /// file is replaced.
    fn save_revoked(&mut self, wall: u64) -> std::io::Result<()> {
        let record = match &self.quarantine {
            None => None,
            Some(q) => Some(
                q.wall
                    .ok_or_else(|| std::io::Error::other("quarantine not anchored"))?,
            ),
        };
        let mut bound = self.bound;
        bound.high_water = bound.high_water.max(wall);
        // Every retained entry ends within the window after the high-water
        // mark, so a later quarantine (high-water + window) outlives it.
        bound.cover(self.revoked_until.values().copied());
        if let Some((_, until)) = record {
            bound.until = bound.until.max(until);
        }
        let Some(path) = self.revoked_path.clone() else {
            self.bound = bound;
            return Ok(());
        };
        let sidecar = path.with_file_name(revoked::SIDECAR_FILE);
        let crash = self.revoked_crash();
        for (damaged, file) in [
            (&mut self.revoked_damaged, &path),
            (&mut self.sidecar_damaged, &sidecar),
        ] {
            if let Some(aside) = damaged.keep(file, wall, crash)? {
                log(&format!(
                    "the damaged {} is kept as {}",
                    file.file_name().unwrap_or_default().to_string_lossy(),
                    aside.file_name().unwrap_or_default().to_string_lossy()
                ));
            }
        }
        // The pairing's copy first: it survives the journal directory. A
        // copy a pin raised meanwhile raises this bound too.
        let bound = self.raise_pairing_copy(bound)?;
        revoked::write_atomic(&sidecar, &revoked::encode_sidecar(bound), None)?;
        self.bound = bound;
        revoked::checkpoint(revoked::Step::SidecarWritten, crash)?;
        let body = revoked::encode(&self.revoked_until, record);
        revoked::write_atomic(&path, &body, crash)?;
        if self.quarantine.is_some() {
            self.quarantine_recorded = true;
        }
        Ok(())
    }

    #[cfg(test)]
    fn revoked_crash(&self) -> Option<revoked::Step> {
        self.revoked_crash
    }

    #[cfg(not(test))]
    fn revoked_crash(&self) -> Option<revoked::Step> {
        None
    }
}

/// Why no push hint or seen may be signed or sent now (§R9.9 with §R9.3,
/// §R9.4 and r8 §I): no device list, a held, frozen or faulted one, or a
/// halted session journal.
fn push_suppressed<J: Journal>(parts: &Parts<'_, J>) -> Option<&'static str> {
    if parts.host.journal_halted() {
        return Some("journal halted");
    }
    match &parts.list {
        DeviceList::Open { m, .. } if m.is_frozen() => Some("device list frozen"),
        DeviceList::Open { m, .. } if m.faulted().is_some() => Some("device list faulted"),
        DeviceList::Open { m, .. } if m.held().is_some() => Some("device list held"),
        // Held at an action this build doesn't know (designs/groups.md
        // §8): no push hint.
        DeviceList::Open { m, .. } if m.needs_update().is_some() => {
            Some(crate::session_protocol::membership::NEEDS_UPDATE_HELD)
        }
        // Paired during the account's recovery (#234 item 2): its own
        // `add_host` isn't in its committed list yet, so no device would
        // take a hint it signs.
        DeviceList::Open { m, .. } => m.recovery_wait(&parts.now.host).map(|w| w.route()),
        DeviceList::Failed(_) => Some("device list failed"),
        DeviceList::None => Some(push::NO_LIST),
    }
}

/// The verified log and the host key that sign hints and seens.
fn signer_of<'a>(list: &'a DeviceList<'_>) -> Option<push::Signer<'a>> {
    match list {
        DeviceList::Open { m, key } => Some(push::Signer {
            log: m.membership(),
            key,
        }),
        _ => None,
    }
}

/// An approval's push identity on this host (§R9.9).
fn approval_key(
    list: &DeviceList<'_>,
    request: &r8::ApprovalRequest,
) -> Option<atem_client::push::ApprovalKey> {
    let DeviceList::Open { m, .. } = list else {
        return None;
    };
    let pin = m.pin_of();
    Some(atem_client::push::ApprovalKey::new(
        m.membership(),
        &pin.host_id,
        pin.host_trust_gen,
        &request.session_id,
        &request.process_gen,
        &request.approval_id,
    ))
}

/// The device id of `authority` when it may call the unlock ops at
/// `list`'s head (the host's committed head): a native member that is a
/// custodian there (`may_unlock`: in effect, holding `manage`, a P-256
/// `auth_key`; nobody on a frozen list), and whose channel was admitted
/// with that same `auth_key` (Atem's reading R67, as `holds_manage`
/// checks a manager's key).
pub(crate) fn unlock_custodian(
    list: &atem_client::membership::Membership,
    authority: &Authority,
) -> Option<String> {
    let Principal::Native { device_id } = &authority.principal else {
        return None;
    };
    (atem_client::session::unlock::may_unlock(list, &authority.principal)
        && atem_client::custody::custodian(list, device_id)
            .is_some_and(|c| c.auth_key == authority.key))
    .then(|| device_id.clone())
}

/// The caller of a key op: a custodian at `list`'s head (`may_keys`)
/// admitted with that custodian's `auth_key`.
pub(crate) fn keys_manager(
    list: &atem_client::membership::Membership,
    authority: &Authority,
) -> Option<String> {
    let Principal::Native { device_id } = &authority.principal else {
        return None;
    };
    (atem_client::session::keys::may_keys(list, &authority.principal)
        && atem_client::custody::custodian(list, device_id)
            .is_some_and(|c| c.auth_key == authority.key))
    .then(|| device_id.clone())
}

/// An episode's push identity on this host (R9.9): the pinned list's account
/// and genesis, this host and its trust generation, the episode's own `id`.
fn episode_key(list: &DeviceList<'_>, id: &str) -> Option<atem_client::push::EpisodeKey> {
    let DeviceList::Open { m, .. } = list else {
        return None;
    };
    let pin = m.pin_of();
    Some(atem_client::push::EpisodeKey::new(
        m.membership(),
        &pin.host_id,
        pin.host_trust_gen,
        id,
    ))
}

/// §R9.7a: the compact inner frame, or its `ct`, over the bound.
fn inner_too_large(frame: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Peek<'a> {
        #[serde(borrow, default)]
        ct: Option<&'a str>,
    }
    if frame.len() > MAX_INNER_FRAME {
        return true;
    }
    serde_json::from_slice::<Peek>(frame)
        .ok()
        .and_then(|p| p.ct)
        .is_some_and(|ct| ct.len() > MAX_CT_CHARS)
}

/// `membership_invalid`/`membership_incomplete` of a `membership` op's
/// evaluation (its stop), if any.
fn invalid_of(
    eval: &atem_client::membership::Evaluation,
    re: Option<&str>,
) -> Option<SessionError> {
    use atem_client::membership::Stop;
    match &eval.stop {
        Some(Stop::Invalid { .. }) | Some(Stop::NeedBefore { .. }) => admission_error(
            &eval.admission(
                "",
                false,
                &HostNow {
                    wall_ms: 0,
                    mono_ms: 0,
                    boot_id: String::new(),
                },
            ),
            re,
        ),
        _ => None,
    }
}

/// `message` as `authority` may see it: sessions out of its scope left out
/// of snapshots, events about them dropped; approvals only with the
/// `approval` op (§R9.6). Unscoped (native) principals see everything.
fn scoped(
    authority: &Authority,
    message: &R8Envelope,
    groups: &dyn SessionGroups,
    host_id: &str,
    approval_session: &dyn Fn(&str) -> Option<String>,
) -> Option<R8Envelope> {
    let Some(scope) = &authority.scope else {
        return Some(message.clone());
    };
    let in_scope = |sid: &str| authority.session_in_scope(host_id, sid, groups.group(sid));
    let approvals = scope.ops.contains(&Op::Approval);
    let R8Envelope::Session(m) = message else {
        return Some(message.clone());
    };
    let mut m = m.clone();
    match &mut m.op {
        R8Op::Sessions { sessions, .. } => sessions.retain(|d| in_scope(&d.session_id)),
        R8Op::SessionChanged { descriptor, .. } if !in_scope(&descriptor.session_id) => {
            return None;
        }
        R8Op::LeaseChanged { session_id, .. } if !in_scope(session_id) => return None,
        R8Op::ApprovalRules { session_id, .. } if !approvals || !in_scope(session_id) => {
            return None;
        }
        R8Op::ApprovalRequest(r) if !approvals || !in_scope(&r.session_id) => return None,
        // Its session from the request it closes; unknown: left out.
        R8Op::ApprovalClosed { approval_id, .. }
            if !approvals || !approval_session(approval_id).is_some_and(|s| in_scope(&s)) =>
        {
            return None;
        }
        R8Op::Receipt(r) if !in_scope(&r.target.session_id) => return None,
        R8Op::Receipts { receipts } => receipts.retain(|r| in_scope(&r.target.session_id)),
        _ => {}
    }
    Some(R8Envelope::Session(m))
}
