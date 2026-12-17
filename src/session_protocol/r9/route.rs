//! The host route proof on the host (atem-session-v1.md §R9.7b).
//!
//! On every new host connection the relay sends
//! `{"type":"relay","op":"host_challenge","v":1,"nonce","room"}`, before
//! anything is routed and before Astation (if any) authenticates the link.
//! A host with a pinned device list that can serve (not held, frozen or
//! faulted; its journal not halted; its `host_channel_key` loaded) answers
//! a challenge with `{"type":"relay","op":"host_route","v":1,
//! "proof":{body, sig}}`, signed at its current head with the `atem_id` the
//! link was opened with and the challenge's room. Anything else gets no
//! answer: a host without a list, or one that can't serve, sends nothing
//! (one runtime.log line, never content), and so does a malformed
//! challenge or one naming another room than the link's. The challenge is
//! never authority for anything else.
//!
//! The answer is made by the link's reader task as the challenge arrives
//! (the connect-time authentication reads nothing else meanwhile), from a
//! [`RouteHandle`] the broker keeps current each pass ([`RouteState`]).
//! One proof at a time on a relay link: its first challenge only before
//! the link is routed or Astation-authenticated, as before; then, while the
//! link isn't routed (Astation's authentication of it included), a fresh
//! challenge on the same connection only [`FRESH_AFTER`] after its proof's
//! verdict, or after that proof counted as unanswered, with no verdict
//! [`UNANSWERED_AFTER`] after it went (agreed with Astation, #120
//! 7273981239: how the Station recovers a temporary admission failure, a
//! fresh nonce 65 s after the failed attempt, Astation PR #268, with no
//! reconnect). The reader counts the proof unanswered at that mark itself
//! ([`LinkRoute::unanswered_at`]); that mark only enables the fresh
//! challenge: a verdict counts for the link's latest proof whenever it
//! comes, since the Station never sends an earlier attempt's verdict once it
//! challenged again (ruling R72), and a duplicate is ignored. The fresh
//! proofs speak for the route identity of the link's first: one under
//! another identity, or on a socket the bridge retired
//! (`AstationClient::retire_route`, through [`LinkRoute::retired_flag`]),
//! isn't answered; a route that retires itself so has the App reconnect
//! the link once, in every build (`AstationClient::relay_route_retired`).
//!
//! Astation's local link (`:8080`) carries the same challenge from the
//! selected Station, forwarded unchanged by Astation's proxy, so the
//! Station can tell which host calls it (the delegated host-work design
//! I.5.8, "Which host is calling"; the control feeds on, or unlock
//! custody's plumbing on a host with a pinned list, #234,
//! [`Carrier::Local`]). It is answered through the same code, for the same
//! room and `atem_id` as the relay link, with a proof of the proxy kind
//! (`atem-host-route-proxy`, [`RouteKind::Proxy`]; agreed with Astation
//! 2026-11-16, #174), which no relay verifier takes for a route: Atem
//! doesn't authenticate its local peer, so whoever holds the local link may
//! get a proof for a nonce it chose, and must not route a relay connection
//! as this host with it. The rules are a local link's: only while Astation
//! has authenticated the link (as the paired Astation); one proof at a time
//! in an authenticated generation, the first at once (a re-authentication
//! on the socket is a new generation) and a fresh one only [`FRESH_AFTER`]
//! after the verdict on the generation's previous proof (agreed with
//! Astation, #120 7237859171: how a Station recovers B-1, a
//! `service_suspended` refusal, with no reconnect), or after that proof
//! counted as unanswered, with no verdict [`UNANSWERED_AFTER`] after it
//! went (Atem's reading, for Astation's confirmation); and never again on
//! the socket once this host's identity changed on it (host-work-v1 §11.4,
//! "An identity change": retired by the bridge, or found by the route at a
//! challenge or an authentication). The link's client answers it in order
//! with Astation's messages, never the reader, so a challenge Astation
//! forwards right after its authentication reply is judged after that
//! reply; one that comes before, or too early for a fresh proof, is ignored
//! with a line, never queued. Its times are still the reader's (when it
//! read the challenge or the verdict, [`LinkRoute::answer_under_at`],
//! [`LinkRoute::on_reply_at`]), so a fresh challenge's 30 s run from the
//! verdict's read, however late a pass handles it. Its verdict is
//! informational: a runtime.log line; an `ok` naming another head than the
//! latest proof's is an earlier proof's, ignored (a refusal names none, so
//! a late one still counts).
//!
//! On either carrier, each `ok` that counts for the link's latest proof is
//! followed on the same socket, with `host.senders` or `host.native_mail`
//! on (the opt-ins, or the debug hook), by one `host_features` listing each
//! that runs ([`LinkRoute::announcement`]; agreed with Astation, #120
//! 7428460136, and designs/offline-tasks.md §2.4): the Station takes it
//! only on a connection whose latest proof verified, and a new proof, a
//! refusal, a suspension or a disconnect retires it there.
use super::HostKey;
use atem_client::encoding::Hash32;
use atem_client::host_route::{
    HostChallenge, HostRouteBody, RelayReply, RouteKind, host_route_message, sign_host_route_as,
};
use atem_client::membership::Head;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// runtime.log lines about challenges on one link at most: a relay link
/// per proof (its first, then each fresh one on its connection), a local
/// link per authentication (each re-authentication on its socket has its
/// own allowance), so a long-lived link keeps logging its answers and
/// verdicts ...
const MAX_LINES_PER_LINK: u32 = 8;
/// ... under this cap for the whole socket.
const MAX_LINES_PER_SOCKET: u32 = 32;
/// A link answers a fresh challenge this long after the verdict on its
/// previous proof (a local link's: in the same authentication), on the
/// monotonic clock (the connect loop's retry after a suspension,
/// `app::suspension::RETRY_AFTER`; agreed with Astation, #120 7237859171,
/// and for a relay link #120 7273981239), or after that proof counted as
/// unanswered ([`UNANSWERED_AFTER`]).
const FRESH_AFTER: Duration = Duration::from_secs(30);
/// A link's proof with no verdict this long after it was answered (a local
/// link's: after its reader read the challenge, which its client answers in
/// the pass that takes it) counts as unanswered (the Station calls'
/// retirement window, `delegated::sync::SYNC_TIMEOUT_MS`): a fresh
/// challenge is answered [`FRESH_AFTER`] after this mark. On a local link
/// its verdict, if one comes, is ignored (Atem's reading, for Astation's
/// confirmation); on a relay link it still counts (ruling R72: the Station
/// never sends an earlier attempt's verdict once it challenged again), so
/// the mark only enables the fresh challenge (agreed with Astation, #120
/// 7273981239, which extends the local rule: the Station challenges a relay
/// link again 65 s after its failed attempt, so 35 + 30 s).
const UNANSWERED_AFTER: Duration = Duration::from_secs(35);
/// How long a challenge that arrives while the runtime is still opening its
/// device list waits for it (the link connects while the broker starts).
pub const STARTUP_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// What the host signs for (its pinned list's identity at its head).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteIdentity {
    pub account_id: String,
    pub genesis_hash: Hash32,
    pub host_id: String,
    pub head: Head,
    /// The entry hashes from seq 1 to `head` (a relay's `host_route_ok`
    /// must name one of them).
    pub chain: Arc<Vec<Hash32>>,
}

/// What the relay said of this link's proof (§R9.7b), checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteResult {
    /// `host_route_ok` naming this host and a head it holds.
    Routed { host_id: String, head: Head },
    /// `host_route_refused` with the verifier's code.
    Refused(String),
    /// `host_route_refused` with the Station's `service_suspended` and its
    /// text (the delegated host-work design III.5): the proof verified and
    /// the Station doesn't serve the route's account. The host shows the
    /// text and retries; never a revocation, no R9 state changes.
    Suspended(String),
}

/// Whether the host answers a challenge now.
#[derive(Clone, Default)]
pub enum RouteState {
    /// The broker hasn't opened its device list yet.
    #[default]
    Starting,
    /// No answer, and why (for the log line).
    Off(&'static str),
    Ready {
        id: RouteIdentity,
        key: Arc<HostKey>,
    },
}

impl RouteState {
    /// The same answer (identity and key) as `other`.
    pub fn same(&self, other: &RouteState) -> bool {
        match (self, other) {
            (RouteState::Starting, RouteState::Starting) => true,
            (RouteState::Off(a), RouteState::Off(b)) => a == b,
            (RouteState::Ready { id: a, key: ka }, RouteState::Ready { id: b, key: kb }) => {
                a == b && Arc::ptr_eq(ka, kb)
            }
            _ => false,
        }
    }
}

/// The broker's current [`RouteState`], shared with the link's reader.
pub type RouteHandle = Arc<Mutex<RouteState>>;

pub fn new_handle() -> RouteHandle {
    Arc::new(Mutex::new(RouteState::default()))
}

/// Sets `handle` to `state` (only when it changed). `true` when the host
/// can answer challenges again after it couldn't (`Off` to `Ready`: a list
/// pinned, a held list reconciled): a link opened meanwhile answered none,
/// so the broker reconnects it once to prove its route (§R9.7b). The first
/// state after `Starting` is no such event (a link waits for it).
pub fn set(handle: &RouteHandle, state: RouteState) -> bool {
    let mut current = handle.lock().unwrap_or_else(|e| e.into_inner());
    if current.same(&state) {
        return false;
    }
    let serving_again =
        matches!(*current, RouteState::Off(_)) && matches!(state, RouteState::Ready { .. });
    *current = state;
    serving_again
}

/// Which carrier a link's challenges come over (§R9.7b; the delegated
/// host-work design I.5.8, "Which host is calling").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carrier {
    /// The relay identity link: the relay's challenge, answered by the
    /// link's reader as it arrives, the first before Astation authenticated
    /// the link, a fresh one on the same connection after its proof's end,
    /// never once the link is routed.
    Relay,
    /// Astation's local link (`:8080`), which forwards the Station's
    /// challenge and its verdict unchanged (the control feeds on, or unlock
    /// custody's plumbing with a pinned list): its proof is the proxy kind.
    Local,
}

impl Carrier {
    /// The kind of proof the carrier gives: a local link's is the proxy
    /// kind, which no relay verifier takes for a route (proposed, for
    /// Astation's agreement), so whoever holds the host's local link can't
    /// route a relay connection as this host with it.
    pub fn kind(self) -> RouteKind {
        match self {
            Carrier::Relay => RouteKind::Relay,
            Carrier::Local => RouteKind::Proxy,
        }
    }
}

/// Who a proof speaks for: a [`RouteState::Ready`] without its head (the
/// host at a new head is the same host). A re-verify changes it (a new
/// `host_channel_key`), and so do a new account or genesis.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RouteWho {
    account_id: String,
    genesis_hash: Hash32,
    host_id: String,
    /// The public half of `host_channel_key`.
    key: Option<atem_client::PublicKey>,
}

impl RouteWho {
    fn of(state: &RouteState) -> Option<RouteWho> {
        use atem_client::KeyProvider;
        let RouteState::Ready { id, key } = state else {
            return None;
        };
        Some(RouteWho {
            account_id: id.account_id.clone(),
            genesis_hash: id.genesis_hash,
            host_id: id.host_id.clone(),
            key: key.keys.public_key(&key.id).ok(),
        })
    }
}

/// A local link's authentication ([`Carrier::Local`]).
#[derive(Debug, Default)]
struct LocalAuth {
    /// The authenticated generation now; 0 while Astation hasn't
    /// authenticated the link, or authenticates it again.
    generation: u64,
    /// The generations so far.
    generations: u64,
    /// The pairing's host trust generation the link's socket is bound to:
    /// the client's capture at its first authentication that named one. A
    /// proof names no trust generation, so the route identity alone can't
    /// tell a trust generation that moved.
    trust_gen: Option<u64>,
}

/// A link's proof: the local authentication generation it was answered in
/// (0 on a relay link, whose proofs are all its connection's), the head it
/// was signed at (a local link's `ok` names it: one naming another is an
/// earlier proof's), when it was answered (a local link's: when its reader
/// read the challenge), and its end, once it has one.
#[derive(Debug, Clone, Copy)]
struct Proof {
    generation: u64,
    head: Head,
    sent: Instant,
    end: Option<ProofEnd>,
}

/// How a link's proof ended (a fresh challenge is answered
/// [`FRESH_AFTER`] after it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProofEnd {
    /// Its verdict counted, then.
    Verdict(Instant),
    /// No verdict [`UNANSWERED_AFTER`] after it went: unanswered from that
    /// mark.
    Unanswered(Instant),
}

impl ProofEnd {
    fn at(self) -> Instant {
        match self {
            ProofEnd::Verdict(at) | ProofEnd::Unanswered(at) => at,
        }
    }
}

/// What the host's Station link reads of the route on its socket
/// ([`LinkRoute::contact`], through the link's client; designs/offline-
/// tasks.md §3.7): whether a Station's challenge or verdict reached the
/// socket, how many proofs went on it, how many retirements of its
/// announcement the host read (each Station challenge, answered or not,
/// and each open-link suspension notice on a link that stays), how many
/// `host_features` announcements were handed to it, and the proofs and
/// retirements counted when the latest was (a `heads` tells whether a
/// native mailbox is announced only after an announcement newer than every
/// proof and retirement on the socket: host-work-v1 §11.5 rule 6). Kept in
/// one cell ([`ContactCell`]), so a reader never sees a count without the
/// others, and each count in the order the host read what moved it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteContact {
    /// A Station's `host_challenge` or verdict reached the socket (answered,
    /// ignored or refused, a challenge the reader refused included).
    pub station_seen: bool,
    /// Proofs sent on the socket.
    pub proofs: u64,
    /// Retirements of the socket's announcement the host read: each
    /// Station challenge (a fresh one retires it, answered or not: too
    /// early, ignored, another room's), and each open-link
    /// `service_suspended` on a link that stays.
    pub retirements: u64,
    /// `host_features` announcements handed to the socket.
    pub announced: u64,
    /// The proofs sent when the latest announcement was handed over.
    pub announced_proof: u64,
    /// The retirements read when the latest announcement was handed over.
    pub announced_retirements: u64,
}

impl RouteContact {
    /// Whether a proof or a retirement came on the socket after its latest
    /// announcement (or with none yet): the Station retired that
    /// announcement (rule 6), so its `heads` tell nothing of a native
    /// mailbox until the next.
    pub fn retired(&self) -> bool {
        self.proofs > self.announced_proof || self.retirements > self.announced_retirements
    }

    /// One more announcement handed to the socket, after the proofs and
    /// retirements so far.
    pub fn announce(&mut self) {
        self.announced += 1;
        self.announced_proof = self.proofs;
        self.announced_retirements = self.retirements;
    }
}

/// A link's [`RouteContact`], shared between its route (its reader's, on a
/// relay link) and its client.
pub type ContactCell = Arc<Mutex<RouteContact>>;

/// The announcement [`LinkRoute::announcement`] gave was handed to the
/// socket whose route keeps `cell` (its send succeeded): counted
/// ([`RouteContact::announce`]).
pub fn announced_on(cell: &ContactCell) {
    cell.lock().unwrap_or_else(|e| e.into_inner()).announce();
}

/// The Station retired the announcement of the socket whose route keeps
/// `cell` (its open-link `service_suspended` on a link that stays), in the
/// order the host read it with its announcements.
pub fn retired_on(cell: &ContactCell) {
    cell.lock().unwrap_or_else(|e| e.into_inner()).retirements += 1;
}

/// A local link's proof with no verdict counts as unanswered after this
/// long ([`UNANSWERED_AFTER`], in ms): also how long a fresh local link (or
/// a fresh authentication of one) with no sign of a Station waits before
/// it counts as one with no Station behind it (designs/offline-tasks.md
/// §3.7; `delegated::station::NO_STATION_SIGN_MS`).
pub const UNANSWERED_AFTER_MS: u64 = UNANSWERED_AFTER.as_millis() as u64;

/// One link's challenge state: the room and `atem_id` it was opened with,
/// its latest proof and what became of it (a local link's: in its current
/// authentication), whether Astation authenticated it, the route identity
/// its socket is bound to, the lines written.
pub struct LinkRoute {
    handle: RouteHandle,
    carrier: Carrier,
    room: String,
    atem_id: String,
    /// The latest proof the link answered, and what became of it.
    proof: Option<Proof>,
    /// Set by the link's client once Astation authenticated it.
    authenticated: Arc<AtomicBool>,
    /// Set here once a proof went out (read by the link's client).
    proved: Arc<AtomicBool>,
    /// Set here once the relay's `host_route_ok` for the link's latest
    /// proof came: the link is routed.
    routed_ok: Arc<AtomicBool>,
    /// What the host's Station link reads of this route (a Station's sign,
    /// the proofs, the announcements handed to the socket, once each send
    /// succeeded: [`LinkRoute::announced_sent`], [`announced_on`]; read by
    /// the link's client, designs/offline-tasks.md §3.7).
    contact: ContactCell,
    /// The route identity the link's socket is bound to: the host's at its
    /// first proof (a local link's at its first authentication, when the
    /// device list could serve then).
    bound: Option<RouteWho>,
    /// This host's identity changed on the link's socket: nothing more is
    /// answered on it (set by the link's client, from the bridge's identity
    /// rules, or here, at a challenge under another identity).
    retired: Arc<AtomicBool>,
    /// The runtime.log lines of the previous proof (its answer, its
    /// outcome and the challenges left unanswered after it), and of the
    /// latest, in a local link's authentication (a relay link's: its
    /// connection): a fresh proof's that repeat the previous one's aren't
    /// written again, nor a challenge's that either holds, so a Station
    /// retrying at its pace while it refuses, while its verdicts are lost,
    /// while the device list can't serve, or too early, never spends the
    /// link's lines. A challenge's line is kept once (bounded by the
    /// distinct lines).
    lines_before: Vec<String>,
    lines_now: Vec<String>,
    /// [`Carrier::Local`] only.
    local: LocalAuth,
    lines: u32,
    /// Lines on the whole socket (a local link's allowance renews at each
    /// authentication, under [`MAX_LINES_PER_SOCKET`]).
    socket_lines: u32,
    /// The lines written, as written (tests).
    #[cfg(test)]
    written: Vec<String>,
}

impl LinkRoute {
    pub fn new(handle: RouteHandle, room: &str, atem_id: &str) -> Self {
        LinkRoute {
            handle,
            carrier: Carrier::Relay,
            room: room.to_owned(),
            atem_id: atem_id.to_owned(),
            proof: None,
            authenticated: Arc::default(),
            proved: Arc::default(),
            routed_ok: Arc::default(),
            contact: Arc::default(),
            bound: None,
            retired: Arc::default(),
            lines_before: Vec::new(),
            lines_now: Vec::new(),
            local: LocalAuth::default(),
            lines: 0,
            socket_lines: 0,
            #[cfg(test)]
            written: Vec::new(),
        }
    }

    /// A local link's challenge state (Astation's `:8080`): `room` and
    /// `atem_id` are the relay link's (the relay room, the pairing's
    /// Astation id; this host's `atem_id`).
    pub fn local(handle: RouteHandle, room: &str, atem_id: &str) -> Self {
        LinkRoute {
            carrier: Carrier::Local,
            ..LinkRoute::new(handle, room, atem_id)
        }
    }

    /// [`LinkRoute::authenticated_under`] with no trust generation named.
    #[cfg(test)]
    pub fn authenticated(&mut self) {
        self.authenticated_under(None);
    }

    /// A local link: Astation authenticated it (a connect, or a
    /// re-authentication on its socket): a new generation, which answers a
    /// challenge at once, then a fresh one only after the verdict on its
    /// previous proof ([`FRESH_AFTER`]). The socket's first authentication
    /// binds it to the host's route identity now (if the device list can
    /// serve), and to the pairing's host trust generation `trust_gen` (the
    /// link's client's capture; `None`: not known, nothing compared) at the
    /// first that names one; one under another generation retires the link
    /// (host-work-v1 §11.4, "An identity change": `atem pair verify`
    /// rebound the pairing before Astation authenticated the link again).
    pub fn authenticated_under(&mut self, trust_gen: Option<u64>) {
        // This authentication's allowance of lines (the socket's cap stays),
        // and its own first proof's lines.
        self.lines = 0;
        let local = &mut self.local;
        local.generations += 1;
        local.generation = local.generations;
        self.lines_before.clear();
        self.lines_now.clear();
        // The socket's identity, checked at each authentication too: one
        // that moved while Astation authenticated the link again retires it
        // now, not at the next challenge.
        if !self.local_same_trust_gen(trust_gen) {
            return;
        }
        let state = self
            .handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        self.same_identity(&state);
    }

    /// A local link: Astation is authenticating it again; no challenge is
    /// answered until it did.
    pub fn unauthenticated(&mut self) {
        self.local.generation = 0;
    }

    /// This host's identity changed on the link's socket (the bridge's
    /// identity rules, host-work-v1 §11.4): nothing more is answered on it,
    /// whatever its authentication.
    pub fn retire(&mut self) {
        self.retired.store(true, Ordering::SeqCst);
    }

    /// A local link: a challenge or verdict that came before (or while)
    /// Astation authenticated the link: never answered, never a verdict,
    /// one runtime.log line within the link's bound.
    pub fn ignore(&mut self, text: &str) {
        // A sign of a Station behind the link all the same; a challenge
        // retires the socket's announcement, answered or not.
        if is_host_challenge(text) {
            self.read_challenge();
        } else {
            self.seen_station();
        }
        if is_host_challenge(text) {
            self.log("ignored: Astation hasn't authenticated this local link");
        } else {
            self.log_reply("ignored: Astation hasn't authenticated this local link");
        }
    }

    /// Retired ([`LinkRoute::retire`], its client's flag, or a challenge
    /// under another route identity than the socket's).
    pub fn retired(&self) -> bool {
        self.retired.load(Ordering::SeqCst)
    }

    /// The flag the link's client sets once Astation authenticated the
    /// link: a relay link answers its first challenge only before it (a
    /// fresh one after its proof's end still: [`LinkRoute::answer`]).
    pub fn authenticated_flag(&self) -> Arc<AtomicBool> {
        self.authenticated.clone()
    }

    /// Set once one of this link's proofs went out: its client then waits
    /// for the relay's verdict even when Astation's authentication failed
    /// first.
    pub fn proved_flag(&self) -> Arc<AtomicBool> {
        self.proved.clone()
    }

    /// Set once the relay's `host_route_ok` for this link's latest proof
    /// came: the link proved its route (§R9.7b).
    pub fn routed_ok_flag(&self) -> Arc<AtomicBool> {
        self.routed_ok.clone()
    }

    /// The cell of what the host's Station link reads of this route (read
    /// by the link's client: a relay link's route lives in its reader).
    pub fn contact_cell(&self) -> ContactCell {
        self.contact.clone()
    }

    /// The `host_features` [`LinkRoute::announcement`] gave was handed to
    /// the link's socket (its send succeeded): counted for the host's
    /// Station link (designs/offline-tasks.md §3.7). One that wasn't is
    /// never counted: the Station never got it.
    pub fn announced_sent(&self) {
        announced_on(&self.contact);
    }

    /// What the host's Station link reads of this link's route now
    /// (designs/offline-tasks.md §3.7).
    pub fn contact(&self) -> RouteContact {
        *self.contact.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A Station's challenge or verdict reached the socket.
    fn seen_station(&self) {
        self.contact
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .station_seen = true;
    }

    /// A Station's challenge reached the socket, whatever becomes of it (one
    /// the strict reader refuses, too early, of another room or identity
    /// included): a sign of a Station, and a retirement of the socket's
    /// announcement (a fresh challenge retires it, host-work-v1 §11.5 rule
    /// 6; designs/offline-tasks.md §3.7).
    fn read_challenge(&self) {
        let mut contact = self.contact.lock().unwrap_or_else(|e| e.into_inner());
        contact.station_seen = true;
        contact.retirements += 1;
    }

    /// The Station retired the socket's announcement otherwise than by a
    /// challenge (its open-link `service_suspended` on a link that stays),
    /// counted in the order the host read it ([`retired_on`]).
    pub fn note_retired(&self) {
        retired_on(&self.contact);
    }

    /// The flag the link's client sets when this host's identity changed on
    /// the link's socket (a relay link's route lives in the link's reader:
    /// [`LinkRoute::retire`] through it).
    pub fn retired_flag(&self) -> Arc<AtomicBool> {
        self.retired.clone()
    }

    /// The runtime.log lines written on this link's socket so far (tests).
    #[cfg(test)]
    pub fn socket_lines(&self) -> u32 {
        self.socket_lines
    }

    /// The link's latest proof, with no verdict [`UNANSWERED_AFTER`] after
    /// it went, counts as unanswered now (one runtime.log line). A local
    /// link's client calls it each pass, a relay link's reader at
    /// [`LinkRoute::unanswered_at`]; it touches no link, and a challenge or
    /// a verdict finds the same mark without it. On a local link the mark
    /// is provisional until every message read before it was handled: a
    /// verdict read before the mark still counts (its line notwithstanding),
    /// and the next proof is paced from that verdict.
    pub fn check_unanswered(&mut self) {
        self.check_unanswered_at(Instant::now());
    }

    /// [`LinkRoute::check_unanswered`] at `now`.
    fn check_unanswered_at(&mut self, now: Instant) {
        self.unanswered(now);
    }

    /// When the link's live proof counts as unanswered unless its verdict
    /// comes first (a relay link's reader wakes then, so its line is
    /// written at that mark); `None` with no proof outstanding, or once the
    /// link is retired.
    pub fn unanswered_at(&self) -> Option<Instant> {
        let proof = self.latest()?;
        (proof.end.is_none() && !self.retired()).then_some(proof.sent + UNANSWERED_AFTER)
    }

    /// Whether one more runtime.log line fits the link's bounds (counted).
    fn line_allowed(&mut self) -> bool {
        if self.lines >= MAX_LINES_PER_LINK || self.socket_lines >= MAX_LINES_PER_SOCKET {
            return false;
        }
        self.lines += 1;
        self.socket_lines += 1;
        true
    }

    fn log(&mut self, line: &str) {
        self.write(format!("host_challenge {line}"));
    }

    /// A line about the link's latest proof (its answer, its verdict, or
    /// that it went unanswered): not written when the previous proof (in a
    /// local link's authentication; on a relay link, the connection's)
    /// wrote the same, so a retry that changes nothing writes nothing.
    fn proof_line(&mut self, line: String) {
        self.lines_now.push(line.clone());
        if self.lines_before.contains(&line) {
            return;
        }
        self.write(line);
    }

    /// A line about a challenge the link didn't answer (the device list
    /// can't serve, or it came too early for a fresh proof): kept once with
    /// the latest proof's lines, so it is carried to the next proof as a
    /// proof's own lines are, and not written when the previous proof's
    /// hold it (in a local link's authentication; on a relay link, the
    /// connection's): a Station that keeps asking while nothing changes, or
    /// early in every proof cycle, writes it once.
    fn challenge_line(&mut self, line: &str) {
        let line = format!("host_challenge {line}");
        if self.lines_now.contains(&line) {
            return;
        }
        self.lines_now.push(line.clone());
        if !self.lines_before.contains(&line) {
            self.write(line);
        }
    }

    /// `line` to runtime.log, within the link's bounds.
    fn write(&mut self, line: String) {
        if self.line_allowed() {
            eprintln!("atem runtime: r9: {line}");
            #[cfg(test)]
            self.written.push(line);
        }
    }

    /// [`LinkRoute::answer_under_at`] now.
    #[cfg(test)]
    pub fn answer_under(&mut self, text: &str, trust_gen: Option<u64>) -> Option<String> {
        self.answer_under_at(text, trust_gen, Instant::now())
    }

    /// A local link's [`LinkRoute::answer_at`] under the pairing's host
    /// trust generation now (`trust_gen`, the client's capture; `None`: not
    /// known): one other than the socket's retires the link, unanswered
    /// (`atem pair verify` rebound the pairing on the live link). `now` is
    /// when the link's reader read the challenge (its client answers it in
    /// a later pass).
    pub fn answer_under_at(
        &mut self,
        text: &str,
        trust_gen: Option<u64>,
        now: Instant,
    ) -> Option<String> {
        self.read_challenge();
        // Retired now: logged once; one retired before is `answer`'s line.
        if self.carrier == Carrier::Local
            && !self.retired()
            && !self.local_same_trust_gen(trust_gen)
        {
            return None;
        }
        self.answer_read(text, now)
    }

    /// The `host_route` answer to `text` (a `{"type":"relay","op":
    /// "host_challenge",…}` message), or `None` (logged).
    pub fn answer(&mut self, text: &str) -> Option<String> {
        self.answer_at(text, Instant::now())
    }

    /// [`LinkRoute::answer`] at `now`: the route's times are the link
    /// reader's (when it read the challenge or the verdict), so a fresh
    /// challenge's 30 s run from the verdict's read, whenever a pass
    /// handles it.
    pub fn answer_at(&mut self, text: &str, now: Instant) -> Option<String> {
        self.read_challenge();
        self.answer_read(text, now)
    }

    /// [`LinkRoute::answer_at`] of a challenge already counted as read
    /// ([`LinkRoute::read_challenge`]).
    fn answer_read(&mut self, text: &str, now: Instant) -> Option<String> {
        let challenge = match HostChallenge::parse(text.as_bytes()) {
            Ok(challenge) => challenge,
            Err(refusal) => {
                self.log(&format!("ignored: {refusal}"));
                return None;
            }
        };
        if challenge.room != self.room {
            self.log("ignored: another room than this link's");
            return None;
        }
        if !self.may_answer(now) {
            return None;
        }
        let state = self
            .handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if !self.same_identity(&state) {
            return None;
        }
        let (id, key) = match state {
            RouteState::Ready { id, key } => (id, key),
            RouteState::Off(why) => {
                self.challenge_line(&format!("not answered: {why}"));
                return None;
            }
            RouteState::Starting => {
                self.challenge_line("not answered: the device list isn't open yet");
                return None;
            }
        };
        let body = HostRouteBody {
            account_id: id.account_id,
            genesis_hash: id.genesis_hash,
            host_id: id.host_id,
            atem_id: self.atem_id.clone(),
            room: challenge.room,
            nonce: challenge.nonce,
            head: id.head,
        };
        match sign_host_route_as(self.carrier.kind(), &key.keys, &key.id, &body) {
            Ok(proof) => {
                // The link hands it to its writer at once (a relay link's
                // reader as it read the challenge, a local link's client in
                // its pass, `now` its reader's read). The lines so far are
                // the previous proof's
                // (none for a link's first, or for an authentication's
                // first: `authenticated_under`). A relay link's fresh proof
                // gets an allowance of its own (a local link's renews at
                // each authentication), under the socket's cap.
                if self.carrier == Carrier::Relay && self.proof.is_some() {
                    self.lines = 0;
                }
                self.lines_before = std::mem::take(&mut self.lines_now);
                self.proof = Some(Proof {
                    generation: self.local.generation,
                    head: body.head,
                    sent: now,
                    end: None,
                });
                self.proved.store(true, Ordering::SeqCst);
                // A proof retires the socket's announcement (rule 6) until
                // the next (designs/offline-tasks.md §3.7).
                self.contact
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .proofs += 1;
                self.proof_line(format!("host_challenge answered at head {}", body.head.seq));
                Some(host_route_message(&proof).to_string())
            }
            Err(e) => {
                self.challenge_line(&format!("not answered: {}", e.code()));
                None
            }
        }
    }
}

impl LinkRoute {
    /// Whether the link answers a challenge at `now`: one proof at a time,
    /// never once retired. A local link only while Astation has
    /// authenticated it, the authentication's first at once; a relay link
    /// only while it isn't routed, its first only before Astation
    /// authenticated it (as when a relay link answered one challenge only).
    /// A fresh one only from [`FRESH_AFTER`] after the end of the previous
    /// proof (its verdict, or the mark where it counted as unanswered).
    /// Otherwise logged (one too early: once while it repeats,
    /// [`LinkRoute::challenge_line`]), never queued.
    fn may_answer(&mut self, now: Instant) -> bool {
        match self.carrier {
            Carrier::Local => {
                if self.retired() {
                    self.log("ignored: this host's identity changed on this link");
                    return false;
                }
                if self.local.generation == 0 {
                    self.log("ignored: Astation hasn't authenticated this local link");
                    return false;
                }
            }
            Carrier::Relay => {
                if self.routed_ok.load(Ordering::SeqCst)
                    || (self.proof.is_none() && self.authenticated.load(Ordering::SeqCst))
                {
                    self.log("ignored: the link is already routed or authenticated");
                    return false;
                }
                if self.retired() {
                    self.log("ignored: this host's identity changed on this link");
                    return false;
                }
            }
        }
        self.unanswered(now);
        let Some(proof) = self.latest() else {
            return true;
        };
        let whose = self.whose();
        match proof.end {
            None => {
                self.challenge_line(&format!("ignored: {whose} proof has no verdict yet"));
                false
            }
            Some(end) if now < end.at() + FRESH_AFTER => {
                self.challenge_line(&match end {
                    ProofEnd::Verdict(_) => {
                        format!("ignored: within 30 s of the verdict on {whose} proof")
                    }
                    ProofEnd::Unanswered(_) => {
                        format!("ignored: within 30 s of {whose} proof counting as unanswered")
                    }
                });
                false
            }
            Some(_) => true,
        }
    }

    /// Whose proof the link's lines name: a local link's authentication's,
    /// a relay link's own.
    fn whose(&self) -> &'static str {
        match self.carrier {
            Carrier::Local => "this authentication's",
            Carrier::Relay => "this link's",
        }
    }

    /// The link's latest proof while it is the live one: a relay link's
    /// latest; a local link's of its current authentication (none while
    /// Astation authenticates it again).
    fn latest(&self) -> Option<Proof> {
        let proof = self.proof?;
        match self.carrier {
            Carrier::Relay => Some(proof),
            Carrier::Local => {
                let generation = self.local.generation;
                (generation != 0 && proof.generation == generation).then_some(proof)
            }
        }
    }

    /// The link's live proof, with no verdict [`UNANSWERED_AFTER`] after it
    /// went, counts as unanswered from that mark (logged once). Nothing on a
    /// retired link, which answers no fresh challenge.
    fn unanswered(&mut self, now: Instant) {
        let Some(proof) = self.latest() else {
            return;
        };
        let mark = proof.sent + UNANSWERED_AFTER;
        if self.retired() || proof.end.is_some() || now < mark {
            return;
        }
        if let Some(proof) = self.proof.as_mut() {
            proof.end = Some(ProofEnd::Unanswered(mark));
        }
        self.proof_line(
            "host_route proof unanswered for 35 s; a fresh challenge is answered from 30 s after that"
                .to_owned(),
        );
    }

    /// Whether `trust_gen` is the pairing's host trust generation a local
    /// link's socket is bound to (binding it when it isn't bound yet; `None`
    /// compares nothing); another one retires the link (logged once).
    fn local_same_trust_gen(&mut self, trust_gen: Option<u64>) -> bool {
        if self.retired() {
            return false;
        }
        let Some(now) = trust_gen else {
            return true;
        };
        match self.local.trust_gen {
            None => {
                self.local.trust_gen = Some(now);
                true
            }
            Some(bound) if bound == now => true,
            Some(_) => {
                self.retire();
                self.log("not answered: this host's identity changed on this link; nothing more is answered on it");
                false
            }
        }
    }

    /// Whether `state` is the route identity the link's socket is bound to
    /// (binding it when it isn't bound yet: at the socket's first proof, or
    /// a local link's first authentication, while the device list can
    /// serve); another one retires the link (logged once).
    fn same_identity(&mut self, state: &RouteState) -> bool {
        if self.retired() {
            return false;
        }
        let Some(now) = RouteWho::of(state) else {
            return true;
        };
        match &self.bound {
            None => {
                self.bound = Some(now);
                true
            }
            Some(bound) if *bound == now => true,
            Some(_) => {
                self.retire();
                self.log("not answered: this host's identity changed on this link; nothing more is answered on it");
                false
            }
        }
    }
}

impl LinkRoute {
    /// [`LinkRoute::answer`], once the broker opened its device list (at
    /// most [`STARTUP_WAIT`]): a challenge that arrives while the runtime
    /// starts is answered from the list, not refused for its timing.
    pub async fn answer_when_open(&mut self, text: &str) -> Option<String> {
        let deadline = tokio::time::Instant::now() + STARTUP_WAIT;
        while matches!(
            *self.handle.lock().unwrap_or_else(|e| e.into_inner()),
            RouteState::Starting
        ) && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        self.answer(text)
    }
}

impl LinkRoute {
    /// The relay's reply to this link's proof, or `None` when `text` isn't
    /// one or is ignored (logged): malformed, before any proof went out,
    /// for a proof that has its verdict (or, on a local link, counted as
    /// unanswered), naming another host, or a head this host doesn't hold
    /// (or, on a local link, another head than its latest proof's).
    pub fn on_reply(&mut self, text: &str) -> Option<RouteResult> {
        self.on_reply_at(text, Instant::now())
    }

    /// [`LinkRoute::on_reply`] at `now`, when the link's reader read it.
    pub fn on_reply_at(&mut self, text: &str, now: Instant) -> Option<RouteResult> {
        let parsed = RelayReply::parse(text.as_bytes())?;
        // A sign of a Station behind the link, counted or not.
        self.seen_station();
        let reply = match parsed {
            Ok(reply) => reply,
            Err(refusal) => {
                self.log_reply(&format!("ignored: {refusal}"));
                return None;
            }
        };
        // A verdict counts only for the link's latest proof (a local
        // link's: its current authentication's), once. On a local link only
        // when read before that proof's 35 s mark (a pass may have found the
        // mark first); on the relay whenever it comes (ruling R72): the
        // Station never sends an earlier attempt's verdict once it issued
        // the next challenge (#120 7273981239), so the 35 s mark only lets a
        // fresh challenge be answered.
        let what = match &reply {
            RelayReply::Ok { .. } => "ok",
            RelayReply::Refused { .. } | RelayReply::Suspended { .. } => "refused",
        };
        self.unanswered(now);
        match self.latest().map(|p| p.end) {
            None => {
                self.log_reply(&format!(
                    "{what} ignored: no proof was sent {}",
                    match self.carrier {
                        Carrier::Relay => "on this link",
                        Carrier::Local => "in this authentication of the local link",
                    }
                ));
                return None;
            }
            Some(Some(ProofEnd::Verdict(_))) => {
                self.log_reply(&format!("{what} ignored: this proof already has a verdict"));
                return None;
            }
            Some(Some(ProofEnd::Unanswered(mark)))
                if self.carrier == Carrier::Local && now >= mark =>
            {
                self.log_reply(&format!(
                    "{what} ignored: this authentication's latest proof counted as unanswered"
                ));
                return None;
            }
            Some(None) | Some(Some(ProofEnd::Unanswered(_))) => {}
        }
        let (host_id, head) = match reply {
            RelayReply::Refused { code } => {
                self.judged(now);
                self.proof_line(match self.carrier {
                    Carrier::Local => format!(
                        "host_route refused through Astation's local link: {code}; the link stays, and the Station refuses its calls"
                    ),
                    Carrier::Relay => format!("host_route refused: {code}"),
                });
                return Some(RouteResult::Refused(code));
            }
            // The Station's own refusal: the text goes to `atem status`
            // and the App's hourly line, never this one.
            RelayReply::Suspended { text } => {
                self.judged(now);
                self.proof_line(match self.carrier {
                    Carrier::Local => "host_route refused through Astation's local link: service_suspended; the link stays, and the Station refuses its calls".to_owned(),
                    Carrier::Relay => "host_route refused: service_suspended".to_owned(),
                });
                return Some(RouteResult::Suspended(text));
            }
            RelayReply::Ok { host_id, head } => (host_id, head),
        };
        let state = self
            .handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let RouteState::Ready { id, .. } = state else {
            self.log_reply("ok ignored: the device list can't serve now");
            return None;
        };
        if host_id != id.host_id {
            self.log_reply("ok ignored: another host");
            return None;
        }
        let known = usize::try_from(head.seq)
            .ok()
            .and_then(|seq| id.chain.get(seq.checked_sub(1)?))
            .is_some_and(|hash| *hash == head.hash);
        if !known {
            self.log_reply("ok ignored: a head this host doesn't hold");
            return None;
        }
        // A local link's `ok` names its proof's head (R9.7b, step 3): one
        // naming another is an earlier proof's, held back past the latest
        // proof's answer (Astation's forwarder gives no ordering), and the
        // latest proof still waits for its own. A refusal names nothing, so
        // a late one still counts for the latest proof. On the relay the
        // Station sends no earlier attempt's verdict (ruling R72).
        if self.carrier == Carrier::Local && self.latest().is_some_and(|proof| proof.head != head) {
            self.log_reply("ok ignored: a verdict for an earlier proof");
            return None;
        }
        self.judged(now);
        if self.carrier == Carrier::Local {
            // The Station's association for this link's calls: the link
            // stays Astation's, never routed.
            self.proof_line(format!(
                "host_route ok at head {} through Astation's local link",
                head.seq
            ));
        } else {
            self.routed_ok.store(true, Ordering::SeqCst);
            self.proof_line(format!("host_route ok at head {}", head.seq));
        }
        Some(RouteResult::Routed { host_id, head })
    }

    /// What the host sends on this link's socket right after `verdict`, its
    /// latest proof's as [`LinkRoute::on_reply_at`] counted it (agreed with
    /// Astation, #120 7428460136): with `names` to announce (the runtime's
    /// `HostFeatures::announced`: `host.senders` and `host.native_mail` as
    /// each runs, designs/offline-tasks.md §2.4), after a verified proof's
    /// `ok` ([`RouteResult::Routed`], counted once per proof, so a fresh
    /// proof's `ok` on the same socket sends it again), one `host_features`
    /// listing them all, which the Station takes only on a connection whose
    /// latest proof verified. Nothing after a refusal, a suspension or a
    /// reply the route didn't count (a duplicate, an earlier proof's),
    /// nothing on a socket where this host's identity changed
    /// ([`LinkRoute::retired`]), and nothing with no name to announce (a
    /// host that isn't opted in, or runs neither). A name the shared
    /// builder refuses (one breaking the name rule, a duplicate, a ninth:
    /// never one this build defines, `HostFeatures::announced`'s test) is
    /// left out with a runtime.log line, never the whole announcement, so
    /// it can't silently take `host.senders`' with it.
    pub fn announcement(
        &mut self,
        verdict: Option<&RouteResult>,
        names: &[&str],
    ) -> Option<String> {
        use atem_client::host_features::HostFeatures;
        if names.is_empty()
            || self.retired()
            || !matches!(verdict, Some(RouteResult::Routed { .. }))
        {
            return None;
        }
        let mut kept: Vec<&str> = Vec::with_capacity(names.len());
        for name in names {
            kept.push(name);
            if HostFeatures::new(&kept).is_err() {
                kept.pop();
                self.write(format!(
                    "host_features: {name:?} left out (the announcement's builder refuses it)"
                ));
            }
        }
        HostFeatures::new(&kept)
            .ok()
            .filter(|_| !kept.is_empty())
            .map(|features| features.to_json())
    }

    /// The verdict for the link's latest proof came at `now`.
    fn judged(&mut self, now: Instant) {
        if let Some(proof) = self.proof.as_mut() {
            proof.end = Some(ProofEnd::Verdict(now));
        }
    }

    fn log_reply(&mut self, line: &str) {
        self.write(format!("host_route {line}"));
    }
}

/// Whether `text` is a `host_challenge` relay message (by its `op`; the
/// parse itself is [`LinkRoute::answer`]'s).
pub fn is_host_challenge(text: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .is_some_and(|v| {
            v.get("type").and_then(|t| t.as_str()) == Some("relay")
                && v.get("op").and_then(|o| o.as_str()) == Some("host_challenge")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_protocol::membership::r9log::{TestLog, secret};
    use atem_client::host_route::{HostRouteRefusal, RelayReply};

    const ROOM: &str = "astation-room";

    fn ready(log: &TestLog) -> RouteHandle {
        let handle = new_handle();
        set(&handle, ready_with(log, "route host"));
        handle
    }

    /// `host-1` at `log`'s head, signing with `secret(seed)`.
    fn ready_with(log: &TestLog, seed: &str) -> RouteState {
        RouteState::Ready {
            id: RouteIdentity {
                account_id: "acct-1".into(),
                genesis_hash: log.log.genesis_hash(),
                host_id: "host-1".into(),
                head: log.log.head(),
                chain: Arc::new(log.log.entries().iter().map(|e| e.hash()).collect()),
            },
            key: Arc::new(HostKey::new(&secret(seed))),
        }
    }

    /// A local link's `answer` checked as a Station checks it: a proxy
    /// proof for `nonce`, [`ROOM`] and `atem-x` (the proxy kind's verifier),
    /// which the relay's verifier refuses (its type: a local link's proof is
    /// never a relay route: Atem doesn't authenticate its local peer).
    fn proxy_verified(
        log: &TestLog,
        answer: &str,
        nonce: &[u8; 32],
    ) -> Result<atem_client::host_route::HostRoute, atem_client::host_route::HostRouteRefusal> {
        use atem_client::host_route::{
            RouteKind, verify_host_route_message, verify_host_route_message_as,
        };
        assert_eq!(
            verify_host_route_message(&log.log, answer.as_bytes(), nonce, ROOM, "atem-x"),
            Err(HostRouteRefusal::Malformed("type")),
            "never a relay route"
        );
        verify_host_route_message_as(
            RouteKind::Proxy,
            &log.log,
            answer.as_bytes(),
            nonce,
            ROOM,
            "atem-x",
        )
    }

    /// A fresh challenge for `room`, and its text.
    fn challenge_for(room: &str) -> (HostChallenge, String) {
        let challenge = HostChallenge::new(room);
        let text = challenge.to_json().to_string();
        (challenge, text)
    }

    fn ok(host_id: &str, head: Head) -> String {
        RelayReply::Ok {
            host_id: host_id.into(),
            head,
        }
        .to_json()
        .to_string()
    }

    /// §R9.7b: `host_route_ok` holds the link only after this link sent a
    /// proof, for this host, at a head it holds (its head or an ancestor);
    /// anything else is ignored. `host_route_refused` is the relay's code.
    #[test]
    fn the_relays_reply_is_taken_only_for_this_links_proof() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        log.add_native("dev-phone", &["control", "view"]);
        let handle = ready(&log);
        let head = log.log.head();
        let mut link = LinkRoute::new(handle.clone(), ROOM, "atem-x");
        // Unsolicited: no proof went out on this link yet.
        assert_eq!(link.on_reply(&ok("host-1", head)), None);
        let challenge = HostChallenge::new(ROOM).to_json().to_string();
        assert!(link.answer(&challenge).is_some());
        // Another host, an unknown head, a malformed reply: ignored.
        assert_eq!(link.on_reply(&ok("host-2", head)), None);
        let unknown = Head {
            seq: head.seq + 1,
            hash: head.hash,
        };
        assert_eq!(link.on_reply(&ok("host-1", unknown)), None);
        let fork = Head {
            seq: head.seq,
            hash: Hash32([7; 32]),
        };
        assert_eq!(link.on_reply(&ok("host-1", fork)), None);
        assert_eq!(
            link.on_reply(r#"{"type":"relay","op":"host_route_ok","v":1,"host_id":"host-1"}"#),
            None
        );
        // Not a reply at all: not ours to take.
        assert_eq!(
            link.on_reply(r#"{"type":"relay","op":"push_ack","acks":[]}"#),
            None
        );
        // An unknown code is ignored (no verdict yet).
        assert_eq!(
            link.on_reply(r#"{"type":"relay","op":"host_route_refused","v":1,"code":"nope"}"#),
            None
        );
        // This host at its head: routed, once.
        assert_eq!(
            link.on_reply(&ok("host-1", head)),
            Some(RouteResult::Routed {
                host_id: "host-1".into(),
                head
            })
        );
        let refused = RelayReply::refused(&HostRouteRefusal::StaleLog)
            .to_json()
            .to_string();
        assert_eq!(link.on_reply(&ok("host-1", head)), None, "one verdict");
        assert_eq!(link.on_reply(&refused), None, "one verdict");
        // A routed link answers no further challenge.
        assert_eq!(
            link.answer(&HostChallenge::new(ROOM).to_json().to_string()),
            None
        );
        // At an ancestor: routed.
        let mut other = LinkRoute::new(handle.clone(), ROOM, "atem-x");
        assert!(other.answer(&challenge).is_some());
        let ancestor = Head {
            seq: 2,
            hash: log.log.entry(2).unwrap().hash(),
        };
        assert!(matches!(
            other.on_reply(&ok("host-1", ancestor)),
            Some(RouteResult::Routed { .. })
        ));
        // A refusal for this link's proof carries the verifier's code.
        let mut refusing = LinkRoute::new(handle.clone(), ROOM, "atem-x");
        assert_eq!(refusing.on_reply(&refused), None, "no proof yet: ignored");
        assert!(refusing.answer(&challenge).is_some());
        assert_eq!(
            refusing.on_reply(&refused),
            Some(RouteResult::Refused("stale_log".into()))
        );
        // A device list that can't serve any more: an ok is ignored.
        let mut late = LinkRoute::new(handle.clone(), ROOM, "atem-x");
        assert!(late.answer(&challenge).is_some());
        set(&handle, RouteState::Off("device list held"));
        assert_eq!(late.on_reply(&ok("host-1", head)), None);
        // A late ok on a new link (the old one dropped): unsolicited there.
        let mut next = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert_eq!(next.on_reply(&ok("host-1", head)), None);
    }

    /// §R9.7b: `set` reports the host becoming able to answer challenges
    /// again (`Off` to `Ready`: pinned, reconciled), once per event; the
    /// first state after `Starting`, a new head while serving, and the
    /// same state again are no such event.
    #[test]
    fn set_reports_serving_again_once() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let state = |log: &TestLog| ready(log).lock().unwrap().clone();
        let handle = new_handle();
        assert!(!set(&handle, state(&log)), "Starting to Ready");
        assert!(!set(&handle, RouteState::Off("device list held")));
        assert!(!set(&handle, RouteState::Off("device list held")));
        let serving = state(&log);
        assert!(set(&handle, serving.clone()), "reconciled");
        assert!(!set(&handle, serving), "the same state again");
        let starting = new_handle();
        assert!(!set(&starting, RouteState::Off("no device list")));
        assert!(set(&starting, state(&log)), "pinned");
        log.add_native("dev-phone", &["control", "view"]);
        assert!(!set(&starting, state(&log)), "a new head while serving");
    }

    /// M1: one challenge at a time on a relay link (a second is ignored
    /// while its proof has no verdict: the fresh challenge's rule,
    /// `a_relay_proof_unanswered_for_35_s_answers_a_fresh_challenge_30_s_later`),
    /// and no first one once Astation authenticated the link; M2: a host
    /// with no device list (no proof) ignores an unsolicited refusal.
    #[test]
    fn one_challenge_at_a_time_and_no_verdict_without_a_proof() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let challenge = || HostChallenge::new(ROOM).to_json().to_string();
        let mut link = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert!(link.answer(&challenge()).is_some());
        assert_eq!(link.answer(&challenge()), None, "a second challenge");
        // Astation authenticated the link first: no challenge answered.
        let mut authed = LinkRoute::new(ready(&log), ROOM, "atem-x");
        authed.authenticated_flag().store(true, Ordering::SeqCst);
        assert_eq!(authed.answer(&challenge()), None);
        // A host with no device list: no proof; a refusal is not its verdict.
        let off = new_handle();
        set(&off, RouteState::Off("no device list"));
        let mut unlisted = LinkRoute::new(off, ROOM, "atem-x");
        assert_eq!(unlisted.answer(&challenge()), None);
        let refused = RelayReply::refused(&HostRouteRefusal::UnknownHost)
            .to_json()
            .to_string();
        assert_eq!(unlisted.on_reply(&refused), None);
    }

    /// The delegated host-work design III.5 (Atem's proposal, #120
    /// 7207832274, agreed with Astation, #120 7212501350 and 7213560895;
    /// the local link's B-1 recovery, #120 7237859171, below): a Station's
    /// `service_suspended` refusal is this link's verdict as any refusal
    /// is (only after its own proof, once), with its text; a malformed one
    /// (no text, a blank text, a verifier code with a text) is no verdict,
    /// as any reply the shared reader refuses: ignored with a line, no
    /// trust change. Through Astation's local link the same, for the
    /// authentication's proof.
    #[test]
    fn a_suspension_is_the_verdict_on_the_links_own_proof_with_its_text() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let text = "service suspended: account disabled at Agora.Build";
        let suspended = RelayReply::suspended(text).unwrap().to_json().to_string();
        let challenge = || HostChallenge::new(ROOM).to_json().to_string();
        let mut link = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert_eq!(link.on_reply(&suspended), None, "no proof sent yet");
        assert!(link.answer(&challenge()).is_some());
        let no_text =
            r#"{"type":"relay","op":"host_route_refused","v":1,"code":"service_suspended"}"#;
        assert_eq!(link.on_reply(no_text), None, "malformed");
        let with_text =
            r#"{"type":"relay","op":"host_route_refused","v":1,"code":"fork","text":"x"}"#;
        assert_eq!(link.on_reply(with_text), None, "malformed");
        // Nonblank (#120 7213560895 item 3): nothing but White_Space.
        for blank in [" ", "\u{3000}", "\u{a0}\u{2005} "] {
            let reply = format!(
                r#"{{"type":"relay","op":"host_route_refused","v":1,"code":"service_suspended","text":"{blank}"}}"#
            );
            assert_eq!(link.on_reply(&reply), None, "blank: {blank}");
        }
        assert_eq!(
            link.on_reply(&suspended),
            Some(RouteResult::Suspended(text.into()))
        );
        assert_eq!(link.on_reply(&suspended), None, "one verdict");
        assert!(!link.routed_ok_flag().load(Ordering::SeqCst));

        let mut local = LinkRoute::local(ready(&log), ROOM, "atem-x");
        local.authenticated();
        assert!(local.answer(&challenge()).is_some());
        assert_eq!(
            local.on_reply(&suspended),
            Some(RouteResult::Suspended(text.into()))
        );
    }

    /// Through Astation's `:8080` proxy (design I.5.8; Atem's reading of
    /// R9.7b for a local link, the control feeds on only): the Station's
    /// challenge is answered only while Astation has authenticated the
    /// link, only for the link's room (the relay room, as on the relay),
    /// at once in each authenticated generation, with a proof of the proxy
    /// kind for the relay link's inputs; a second one before that proof's
    /// verdict is ignored (a fresh one after it:
    /// `a_local_link_answers_a_fresh_challenge_30_s_after_its_proofs_verdict`);
    /// a re-authentication on the socket is a new generation, which
    /// answers a fresh one at once.
    #[test]
    fn a_local_link_answers_at_once_in_each_authentication_for_its_room() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let mut link = LinkRoute::local(ready(&log), ROOM, "atem-x");
        // Before Astation authenticated the link: ignored.
        let (_, text) = challenge_for(ROOM);
        assert_eq!(link.answer(&text), None, "before authentication");
        link.authenticated();
        // Another room than the link's: ignored.
        assert_eq!(link.answer(&challenge_for("another-room").1), None);
        // The link's room: the proof of the relay link's inputs, of the
        // proxy kind, for this challenge.
        let (challenge, text) = challenge_for(ROOM);
        let answer = link.answer(&text).expect("answered once authenticated");
        let route = proxy_verified(&log, &answer, &challenge.nonce).unwrap();
        assert_eq!(route.host_id, "host-1");
        assert_eq!(route.head, log.log.head());
        // A second challenge in the same authentication: ignored.
        assert_eq!(link.answer(&challenge_for(ROOM).1), None, "a second one");
        // Astation authenticating the link again: none while it runs, one
        // fresh one once it did.
        link.unauthenticated();
        assert_eq!(
            link.answer(&challenge_for(ROOM).1),
            None,
            "re-authenticating"
        );
        link.authenticated();
        let (fresh, text) = challenge_for(ROOM);
        let answer = link.answer(&text).expect("a fresh one");
        assert!(proxy_verified(&log, &answer, &fresh.nonce).is_ok());
        assert_eq!(link.answer(&challenge_for(ROOM).1), None);
        // A relay link's proof stays the relay kind.
        let mut relay = LinkRoute::new(ready(&log), ROOM, "atem-x");
        let (challenge, text) = challenge_for(ROOM);
        let answer = relay.answer(&text).unwrap();
        assert!(
            atem_client::host_route::verify_host_route_message(
                &log.log,
                answer.as_bytes(),
                &challenge.nonce,
                ROOM,
                "atem-x"
            )
            .is_ok()
        );
        // A device list that can't serve: no answer, as on the relay.
        let off = new_handle();
        set(&off, RouteState::Off("device list held"));
        let mut held = LinkRoute::local(off, ROOM, "atem-x");
        held.authenticated();
        assert_eq!(held.answer(&challenge_for(ROOM).1), None);
    }

    /// A verdict on a local link counts only for the latest proof of its
    /// current authentication, once: a refusal carries the verifier's code
    /// (the caller keeps the link), an ok is checked as on the relay and
    /// never makes the link routed.
    #[test]
    fn a_local_links_verdict_counts_only_for_its_authentications_proof() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let refused = RelayReply::refused(&HostRouteRefusal::StaleLog)
            .to_json()
            .to_string();
        let mut link = LinkRoute::local(ready(&log), ROOM, "atem-x");
        link.authenticated();
        // No proof yet: neither verdict is this link's.
        assert_eq!(link.on_reply(&ok("host-1", head)), None);
        assert_eq!(link.on_reply(&refused), None);
        assert!(link.answer(&challenge_for(ROOM).1).is_some());
        assert_eq!(
            link.on_reply(&refused),
            Some(RouteResult::Refused("stale_log".into()))
        );
        assert_eq!(link.on_reply(&refused), None, "one verdict");
        assert_eq!(link.on_reply(&ok("host-1", head)), None, "one verdict");
        // The next authentication: only its own proof's verdict.
        link.unauthenticated();
        link.authenticated();
        assert_eq!(
            link.on_reply(&ok("host-1", head)),
            None,
            "no proof in this authentication"
        );
        assert!(link.answer(&challenge_for(ROOM).1).is_some());
        assert_eq!(link.on_reply(&ok("host-2", head)), None, "another host");
        assert_eq!(
            link.on_reply(&ok("host-1", head)),
            Some(RouteResult::Routed {
                host_id: "host-1".into(),
                head
            })
        );
        assert!(
            !link.routed_ok_flag().load(Ordering::SeqCst),
            "a local link is never routed"
        );
    }

    /// host-work-v1 §11.4, "An identity change", on a local link: once this
    /// host's identity changed on the link's socket nothing more is answered
    /// on it, whatever its authentication: retired by the bridge (the
    /// identity rules), or found by the link itself, which is bound to the
    /// route identity of its first authentication (or of its first answer,
    /// when the device list wasn't open then): a challenge under another
    /// one (a re-verify's new `host_channel_key`) is refused and retires it.
    /// A new socket answers under the new identity.
    #[test]
    fn a_local_link_answers_nothing_once_the_hosts_identity_changed() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        // Retired by the bridge.
        let handle = ready(&log);
        let mut link = LinkRoute::local(handle.clone(), ROOM, "atem-x");
        link.authenticated();
        assert!(!link.retired());
        link.retire();
        assert!(link.retired());
        assert_eq!(link.answer(&challenge_for(ROOM).1), None);
        link.unauthenticated();
        link.authenticated();
        assert_eq!(
            link.answer(&challenge_for(ROOM).1),
            None,
            "a later authentication"
        );
        // Bound at its authentication: a re-verify before its first challenge.
        let mut link = LinkRoute::local(handle.clone(), ROOM, "atem-x");
        link.authenticated();
        log.add_host("host-1", 2, &secret("route host 2"));
        set(&handle, ready_with(&log, "route host 2"));
        assert_eq!(
            link.answer(&challenge_for(ROOM).1),
            None,
            "another identity"
        );
        assert!(link.retired());
        // A new socket answers under the new identity.
        let mut fresh = LinkRoute::local(handle.clone(), ROOM, "atem-x");
        fresh.authenticated();
        let (challenge, text) = challenge_for(ROOM);
        let answer = fresh.answer(&text).expect("the new identity's");
        assert!(proxy_verified(&log, &answer, &challenge.nonce).is_ok());
        // The list opened after the authentication: bound at the first answer.
        let starting = new_handle();
        let mut late = LinkRoute::local(starting.clone(), ROOM, "atem-x");
        late.authenticated();
        set(&starting, ready_with(&log, "route host 2"));
        assert!(late.answer(&challenge_for(ROOM).1).is_some());
        late.unauthenticated();
        late.authenticated();
        log.add_host("host-1", 3, &secret("route host 3"));
        set(&starting, ready_with(&log, "route host 3"));
        assert_eq!(late.answer(&challenge_for(ROOM).1), None);
        assert!(late.retired());
        // The same identity read again (the list reopened, a new head): the
        // same link answers in its next authentication.
        let same = new_handle();
        set(&same, ready_with(&log, "route host 3"));
        let mut kept = LinkRoute::local(same.clone(), ROOM, "atem-x");
        kept.authenticated();
        assert!(kept.answer(&challenge_for(ROOM).1).is_some());
        log.add_native("dev-phone", &["control", "view"]);
        set(&same, ready_with(&log, "route host 3"));
        kept.unauthenticated();
        kept.authenticated();
        assert!(
            kept.answer(&challenge_for(ROOM).1).is_some(),
            "a new head, the same identity"
        );
        assert!(!kept.retired());
    }

    /// A local link is bound to the pairing's host trust generation of its
    /// first authentication that names one (its client's capture): a later
    /// authentication, or a challenge, under another one retires it, since
    /// a proof names no trust generation and the route identity alone can't
    /// tell. `None` compares nothing; the same generation answers again.
    #[test]
    fn a_local_link_is_bound_to_its_pairings_trust_generation() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let handle = ready(&log);
        // Another generation at a later authentication.
        let mut link = LinkRoute::local(handle.clone(), ROOM, "atem-x");
        link.authenticated_under(Some(1));
        assert!(link.answer_under(&challenge_for(ROOM).1, Some(1)).is_some());
        link.unauthenticated();
        link.authenticated_under(Some(1));
        assert!(
            link.answer_under(&challenge_for(ROOM).1, Some(1)).is_some(),
            "the same generation"
        );
        link.unauthenticated();
        link.authenticated_under(Some(2));
        assert!(link.retired(), "retired at the authentication");
        assert_eq!(link.answer_under(&challenge_for(ROOM).1, Some(2)), None);
        // Another generation at a challenge (a rebind on the live link).
        let mut live = LinkRoute::local(handle.clone(), ROOM, "atem-x");
        live.authenticated_under(Some(1));
        assert_eq!(live.answer_under(&challenge_for(ROOM).1, Some(2)), None);
        assert!(live.retired());
        // None compares nothing; the first generation named binds.
        let mut unknown = LinkRoute::local(handle.clone(), ROOM, "atem-x");
        unknown.authenticated_under(None);
        assert!(unknown.answer_under(&challenge_for(ROOM).1, None).is_some());
        unknown.unauthenticated();
        unknown.authenticated_under(Some(3));
        assert!(
            unknown
                .answer_under(&challenge_for(ROOM).1, Some(3))
                .is_some()
        );
        unknown.unauthenticated();
        unknown.authenticated_under(Some(4));
        assert!(unknown.retired());
    }

    /// The route's identity is checked at each authentication too, not only
    /// at a challenge: a re-verify that lands while Astation authenticates
    /// the link again retires it at once (so the bridge reconnects it with
    /// no challenge needed).
    #[test]
    fn a_local_link_checks_its_identity_at_each_authentication() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let handle = ready(&log);
        let mut link = LinkRoute::local(handle.clone(), ROOM, "atem-x");
        link.authenticated();
        link.unauthenticated();
        log.add_host("host-1", 2, &secret("route host 2"));
        set(&handle, ready_with(&log, "route host 2"));
        link.authenticated();
        assert!(link.retired(), "retired at the authentication");
        assert_eq!(link.answer(&challenge_for(ROOM).1), None);
        // The same identity again (a new head): not retired.
        let mut kept = LinkRoute::local(handle.clone(), ROOM, "atem-x");
        kept.authenticated();
        kept.unauthenticated();
        log.add_native("dev-phone", &["control", "view"]);
        set(&handle, ready_with(&log, "route host 2"));
        kept.authenticated();
        assert!(!kept.retired());
    }

    /// A challenge or verdict that reaches a local link before (or while)
    /// Astation authenticates it is ignored with a runtime.log line
    /// (`ignore`, never an answer). The link's lines are bounded twice: each
    /// authentication has its own allowance, so a long-lived local link
    /// keeps logging its answers and verdicts across re-authentications,
    /// under a cap for the whole socket.
    #[test]
    fn a_local_links_lines_are_bounded_per_authentication_and_per_socket() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let mut link = LinkRoute::local(ready(&log), ROOM, "atem-x");
        link.ignore(&challenge_for(ROOM).1);
        assert_eq!(link.socket_lines(), 1, "an early challenge logged");
        let refused = RelayReply::refused(&HostRouteRefusal::StaleLog)
            .to_json()
            .to_string();
        link.ignore(&refused);
        assert_eq!(link.socket_lines(), 2, "an early verdict logged");
        link.authenticated();
        // Even authenticated, `ignore` never answers.
        link.ignore(&challenge_for(ROOM).1);
        assert!(
            link.answer(&challenge_for(ROOM).1).is_some(),
            "still unanswered"
        );
        // One authentication's allowance.
        for _ in 0..20 {
            link.ignore(&challenge_for(ROOM).1);
        }
        // (The two before the authentication were the earlier allowance's.)
        assert_eq!(
            link.socket_lines(),
            2 + MAX_LINES_PER_LINK,
            "one authentication"
        );
        // Each re-authentication logs its answer and verdict again, until
        // the socket's cap.
        for cycle in 0..40 {
            link.unauthenticated();
            link.authenticated();
            let before = link.socket_lines();
            assert!(link.answer(&challenge_for(ROOM).1).is_some());
            if before < MAX_LINES_PER_SOCKET {
                assert_eq!(
                    link.socket_lines(),
                    before + 1,
                    "cycle {cycle}: its answer logged"
                );
            }
        }
        assert_eq!(
            link.socket_lines(),
            MAX_LINES_PER_SOCKET,
            "the socket's cap"
        );
    }

    /// The Station's text in the fresh-challenge tests (III.5).
    const TEXT: &str = "service suspended: account disabled at Agora.Build";

    fn suspended() -> String {
        RelayReply::suspended(TEXT).unwrap().to_json().to_string()
    }

    /// `t0` and `ms` after it, on the monotonic clock.
    fn after(t0: Instant, ms: u64) -> Instant {
        t0 + Duration::from_millis(ms)
    }

    /// The last line `link` wrote.
    fn last_line(link: &LinkRoute) -> &str {
        link.written.last().map_or("", String::as_str)
    }

    /// Session-v1 R9.7b, a fresh challenge on the same local authentication
    /// (agreed with Astation, #120 7237859171): a second challenge in one
    /// authentication is ignored while the authentication's proof has no
    /// verdict and within 30 s of its verdict, each with a line saying why,
    /// and never queued; from 30 s after the verdict, on the monotonic
    /// clock, it is answered with its own proof of the proxy kind, whose
    /// verdict counts. An `ok` is a verdict too (an association a transfer
    /// or a release cleared, the forwarder connected again upstream).
    #[test]
    fn a_local_link_answers_a_fresh_challenge_30_s_after_its_proofs_verdict() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let mut link = LinkRoute::local(ready(&log), ROOM, "atem-x");
        link.authenticated();
        assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        // Before its verdict: ignored.
        assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(10_000)), None);
        assert_eq!(
            last_line(&link),
            "host_challenge ignored: this authentication's proof has no verdict yet"
        );
        assert!(matches!(
            link.on_reply_at(&ok("host-1", head), at(20_000)),
            Some(RouteResult::Routed { .. })
        ));
        // Within 30 s of the verdict: ignored.
        for ms in [20_000, 35_000, 49_999] {
            assert_eq!(
                link.answer_at(&challenge_for(ROOM).1, at(ms)),
                None,
                "at {ms} ms"
            );
            assert_eq!(
                last_line(&link),
                "host_challenge ignored: within 30 s of the verdict on this authentication's proof"
            );
        }
        // 30 s after it: answered, for that challenge.
        let (fresh, text) = challenge_for(ROOM);
        let answer = link.answer_at(&text, at(50_000)).expect("30 s after");
        assert!(proxy_verified(&log, &answer, &fresh.nonce).is_ok());
        // Nothing was queued: the next waits for this proof's verdict.
        assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(50_000)), None);
        assert_eq!(
            link.on_reply_at(&ok("host-1", head), at(51_000)),
            Some(RouteResult::Routed {
                host_id: "host-1".into(),
                head
            })
        );
        assert!(
            !link.routed_ok_flag().load(Ordering::SeqCst),
            "a local link is never routed"
        );
        assert_eq!(link.local.generation, 1, "the same authentication");
    }

    /// B-1 on Astation's local link (the delegated host-work design III.5),
    /// recovered on the same authentication (agreed with Astation, #120
    /// 7237859171): the Station refuses the proof `service_suspended`; once
    /// it serves the account again its forwarder asks a fresh challenge 30 s
    /// after that verdict, which is answered, and that proof's
    /// `host_route_ok` counts. A suspension again keeps the same pace.
    #[test]
    fn a_suspended_local_proof_recovers_with_a_fresh_challenge_30_s_later() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let mut link = LinkRoute::local(ready(&log), ROOM, "atem-x");
        link.authenticated();
        assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        assert_eq!(
            link.on_reply_at(&suspended(), at(100)),
            Some(RouteResult::Suspended(TEXT.into()))
        );
        assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(30_099)), None);
        let (fresh, text) = challenge_for(ROOM);
        let answer = link.answer_at(&text, at(30_100)).expect("30 s later");
        let route = proxy_verified(&log, &answer, &fresh.nonce).unwrap();
        assert_eq!((route.host_id.as_str(), route.head), ("host-1", head));
        assert_eq!(
            link.on_reply_at(&ok("host-1", head), at(30_200)),
            Some(RouteResult::Routed {
                host_id: "host-1".into(),
                head
            })
        );
        // Suspended again later (another fresh challenge): the same pace.
        assert!(link.answer_at(&challenge_for(ROOM).1, at(60_200)).is_some());
        assert_eq!(
            link.on_reply_at(&suspended(), at(60_300)),
            Some(RouteResult::Suspended(TEXT.into()))
        );
        assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(90_299)), None);
        assert!(link.answer_at(&challenge_for(ROOM).1, at(90_300)).is_some());
    }

    /// A verdict counts once, only for the authentication's latest proof:
    /// one that comes after that proof's verdict (a late or a repeated one,
    /// for an earlier proof) is ignored with a line, before and after a
    /// fresh proof went, and so is one for the previous authentication's
    /// proof. (A refusal names no proof: the first after a fresh proof went
    /// is that proof's; an `ok` names its proof's head,
    /// `a_local_ok_naming_an_earlier_proofs_head_is_ignored`.)
    #[test]
    fn a_late_verdict_for_an_earlier_local_proof_is_ignored() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let mut link = LinkRoute::local(ready(&log), ROOM, "atem-x");
        link.authenticated();
        assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        assert!(link.on_reply_at(&suspended(), at(1_000)).is_some());
        assert_eq!(link.on_reply_at(&ok("host-1", head), at(2_000)), None);
        assert_eq!(
            last_line(&link),
            "host_route ok ignored: this proof already has a verdict"
        );
        assert!(link.answer_at(&challenge_for(ROOM).1, at(31_000)).is_some());
        assert!(matches!(
            link.on_reply_at(&ok("host-1", head), at(32_000)),
            Some(RouteResult::Routed { .. })
        ));
        // The first proof's verdict, late: the latest proof has its own.
        assert_eq!(link.on_reply_at(&suspended(), at(33_000)), None);
        assert_eq!(
            last_line(&link),
            "host_route refused ignored: this proof already has a verdict"
        );
        // A proof of the previous authentication.
        assert!(link.answer_at(&challenge_for(ROOM).1, at(62_000)).is_some());
        link.unauthenticated();
        link.authenticated();
        assert_eq!(link.on_reply_at(&ok("host-1", head), at(63_000)), None);
        assert_eq!(
            last_line(&link),
            "host_route ok ignored: no proof was sent in this authentication of the local link"
        );
    }

    /// A lost verdict (Atem's reading, confirmed by Astation, #120 7250396716): a
    /// local proof with no verdict 35 s after it was answered counts as
    /// unanswered, logged once (found by the pass's check or by the next
    /// challenge or verdict, whichever comes first); a fresh challenge is
    /// answered from 30 s after that mark and not before, so there is at
    /// most one proof every 30 s and never two outstanding; a verdict that
    /// comes for the retired proof is ignored.
    #[test]
    fn a_local_proof_with_no_verdict_for_35_s_counts_as_unanswered() {
        const RETIRED: &str = "host_route proof unanswered for 35 s; a fresh challenge is answered from 30 s after that";
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let retirements = |link: &LinkRoute| link.written.iter().filter(|l| *l == RETIRED).count();
        let mut link = LinkRoute::local(ready(&log), ROOM, "atem-x");
        link.authenticated();
        assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(34_999)), None);
        assert_eq!(
            last_line(&link),
            "host_challenge ignored: this authentication's proof has no verdict yet"
        );
        link.check_unanswered_at(at(34_999));
        assert_eq!(retirements(&link), 0, "not yet");
        link.check_unanswered_at(at(35_000));
        assert_eq!(last_line(&link), RETIRED);
        link.check_unanswered_at(at(36_000));
        // A verdict for the retired proof: ignored.
        assert_eq!(link.on_reply_at(&suspended(), at(40_000)), None);
        assert_eq!(
            last_line(&link),
            "host_route refused ignored: this authentication's latest proof counted as unanswered"
        );
        assert_eq!(link.on_reply_at(&ok("host-1", head), at(64_999)), None);
        // 30 s after the 35 s mark: answered, not before.
        assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(64_999)), None);
        assert_eq!(
            last_line(&link),
            "host_challenge ignored: within 30 s of this authentication's proof counting as unanswered"
        );
        let (fresh, text) = challenge_for(ROOM);
        let answer = link.answer_at(&text, at(65_000)).expect("35 + 30 s");
        assert!(proxy_verified(&log, &answer, &fresh.nonce).is_ok());
        assert_eq!(retirements(&link), 1, "logged once");
        // The next verdict is the fresh proof's.
        assert!(matches!(
            link.on_reply_at(&ok("host-1", head), at(66_000)),
            Some(RouteResult::Routed { .. })
        ));
        // Found by a challenge, the pass's check never run: the same marks.
        let mut found = LinkRoute::local(ready(&log), ROOM, "atem-x");
        found.authenticated();
        assert!(found.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        assert_eq!(found.answer_at(&challenge_for(ROOM).1, at(50_000)), None);
        assert_eq!(retirements(&found), 1);
        assert_eq!(found.answer_at(&challenge_for(ROOM).1, at(64_999)), None);
        assert!(
            found
                .answer_at(&challenge_for(ROOM).1, at(65_000))
                .is_some()
        );
        assert_eq!(retirements(&found), 1, "logged once");
    }

    /// A new authentication still answers a fresh challenge at once, as
    /// before, whatever the previous authentication's proof (no verdict yet,
    /// or one within 30 s); its own fresh challenges then keep the pace.
    #[test]
    fn a_new_local_authentication_answers_a_fresh_challenge_at_once() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let mut link = LinkRoute::local(ready(&log), ROOM, "atem-x");
        link.authenticated();
        assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        link.unauthenticated();
        assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(1_000)), None);
        link.authenticated();
        assert!(
            link.answer_at(&challenge_for(ROOM).1, at(1_000)).is_some(),
            "at once, the earlier proof's verdict still owed"
        );
        assert!(link.on_reply_at(&suspended(), at(2_000)).is_some());
        link.unauthenticated();
        link.authenticated();
        assert!(
            link.answer_at(&challenge_for(ROOM).1, at(2_001)).is_some(),
            "at once, 1 ms after the earlier verdict"
        );
        assert!(link.on_reply_at(&suspended(), at(3_000)).is_some());
        assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(32_999)), None);
        assert!(link.answer_at(&challenge_for(ROOM).1, at(33_000)).is_some());
    }

    /// A retired local link (this host's identity changed on its socket)
    /// answers no fresh challenge, whatever the time since its verdict:
    /// retired by the bridge, or found at the fresh challenge (a re-verify).
    /// A link that isn't retired answers it.
    #[test]
    fn a_retired_local_link_answers_no_fresh_challenge() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let handle = ready(&log);
        let suspend = |link: &mut LinkRoute| {
            link.authenticated();
            assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
            assert!(link.on_reply_at(&suspended(), at(1_000)).is_some());
        };
        let mut kept = LinkRoute::local(handle.clone(), ROOM, "atem-x");
        let mut retired = LinkRoute::local(handle.clone(), ROOM, "atem-x");
        let mut moved = LinkRoute::local(handle.clone(), ROOM, "atem-x");
        for link in [&mut kept, &mut retired, &mut moved] {
            suspend(link);
        }
        retired.retire();
        assert_eq!(retired.answer_at(&challenge_for(ROOM).1, at(31_000)), None);
        assert_eq!(
            last_line(&retired),
            "host_challenge ignored: this host's identity changed on this link"
        );
        assert!(kept.answer_at(&challenge_for(ROOM).1, at(31_000)).is_some());
        // A re-verify: another `host_channel_key` at the fresh challenge.
        log.add_host("host-1", 2, &secret("route host 2"));
        set(&handle, ready_with(&log, "route host 2"));
        assert_eq!(moved.answer_at(&challenge_for(ROOM).1, at(31_000)), None);
        assert!(moved.retired());
        assert_eq!(moved.answer_at(&challenge_for(ROOM).1, at(61_000)), None);
        // A proof with no verdict on a link retired since: never counted
        // unanswered (no line saying a fresh challenge is answered).
        let mut pending = LinkRoute::local(ready(&log), ROOM, "atem-x");
        pending.authenticated();
        assert!(pending.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        pending.retire();
        pending.check_unanswered_at(at(40_000));
        assert_eq!(pending.answer_at(&challenge_for(ROOM).1, at(80_000)), None);
        assert!(
            !pending.written.iter().any(|l| l.contains("unanswered")),
            "{:?}",
            pending.written
        );
    }

    /// The line bounds hold under a retry loop, and the loop never spends
    /// them: a fresh proof's answer and outcome lines that repeat the
    /// previous proof's in the authentication aren't written again, so a
    /// Station that refuses for days at its 30 s pace leaves the link's
    /// lines for what changes (here the recovery's `ok`), within 8 lines
    /// per authentication and 32 per socket. A flood of early challenges
    /// writes one line, one of malformed ones is bounded as before, and so
    /// are lost verdicts in a loop.
    #[test]
    fn a_local_retry_loop_keeps_within_the_line_bounds_and_logs_the_recovery() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let mut link = LinkRoute::local(ready(&log), ROOM, "atem-x");
        link.authenticated();
        let mut t = 0;
        for cycle in 0..100 {
            assert!(
                link.answer_at(&challenge_for(ROOM).1, at(t)).is_some(),
                "cycle {cycle}"
            );
            assert!(link.on_reply_at(&suspended(), at(t + 100)).is_some());
            t += 30_100;
        }
        assert_eq!(
            link.written,
            [
                format!("host_challenge answered at head {}", head.seq),
                "host_route refused through Astation's local link: service_suspended; the link stays, and the Station refuses its calls".to_owned(),
            ],
            "the first cycle's lines only"
        );
        // Restored: the `ok`, a line of its own.
        assert!(link.answer_at(&challenge_for(ROOM).1, at(t)).is_some());
        assert!(link.on_reply_at(&ok("host-1", head), at(t + 100)).is_some());
        assert_eq!(
            last_line(&link),
            format!(
                "host_route ok at head {} through Astation's local link",
                head.seq
            )
        );
        assert_eq!(link.socket_lines(), 3);
        // A flood of early challenges: one line. A flood of malformed ones:
        // within the authentication's lines.
        for _ in 0..100 {
            assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(t + 200)), None);
        }
        assert_eq!(link.socket_lines(), 4);
        for _ in 0..100 {
            assert_eq!(
                link.answer_at(
                    r#"{"type":"relay","op":"host_challenge","v":1}"#,
                    at(t + 200)
                ),
                None
            );
        }
        assert_eq!(link.socket_lines(), MAX_LINES_PER_LINK);
        // Lost verdicts in a loop: the first retirement's line, then quiet.
        let mut lost = LinkRoute::local(ready(&log), ROOM, "atem-x");
        lost.authenticated();
        for cycle in 0..100u64 {
            let t = cycle * 65_000;
            assert!(
                lost.answer_at(&challenge_for(ROOM).1, at(t)).is_some(),
                "cycle {cycle}"
            );
            lost.check_unanswered_at(at(t + 35_000));
        }
        assert_eq!(lost.socket_lines(), 2, "{:?}", lost.written);
        // Across authentications, each with a cycle: the socket's cap.
        for _ in 0..100 {
            link.unauthenticated();
            link.authenticated();
            t += 30_200;
            assert!(link.answer_at(&challenge_for(ROOM).1, at(t)).is_some());
            assert!(link.on_reply_at(&suspended(), at(t + 100)).is_some());
            assert!(link.socket_lines() <= MAX_LINES_PER_SOCKET);
        }
        assert_eq!(link.socket_lines(), MAX_LINES_PER_SOCKET);
    }

    /// The line a proof gone unanswered writes, on either carrier.
    const UNANSWERED: &str =
        "host_route proof unanswered for 35 s; a fresh challenge is answered from 30 s after that";

    /// A relay link's `answer` checked as the relay checks it: a relay
    /// proof for `nonce`, [`ROOM`] and `atem-x`.
    fn relay_verified(
        log: &TestLog,
        answer: &str,
        nonce: &[u8; 32],
    ) -> Result<atem_client::host_route::HostRoute, HostRouteRefusal> {
        atem_client::host_route::verify_host_route_message(
            &log.log,
            answer.as_bytes(),
            nonce,
            ROOM,
            "atem-x",
        )
    }

    /// How many times `link` wrote `line`.
    fn count(link: &LinkRoute, line: &str) -> usize {
        link.written.iter().filter(|l| *l == line).count()
    }

    /// Session-v1 R9.7b, a fresh challenge on the same relay connection
    /// (agreed with Astation, #120 7273981239): a relay proof with no
    /// verdict 35 s after it went counts as unanswered, logged once (at the
    /// reader's own timer, `unanswered_at`, or found by the next challenge
    /// or verdict, whichever comes first: the same mark); a fresh challenge
    /// is ignored before that and within 30 s of it, never queued, and
    /// answered from 35 + 30 s with a relay proof for its own nonce. Never
    /// two proofs outstanding.
    #[test]
    fn a_relay_proof_unanswered_for_35_s_answers_a_fresh_challenge_30_s_later() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let mut link = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert_eq!(link.unanswered_at(), None, "no proof yet");
        assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        assert_eq!(link.unanswered_at(), Some(at(35_000)));
        // Before a verdict or the mark: ignored.
        assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(34_999)), None);
        assert_eq!(
            last_line(&link),
            "host_challenge ignored: this link's proof has no verdict yet"
        );
        link.check_unanswered_at(at(34_999));
        assert_eq!(count(&link, UNANSWERED), 0, "not yet");
        link.check_unanswered_at(at(35_000));
        assert_eq!(last_line(&link), UNANSWERED);
        assert_eq!(link.unanswered_at(), None, "counted");
        link.check_unanswered_at(at(36_000));
        // Within 30 s of the mark: ignored.
        assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(64_999)), None);
        assert_eq!(
            last_line(&link),
            "host_challenge ignored: within 30 s of this link's proof counting as unanswered"
        );
        // 35 + 30 s: answered, a relay proof for this challenge.
        let (fresh, text) = challenge_for(ROOM);
        let answer = link.answer_at(&text, at(65_000)).expect("35 + 30 s");
        let route = relay_verified(&log, &answer, &fresh.nonce).unwrap();
        assert_eq!(
            (route.host_id.as_str(), route.head),
            ("host-1", log.log.head())
        );
        assert_eq!(link.unanswered_at(), Some(at(100_000)), "the fresh proof's");
        // Never two outstanding.
        assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(65_000)), None);
        assert_eq!(count(&link, UNANSWERED), 1, "logged once");
        // Found by the challenge, the timer never run: the same marks.
        let mut found = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert!(found.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        assert_eq!(found.answer_at(&challenge_for(ROOM).1, at(64_999)), None);
        assert_eq!(count(&found, UNANSWERED), 1);
        assert!(
            found
                .answer_at(&challenge_for(ROOM).1, at(65_000))
                .is_some(),
            "at 65 s exactly"
        );
        assert_eq!(count(&found, UNANSWERED), 1, "logged once");
    }

    /// The fresh challenge is answered even once Astation authenticated the
    /// link meanwhile (the owner-present carrier stays up; nothing
    /// reconnects), and the fresh proof's `host_route_ok` routes the link
    /// as a first proof's does. The first challenge keeps its rule: a link
    /// Astation authenticated before it answered any challenge answers
    /// none, then or later.
    #[test]
    fn a_relay_link_answers_a_fresh_challenge_after_astation_authenticated_it() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let mut link = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        link.authenticated_flag().store(true, Ordering::SeqCst);
        assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(10_000)), None);
        assert_eq!(
            last_line(&link),
            "host_challenge ignored: this link's proof has no verdict yet"
        );
        let (fresh, text) = challenge_for(ROOM);
        let answer = link
            .answer_at(&text, at(65_000))
            .expect("authenticated meanwhile");
        assert!(relay_verified(&log, &answer, &fresh.nonce).is_ok());
        assert!(!link.routed_ok_flag().load(Ordering::SeqCst));
        assert_eq!(
            link.on_reply_at(&ok("host-1", head), at(66_000)),
            Some(RouteResult::Routed {
                host_id: "host-1".into(),
                head
            })
        );
        assert!(link.routed_ok_flag().load(Ordering::SeqCst), "routed");
        assert_eq!(
            last_line(&link),
            format!("host_route ok at head {}", head.seq)
        );
        // Astation first, no proof on the link: none, then or later.
        let mut authed = LinkRoute::new(ready(&log), ROOM, "atem-x");
        authed.authenticated_flag().store(true, Ordering::SeqCst);
        for ms in [0, 65_000, 1_000_000] {
            assert_eq!(
                authed.answer_at(&challenge_for(ROOM).1, at(ms)),
                None,
                "at {ms} ms"
            );
            assert_eq!(
                last_line(&authed),
                "host_challenge ignored: the link is already routed or authenticated"
            );
        }
    }

    /// A routed relay link (its proof's `host_route_ok` came) answers no
    /// challenge, whenever one comes, and its proof never counts as
    /// unanswered.
    #[test]
    fn a_routed_relay_link_answers_no_fresh_challenge() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let mut link = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        assert_eq!(link.unanswered_at(), Some(at(35_000)), "outstanding");
        assert!(link.on_reply_at(&ok("host-1", head), at(1_000)).is_some());
        assert_eq!(link.unanswered_at(), None, "its verdict came");
        for ms in [1_000, 31_000, 36_000, 65_000, 1_000_000] {
            assert_eq!(
                link.answer_at(&challenge_for(ROOM).1, at(ms)),
                None,
                "at {ms} ms"
            );
            assert_eq!(
                last_line(&link),
                "host_challenge ignored: the link is already routed or authenticated"
            );
        }
        link.check_unanswered_at(at(1_000_000));
        assert_eq!(count(&link, UNANSWERED), 0);
    }

    /// A late verdict on the relay (ruling R72): the 35 s mark only lets a
    /// fresh challenge be answered, it never retires the proof's verdict.
    /// The Station never sends an earlier attempt's verdict once it issued
    /// the next challenge (#120 7273981239), so a verdict always answers the
    /// link's latest proof: with no fresh challenge, an `ok` 40 s after the
    /// proof (a slow admission that succeeded) still counts for that proof
    /// and routes the link; once, a duplicate ignored; a routed link answers
    /// no fresh challenge. A late refusal counts the same. This exercises
    /// the route alone: the link that reads such a verdict is one Astation
    /// authenticated, or still authenticates (a link with neither Astation
    /// nor a verdict within 10 s is dropped and retried before, as ever).
    #[test]
    fn a_late_relay_ok_with_no_fresh_challenge_still_routes_the_link() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let mut link = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        link.check_unanswered_at(at(35_000));
        assert_eq!(last_line(&link), UNANSWERED);
        assert_eq!(
            link.on_reply_at(&ok("host-1", head), at(40_000)),
            Some(RouteResult::Routed {
                host_id: "host-1".into(),
                head
            })
        );
        assert!(link.routed_ok_flag().load(Ordering::SeqCst), "routed");
        assert_eq!(
            last_line(&link),
            format!("host_route ok at head {}", head.seq)
        );
        assert_eq!(link.on_reply_at(&ok("host-1", head), at(41_000)), None);
        assert_eq!(
            last_line(&link),
            "host_route ok ignored: this proof already has a verdict"
        );
        assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(70_000)), None);
        assert_eq!(
            last_line(&link),
            "host_challenge ignored: the link is already routed or authenticated"
        );
        // Found by the verdict itself (the reader's timer never ran): the
        // mark, then the verdict counts.
        let refused = RelayReply::refused(&HostRouteRefusal::StaleLog)
            .to_json()
            .to_string();
        let mut late = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert!(late.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        assert_eq!(
            late.on_reply_at(&refused, at(40_000)),
            Some(RouteResult::Refused("stale_log".into()))
        );
        assert_eq!(count(&late, UNANSWERED), 1);
        assert!(!late.routed_ok_flag().load(Ordering::SeqCst));
    }

    /// After a fresh proof (the latest proof counted unanswered, a fresh
    /// challenge answered at 35 + 30 s), the next verdict counts for the
    /// fresh proof (a verdict names no proof; the Station sends none for the
    /// earlier attempt once it challenged again, #120 7273981239): a
    /// refusal is its verdict, a duplicate is ignored, and the next fresh
    /// challenge is paced from that verdict; that one's `ok` routes the
    /// link.
    #[test]
    fn a_relay_verdict_after_a_fresh_proof_counts_for_the_fresh_one() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let refused = RelayReply::refused(&HostRouteRefusal::StaleLog)
            .to_json()
            .to_string();
        let mut link = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        link.authenticated_flag().store(true, Ordering::SeqCst);
        assert!(link.answer_at(&challenge_for(ROOM).1, at(65_000)).is_some());
        assert_eq!(link.unanswered_at(), Some(at(100_000)), "the fresh proof's");
        assert_eq!(
            link.on_reply_at(&refused, at(66_000)),
            Some(RouteResult::Refused("stale_log".into()))
        );
        assert_eq!(
            link.unanswered_at(),
            None,
            "the fresh proof has its verdict"
        );
        assert_eq!(link.on_reply_at(&refused, at(67_000)), None);
        assert_eq!(
            last_line(&link),
            "host_route refused ignored: this proof already has a verdict"
        );
        // Paced from the fresh proof's verdict (a relay that left the link
        // open).
        assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(95_999)), None);
        assert_eq!(
            last_line(&link),
            "host_challenge ignored: within 30 s of the verdict on this link's proof"
        );
        assert!(link.answer_at(&challenge_for(ROOM).1, at(96_000)).is_some());
        assert_eq!(
            link.on_reply_at(&ok("host-1", head), at(97_000)),
            Some(RouteResult::Routed {
                host_id: "host-1".into(),
                head
            })
        );
        assert!(link.routed_ok_flag().load(Ordering::SeqCst));
        assert_eq!(count(&link, UNANSWERED), 1);
    }

    /// A duplicate verdict is ignored: the link's latest proof has its
    /// verdict once. A relay closes the connection after a refusal; one that
    /// leaves it open (Astation authenticated the link) gets a fresh proof
    /// 30 s after that verdict, as on a local link.
    #[test]
    fn a_duplicate_relay_verdict_is_ignored() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let refused = RelayReply::refused(&HostRouteRefusal::StaleLog)
            .to_json()
            .to_string();
        let mut link = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        link.authenticated_flag().store(true, Ordering::SeqCst);
        assert_eq!(
            link.on_reply_at(&refused, at(1_000)),
            Some(RouteResult::Refused("stale_log".into()))
        );
        assert_eq!(link.on_reply_at(&refused, at(2_000)), None);
        assert_eq!(
            last_line(&link),
            "host_route refused ignored: this proof already has a verdict"
        );
        assert_eq!(link.on_reply_at(&ok("host-1", head), at(3_000)), None);
        assert_eq!(
            last_line(&link),
            "host_route ok ignored: this proof already has a verdict"
        );
        assert!(!link.routed_ok_flag().load(Ordering::SeqCst));
        assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(30_999)), None);
        assert_eq!(
            last_line(&link),
            "host_challenge ignored: within 30 s of the verdict on this link's proof"
        );
        assert!(link.answer_at(&challenge_for(ROOM).1, at(31_000)).is_some());
        assert!(matches!(
            link.on_reply_at(&ok("host-1", head), at(32_000)),
            Some(RouteResult::Routed { .. })
        ));
        assert_eq!(link.on_reply_at(&ok("host-1", head), at(33_000)), None);
        assert_eq!(
            last_line(&link),
            "host_route ok ignored: this proof already has a verdict"
        );
    }

    /// A held relay link answers no fresh challenge (not answered, with the
    /// reason) and a host with no device list none at all, as before;
    /// reconciled (the same identity), a later fresh challenge is answered.
    #[test]
    fn a_held_or_unpinned_relay_link_answers_no_fresh_challenge() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let handle = ready(&log);
        let mut link = LinkRoute::new(handle.clone(), ROOM, "atem-x");
        assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        link.authenticated_flag().store(true, Ordering::SeqCst);
        set(&handle, RouteState::Off("device list held"));
        assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(65_000)), None);
        assert_eq!(
            last_line(&link),
            "host_challenge not answered: device list held"
        );
        set(&handle, ready_with(&log, "route host"));
        let (fresh, text) = challenge_for(ROOM);
        let answer = link.answer_at(&text, at(66_000)).expect("reconciled");
        assert!(relay_verified(&log, &answer, &fresh.nonce).is_ok());
        // A host with no device list: nothing, ever.
        let off = new_handle();
        set(&off, RouteState::Off("no device list"));
        let mut r8 = LinkRoute::new(off, ROOM, "atem-x");
        for ms in [0, 65_000, 130_000] {
            assert_eq!(r8.answer_at(&challenge_for(ROOM).1, at(ms)), None);
        }
        assert_eq!(r8.unanswered_at(), None);
        r8.check_unanswered_at(at(200_000));
        assert!(
            !r8.written
                .iter()
                .any(|l| l.contains("answered at") || l.contains("unanswered")),
            "{:?}",
            r8.written
        );
    }

    /// A relay link's fresh proofs speak for the identity of its first (the
    /// socket's Station association is that identity's, host-work-v1 §11.4
    /// "An identity change"): a fresh challenge under another route
    /// identity (a re-verify's `host_channel_key`) is never answered and
    /// retires the link, and so is one on a link its client retired (the
    /// bridge's identity rules); a new head of the same identity answers,
    /// and a new link answers under the new identity.
    #[test]
    fn a_relay_link_answers_no_fresh_challenge_under_another_identity() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let handle = ready(&log);
        let mut moved = LinkRoute::new(handle.clone(), ROOM, "atem-x");
        let mut kept = LinkRoute::new(handle.clone(), ROOM, "atem-x");
        let mut retired = LinkRoute::new(handle.clone(), ROOM, "atem-x");
        for link in [&mut moved, &mut kept, &mut retired] {
            assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        }
        retired.retired_flag().store(true, Ordering::SeqCst);
        assert!(retired.retired());
        assert_eq!(retired.answer_at(&challenge_for(ROOM).1, at(65_000)), None);
        assert_eq!(
            last_line(&retired),
            "host_challenge ignored: this host's identity changed on this link"
        );
        assert_eq!(retired.unanswered_at(), None, "never counted unanswered");
        // A new head, the same identity: answered.
        log.add_native("dev-phone", &["control", "view"]);
        set(&handle, ready_with(&log, "route host"));
        let (fresh, text) = challenge_for(ROOM);
        let answer = kept.answer_at(&text, at(65_000)).expect("a new head");
        assert_eq!(
            relay_verified(&log, &answer, &fresh.nonce).map(|r| r.head),
            Ok(log.log.head())
        );
        // A re-verify: another `host_channel_key`.
        log.add_host("host-1", 2, &secret("route host 2"));
        set(&handle, ready_with(&log, "route host 2"));
        assert_eq!(moved.answer_at(&challenge_for(ROOM).1, at(65_000)), None);
        assert_eq!(
            last_line(&moved),
            "host_challenge not answered: this host's identity changed on this link; nothing more is answered on it"
        );
        assert!(moved.retired());
        assert_eq!(moved.answer_at(&challenge_for(ROOM).1, at(200_000)), None);
        // A new link answers under the new identity.
        let mut next = LinkRoute::new(handle.clone(), ROOM, "atem-x");
        let (fresh, text) = challenge_for(ROOM);
        let answer = next.answer_at(&text, at(0)).expect("the new identity's");
        assert!(relay_verified(&log, &answer, &fresh.nonce).is_ok());
    }

    /// The line bounds hold under a relay retry loop, and the loop never
    /// spends them: a fresh proof's lines that repeat the previous proof's
    /// on the link aren't written again, so lost verdicts at the Station's
    /// 65 s pace for days (or a relay refusing on an open link at the 30 s
    /// pace) leave the link's lines for what changes (the recovery's
    /// `ok`). A flood of challenges after that stays within the bound: the
    /// recovery's proof's 8 lines (each fresh proof's allowance).
    #[test]
    fn a_relay_retry_loop_keeps_within_the_line_bounds_and_logs_the_recovery() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let answered = format!("host_challenge answered at head {}", head.seq);
        let mut link = LinkRoute::new(ready(&log), ROOM, "atem-x");
        let mut t = 0;
        for cycle in 0..100 {
            assert!(
                link.answer_at(&challenge_for(ROOM).1, at(t)).is_some(),
                "cycle {cycle}"
            );
            if cycle == 0 {
                link.authenticated_flag().store(true, Ordering::SeqCst);
            }
            link.check_unanswered_at(at(t + 35_000));
            t += 65_000;
        }
        assert_eq!(
            link.written,
            [answered.clone(), UNANSWERED.to_owned()],
            "the first cycle's lines only"
        );
        // Recovered: the `ok`, a line of its own.
        assert!(link.answer_at(&challenge_for(ROOM).1, at(t)).is_some());
        assert!(link.on_reply_at(&ok("host-1", head), at(t + 100)).is_some());
        assert_eq!(
            last_line(&link),
            format!("host_route ok at head {}", head.seq)
        );
        assert_eq!(link.socket_lines(), 3);
        // A flood of challenges on the routed link: within the bound (the
        // fresh proof's own allowance, its `ok` the first of its lines).
        for _ in 0..100 {
            assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(t + 200)), None);
        }
        assert_eq!(link.socket_lines(), 2 + MAX_LINES_PER_LINK);
        // Refusals on an open link at the 30 s pace: the first cycle's.
        let refused = RelayReply::refused(&HostRouteRefusal::StaleLog)
            .to_json()
            .to_string();
        let mut refusing = LinkRoute::new(ready(&log), ROOM, "atem-x");
        let mut t = 0;
        for cycle in 0..100 {
            assert!(
                refusing.answer_at(&challenge_for(ROOM).1, at(t)).is_some(),
                "cycle {cycle}"
            );
            refusing.authenticated_flag().store(true, Ordering::SeqCst);
            assert!(refusing.on_reply_at(&refused, at(t + 100)).is_some());
            t += 30_100;
        }
        assert_eq!(
            refusing.written,
            [answered, "host_route refused: stale_log".to_owned()]
        );
    }

    /// The quiet-repeat rule covers a challenge's own lines too: a `not
    /// answered` or early-challenge line already written for the link's
    /// latest proof or its previous one (in a local link's authentication;
    /// on a relay link, its connection) isn't written again. So a Station
    /// that keeps asking while the device list can't serve, or a run of
    /// early challenges, leaves the lines for what changes: the proof gone
    /// unanswered and the recovery's `ok`, here within one authentication's
    /// 8 lines.
    #[test]
    fn a_retry_loop_of_unanswered_or_early_challenges_leaves_the_lines_for_the_recovery() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let handle = ready(&log);
        let mut link = LinkRoute::local(handle.clone(), ROOM, "atem-x");
        link.authenticated();
        assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        assert!(link.on_reply_at(&suspended(), at(100)).is_some());
        // The device list held: a challenge every 30 s, none answered.
        set(&handle, RouteState::Off("device list held"));
        let mut t = 30_100;
        for _ in 0..50 {
            assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(t)), None);
            t += 30_000;
        }
        // Reconciled: answered (its line the previous proof's), and its
        // verdict lost. Early challenges before the 35 s mark, then within
        // 30 s of it.
        set(&handle, ready_with(&log, "route host"));
        let proved = t;
        assert!(link.answer_at(&challenge_for(ROOM).1, at(proved)).is_some());
        for i in 1..50 {
            assert_eq!(
                link.answer_at(&challenge_for(ROOM).1, at(proved + i * 500)),
                None
            );
        }
        link.check_unanswered_at(at(proved + 35_000));
        for i in 0..50 {
            assert_eq!(
                link.answer_at(&challenge_for(ROOM).1, at(proved + 35_000 + i * 500)),
                None
            );
        }
        // The recovery.
        assert!(
            link.answer_at(&challenge_for(ROOM).1, at(proved + 65_000))
                .is_some()
        );
        assert!(
            link.on_reply_at(&ok("host-1", head), at(proved + 65_100))
                .is_some()
        );
        assert_eq!(
            link.written,
            [
                format!("host_challenge answered at head {}", head.seq),
                "host_route refused through Astation's local link: service_suspended; the link stays, and the Station refuses its calls".to_owned(),
                "host_challenge not answered: device list held".to_owned(),
                "host_challenge ignored: this authentication's proof has no verdict yet".to_owned(),
                UNANSWERED.to_owned(),
                "host_challenge ignored: within 30 s of this authentication's proof counting as unanswered".to_owned(),
                format!("host_route ok at head {} through Astation's local link", head.seq),
            ]
        );
        // A new authentication writes them again, once.
        link.unauthenticated();
        link.authenticated();
        let t = proved + 100_000;
        assert!(link.answer_at(&challenge_for(ROOM).1, at(t)).is_some());
        for i in 1..50 {
            assert_eq!(
                link.answer_at(&challenge_for(ROOM).1, at(t + i * 100)),
                None
            );
        }
        assert_eq!(
            count(
                &link,
                "host_challenge ignored: this authentication's proof has no verdict yet"
            ),
            2
        );
        // On the relay the same, for its connection.
        let mut relay = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert!(relay.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        relay.authenticated_flag().store(true, Ordering::SeqCst);
        for i in 1..50 {
            assert_eq!(relay.answer_at(&challenge_for(ROOM).1, at(i * 500)), None);
        }
        relay.check_unanswered_at(at(35_000));
        assert!(
            relay
                .answer_at(&challenge_for(ROOM).1, at(65_000))
                .is_some()
        );
        assert!(relay.on_reply_at(&ok("host-1", head), at(65_100)).is_some());
        assert_eq!(
            relay.written,
            [
                format!("host_challenge answered at head {}", head.seq),
                "host_challenge ignored: this link's proof has no verdict yet".to_owned(),
                UNANSWERED.to_owned(),
                format!("host_route ok at head {}", head.seq),
            ]
        );
    }

    /// A local link's `ok` names its proof's head (R9.7b, step 3): one that
    /// names another head the host holds is an earlier proof's, held back
    /// past the next proof's answer, and is ignored with a line, the latest
    /// proof still waiting for its own verdict, which then counts. A
    /// refusal names no head, so a late one still counts for the latest
    /// proof (the documented limit). On the relay, where the Station never
    /// sends an earlier attempt's verdict once it challenged again (ruling
    /// R72), an `ok` at an ancestor still routes the link.
    #[test]
    fn a_local_ok_naming_an_earlier_proofs_head_is_ignored() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let handle = ready(&log);
        let mut link = LinkRoute::local(handle.clone(), ROOM, "atem-x");
        link.authenticated();
        let first = log.log.head();
        assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        // The first proof's verdict held back; the list moves on.
        link.check_unanswered_at(at(35_000));
        log.add_native("dev-phone", &["control", "view"]);
        set(&handle, ready_with(&log, "route host"));
        let second = log.log.head();
        assert!(link.answer_at(&challenge_for(ROOM).1, at(65_000)).is_some());
        // The first proof's `ok`, late: not the latest proof's.
        assert_eq!(link.on_reply_at(&ok("host-1", first), at(66_000)), None);
        assert_eq!(
            last_line(&link),
            "host_route ok ignored: a verdict for an earlier proof"
        );
        // The latest proof's own `ok` counts.
        assert_eq!(
            link.on_reply_at(&ok("host-1", second), at(67_000)),
            Some(RouteResult::Routed {
                host_id: "host-1".into(),
                head: second
            })
        );
        // A refusal names nothing: a late one counts for the latest proof.
        let mut refused = LinkRoute::local(handle.clone(), ROOM, "atem-x");
        refused.authenticated();
        assert!(refused.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        refused.check_unanswered_at(at(35_000));
        assert!(
            refused
                .answer_at(&challenge_for(ROOM).1, at(65_000))
                .is_some()
        );
        assert_eq!(
            refused.on_reply_at(&suspended(), at(66_000)),
            Some(RouteResult::Suspended(TEXT.into()))
        );
        // The relay: an ancestor still routes.
        let mut relay = LinkRoute::new(handle.clone(), ROOM, "atem-x");
        assert!(relay.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        assert!(matches!(
            relay.on_reply_at(&ok("host-1", first), at(1_000)),
            Some(RouteResult::Routed { .. })
        ));
    }

    /// A challenge's line is carried from proof to proof as a proof's own
    /// lines are: a peer that asks early in every proof cycle (an answer,
    /// an early challenge, the 35 s mark, a fresh proof 65 s on) writes
    /// that line once, however many cycles, on a local link and on a relay
    /// link, so the recovery's `ok` is still written after them.
    #[test]
    fn an_early_challenge_in_every_cycle_is_written_once_and_the_recovery_still_logs() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let answered = format!("host_challenge answered at head {}", head.seq);
        let cycles = |link: &mut LinkRoute, n: u64| {
            let mut t = 0;
            for cycle in 0..n {
                assert!(
                    link.answer_at(&challenge_for(ROOM).1, at(t)).is_some(),
                    "cycle {cycle}"
                );
                link.authenticated_flag().store(true, Ordering::SeqCst);
                assert_eq!(link.answer_at(&challenge_for(ROOM).1, at(t + 1_000)), None);
                link.check_unanswered_at(at(t + 35_000));
                t += 65_000;
            }
            assert!(link.answer_at(&challenge_for(ROOM).1, at(t)).is_some());
            assert!(link.on_reply_at(&ok("host-1", head), at(t + 100)).is_some());
        };
        let mut local = LinkRoute::local(ready(&log), ROOM, "atem-x");
        local.authenticated();
        cycles(&mut local, 30);
        assert_eq!(
            local.written,
            [
                answered.clone(),
                "host_challenge ignored: this authentication's proof has no verdict yet".to_owned(),
                UNANSWERED.to_owned(),
                format!(
                    "host_route ok at head {} through Astation's local link",
                    head.seq
                ),
            ]
        );
        let mut relay = LinkRoute::new(ready(&log), ROOM, "atem-x");
        cycles(&mut relay, 100);
        assert_eq!(
            relay.written,
            [
                answered,
                "host_challenge ignored: this link's proof has no verdict yet".to_owned(),
                UNANSWERED.to_owned(),
                format!("host_route ok at head {}", head.seq),
            ]
        );
    }

    /// A relay link's line allowance renews at each fresh proof (a local
    /// link's at each authentication), under the socket's cap: a long-lived
    /// link whose 8 lines are spent still logs a fresh proof's answer at a
    /// head that moved and its `ok`, the line a joint check looks for.
    #[test]
    fn a_relay_links_lines_renew_at_each_fresh_proof_within_the_sockets_cap() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let handle = ready(&log);
        let mut link = LinkRoute::new(handle.clone(), ROOM, "atem-x");
        assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        link.authenticated_flag().store(true, Ordering::SeqCst);
        // Lines that never repeat-quiet: the allowance spent.
        for _ in 0..20 {
            assert_eq!(
                link.on_reply_at(&ok("host-2", log.log.head()), at(1_000)),
                None
            );
        }
        assert_eq!(link.socket_lines(), MAX_LINES_PER_LINK);
        // A fresh proof at a new head: its lines written.
        log.add_native("dev-phone", &["control", "view"]);
        set(&handle, ready_with(&log, "route host"));
        let head = log.log.head();
        assert!(link.answer_at(&challenge_for(ROOM).1, at(65_000)).is_some());
        assert!(link.on_reply_at(&ok("host-1", head), at(65_100)).is_some());
        assert_eq!(
            link.written[link.written.len() - 2..],
            [
                format!("host_challenge answered at head {}", head.seq),
                format!("host_route ok at head {}", head.seq),
            ]
        );
        // Under the socket's cap: a link whose every fresh proof spends its
        // allowance stops at 32 lines.
        let mut busy = LinkRoute::new(ready(&log), ROOM, "atem-x");
        let mut t = 0;
        for _ in 0..20 {
            assert!(busy.answer_at(&challenge_for(ROOM).1, at(t)).is_some());
            busy.authenticated_flag().store(true, Ordering::SeqCst);
            for _ in 0..20 {
                busy.on_reply_at(&ok("host-2", log.log.head()), at(t + 100));
            }
            busy.check_unanswered_at(at(t + 35_000));
            t += 65_000;
        }
        assert_eq!(busy.socket_lines(), MAX_LINES_PER_SOCKET);
    }

    /// The pace's two times are the link's other timers': 30 s, the
    /// connect loop's retry after a suspension, and 35 s, the Station
    /// calls' retirement window.
    #[test]
    fn the_fresh_challenges_times_are_the_links_other_timers() {
        assert_eq!(FRESH_AFTER, crate::app::suspension::RETRY_AFTER);
        assert_eq!(
            UNANSWERED_AFTER,
            Duration::from_millis(crate::runtime::delegated::sync::SYNC_TIMEOUT_MS)
        );
    }

    /// designs/offline-tasks.md §3.7: what the host's Station link reads
    /// of a link's route ([`LinkRoute::contact`]): whether a Station's
    /// challenge or verdict reached its socket, whether a proof went, and
    /// how many `host_features` announcements were handed to it (each one
    /// [`LinkRoute::announcement`] gave and its client sent,
    /// [`LinkRoute::announced_sent`]); a relay link's through the flags its
    /// client keeps, as a local link's.
    #[test]
    fn a_routes_contact_counts_its_proofs_and_announcements() {
        const NAMES: &[&str] = &["host.native_mail"];
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        // (a sign, proofs, retirements; announcements, and the proofs and
        // retirements at the latest).
        let contact = |station_seen, (proofs, retirements), (announced, at_p, at_r)| RouteContact {
            station_seen,
            proofs,
            retirements,
            announced,
            announced_proof: at_p,
            announced_retirements: at_r,
        };
        let mut relay = LinkRoute::new(ready(&log), ROOM, "atem-x");
        let cell = relay.contact_cell();
        assert_eq!(relay.contact(), RouteContact::default());
        assert!(relay.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        assert_eq!(relay.contact(), contact(true, (1, 1), (0, 0, 0)));
        assert!(relay.contact().retired(), "a proof with no announcement");
        let verdict = relay.on_reply_at(&ok("host-1", head), at(1_000));
        assert!(relay.announcement(verdict.as_ref(), NAMES).is_some());
        // Counted only once handed to the socket (its send succeeded).
        assert_eq!(relay.contact().announced, 0);
        relay.announced_sent();
        assert_eq!(relay.contact(), contact(true, (1, 1), (1, 1, 1)));
        assert!(!relay.contact().retired());
        // Nothing announced: nothing to count.
        assert_eq!(relay.announcement(verdict.as_ref(), &[]), None);
        assert_eq!(relay.announcement(None, NAMES), None);
        assert_eq!(relay.contact().announced, 1);
        let shared = *cell.lock().unwrap();
        assert_eq!(shared, relay.contact(), "the client's cell");
        // A local link's, and a fresh proof's `ok` after Astation
        // authenticated it again on the same socket: the fresh proof
        // retires the announcement until the next is handed over.
        let mut local = LinkRoute::local(ready(&log), ROOM, "atem-x");
        assert_eq!(local.contact(), RouteContact::default());
        // A challenge before Astation authenticated the link: ignored, a
        // sign of a Station and a retirement all the same.
        local.ignore(&challenge_for(ROOM).1);
        assert_eq!(local.contact(), contact(true, (0, 1), (0, 0, 0)));
        local.authenticated();
        assert!(local.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        let verdict = local.on_reply_at(&ok("host-1", head), at(1_000));
        assert!(local.announcement(verdict.as_ref(), NAMES).is_some());
        local.announced_sent();
        assert_eq!(local.contact(), contact(true, (1, 2), (1, 1, 2)));
        local.authenticated();
        assert!(local.answer_at(&challenge_for(ROOM).1, at(2_000)).is_some());
        assert_eq!(local.contact(), contact(true, (2, 3), (1, 1, 2)));
        assert!(local.contact().retired(), "the fresh proof");
        let verdict = local.on_reply_at(&ok("host-1", head), at(3_000));
        assert!(local.announcement(verdict.as_ref(), NAMES).is_some());
        local.announced_sent();
        assert_eq!(local.contact(), contact(true, (2, 3), (2, 2, 3)));
        assert!(!local.contact().retired());
        // F2: a fresh challenge the host doesn't answer (too early: within
        // 30 s of its proof's verdict; of another room) retires the
        // announcement all the same, as the Station does at it.
        assert_eq!(local.answer_at(&challenge_for(ROOM).1, at(4_000)), None);
        assert_eq!(local.contact(), contact(true, (2, 4), (2, 2, 3)));
        assert!(local.contact().retired(), "a challenge too early");
        local.announced_sent();
        assert!(!local.contact().retired());
        assert_eq!(
            local.answer_at(&challenge_for("another-room").1, at(5_000)),
            None
        );
        assert!(local.contact().retired(), "another room's challenge");
        // An open-link suspension notice the App reads (the link stays).
        local.announced_sent();
        assert!(!local.contact().retired());
        local.note_retired();
        assert!(local.contact().retired(), "a suspension notice");
        // A verdict alone is a sign of a Station too, and so is a challenge
        // the strict reader refuses.
        let mut verdict_only = LinkRoute::local(ready(&log), ROOM, "atem-x");
        verdict_only.authenticated();
        assert_eq!(verdict_only.on_reply_at(&ok("host-1", head), at(0)), None);
        assert!(verdict_only.contact().station_seen);
        let mut refused = LinkRoute::local(ready(&log), ROOM, "atem-x");
        refused.authenticated();
        let bad = r#"{"type":"relay","op":"host_challenge","nonce":"not a nonce"}"#;
        assert!(is_host_challenge(bad));
        assert_eq!(refused.answer_at(bad, at(0)), None);
        assert_eq!(refused.contact(), contact(true, (0, 1), (0, 0, 0)));
    }

    /// #120 7428460136: `host_features` listing `host.senders` follows each
    /// `ok` the route counts for its latest proof, with the hook's
    /// `host.senders` on, on relay and local links alike: once per proof (a
    /// fresh proof's `ok` on the same socket again), never for a duplicate,
    /// an earlier proof's `ok`, a refusal or a suspension, never on a
    /// retired socket, and never with nothing to announce (the hook off and
    /// not opted in).
    #[test]
    fn host_features_follow_each_verified_proof_only() {
        use atem_client::host_features::HostFeatures;
        const SENDERS: &[&str] = &["host.senders"];
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let announced = Some(HostFeatures::senders().to_json());
        let parsed = HostFeatures::parse(announced.as_deref().unwrap().as_bytes()).unwrap();
        assert!(parsed.lists_senders(), "the wire form the Station reads");
        let refused = RelayReply::refused(&HostRouteRefusal::StaleLog)
            .to_json()
            .to_string();

        // A relay link: its proof's `ok`, once.
        let mut relay = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert_eq!(relay.announcement(None, SENDERS), None, "no verdict");
        assert!(relay.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        let verdict = relay.on_reply_at(&ok("host-1", head), at(1_000));
        assert!(matches!(verdict, Some(RouteResult::Routed { .. })));
        assert_eq!(relay.announcement(verdict.as_ref(), SENDERS), announced);
        assert_eq!(relay.announcement(verdict.as_ref(), &[]), None, "hook off");
        let duplicate = relay.on_reply_at(&ok("host-1", head), at(2_000));
        assert_eq!(duplicate, None);
        assert_eq!(
            relay.announcement(duplicate.as_ref(), SENDERS),
            None,
            "a duplicate"
        );
        relay.retire();
        assert_eq!(
            relay.announcement(verdict.as_ref(), SENDERS),
            None,
            "retired"
        );

        // A relay link whose proof was refused (Astation authenticated it,
        // so the relay left it open): nothing; its fresh proof's `ok`: sent.
        let mut relay = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert!(relay.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        relay.authenticated_flag().store(true, Ordering::SeqCst);
        let verdict = relay.on_reply_at(&refused, at(1_000));
        assert_eq!(verdict, Some(RouteResult::Refused("stale_log".into())));
        assert_eq!(
            relay.announcement(verdict.as_ref(), SENDERS),
            None,
            "refused"
        );
        assert!(
            relay
                .answer_at(&challenge_for(ROOM).1, at(31_000))
                .is_some()
        );
        let verdict = relay.on_reply_at(&ok("host-1", head), at(32_000));
        assert_eq!(
            relay.announcement(verdict.as_ref(), SENDERS),
            announced,
            "a fresh proof"
        );

        // A local link: an `ok`, a fresh proof suspended, another fresh
        // proof's `ok` on the same socket, and an earlier proof's late `ok`.
        let handle = ready(&log);
        let mut local = LinkRoute::local(handle.clone(), ROOM, "atem-x");
        local.authenticated();
        assert!(local.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        let verdict = local.on_reply_at(&ok("host-1", head), at(1_000));
        assert_eq!(local.announcement(verdict.as_ref(), SENDERS), announced);
        assert!(
            local
                .answer_at(&challenge_for(ROOM).1, at(31_000))
                .is_some()
        );
        let verdict = local.on_reply_at(&suspended(), at(32_000));
        assert_eq!(verdict, Some(RouteResult::Suspended(TEXT.into())));
        assert_eq!(
            local.announcement(verdict.as_ref(), SENDERS),
            None,
            "suspended"
        );
        assert!(
            local
                .answer_at(&challenge_for(ROOM).1, at(62_000))
                .is_some()
        );
        // The list moves on before the next fresh proof.
        local.check_unanswered_at(at(97_000));
        log.add_native("dev-phone", &["control", "view"]);
        set(&handle, ready_with(&log, "route host"));
        let second = log.log.head();
        assert!(
            local
                .answer_at(&challenge_for(ROOM).1, at(127_000))
                .is_some()
        );
        let late = local.on_reply_at(&ok("host-1", head), at(128_000));
        assert_eq!(late, None);
        assert_eq!(
            local.announcement(late.as_ref(), SENDERS),
            None,
            "an earlier proof's"
        );
        let verdict = local.on_reply_at(&ok("host-1", second), at(129_000));
        assert_eq!(
            local.announcement(verdict.as_ref(), SENDERS),
            announced,
            "the same socket again"
        );
    }

    /// designs/offline-tasks.md §2.4, §3.1: one `host_features` carries
    /// every name the runtime announces (`HostFeatures::announced`):
    /// `host.native_mail` alone (`[delegated]` alone), `host.senders` alone
    /// (`-host.native_mail`, debug builds), or both in one message, each a
    /// name the Station's reader takes; on the same rules as before (after
    /// a counted `ok` only, never on a retired socket).
    #[test]
    fn host_features_carry_every_announced_name_in_one_message() {
        use atem_client::host_features::HostFeatures;
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        for names in [
            &["host.native_mail"][..],
            &["host.senders"][..],
            &["host.senders", "host.native_mail"][..],
        ] {
            let mut relay = LinkRoute::new(ready(&log), ROOM, "atem-x");
            assert!(relay.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
            assert_eq!(relay.announcement(None, names), None, "no verdict");
            let verdict = relay.on_reply_at(&ok("host-1", head), at(1_000));
            let sent = relay
                .announcement(verdict.as_ref(), names)
                .expect("announced");
            assert_eq!(sent, HostFeatures::new(names).unwrap().to_json());
            let parsed = HostFeatures::parse(sent.as_bytes()).unwrap();
            assert_eq!(parsed.names(), names);
            assert_eq!(parsed.known(), names, "names this build defines");
            assert_eq!(parsed.lists_senders(), names.contains(&"host.senders"));
            assert_eq!(
                parsed.lists_native_mail(),
                names.contains(&"host.native_mail")
            );
            relay.retire();
            assert_eq!(relay.announcement(verdict.as_ref(), names), None, "retired");
        }
    }

    /// A name the shared builder refuses (one breaking the name rule, a
    /// duplicate) is left out of the announcement with a runtime.log line;
    /// the others still go, `host.senders` included (review of row 4, M2).
    /// Nothing at all only when no name is left.
    #[test]
    fn a_name_the_builder_refuses_is_left_out_not_the_announcement() {
        use atem_client::host_features::HostFeatures;
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let mut relay = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert!(relay.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        let verdict = relay.on_reply_at(&ok("host-1", head), at(1_000));
        let sent = relay.announcement(
            verdict.as_ref(),
            &[
                "host.senders",
                "Not A Name",
                "host.senders",
                "host.native_mail",
            ],
        );
        assert_eq!(
            sent,
            Some(
                HostFeatures::new(&["host.senders", "host.native_mail"])
                    .unwrap()
                    .to_json()
            )
        );
        let left_out: Vec<_> = relay
            .written
            .iter()
            .filter(|line| line.starts_with("host_features: "))
            .cloned()
            .collect();
        assert_eq!(
            left_out,
            [
                "host_features: \"Not A Name\" left out (the announcement's builder refuses it)",
                "host_features: \"host.senders\" left out (the announcement's builder refuses it)",
            ]
        );
        assert_eq!(relay.announcement(verdict.as_ref(), &["Not A Name"]), None);
    }
}
