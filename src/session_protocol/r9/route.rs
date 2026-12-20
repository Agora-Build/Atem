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
//! Each `ok` that counts for the link's latest proof is followed on the
//! same socket, with `host.senders` or `host.native_mail`
//! on (the opt-ins, or the debug hook), by one `host_features` listing each
//! that runs ([`LinkRoute::announcement`]; agreed with Astation, #120
//! 7428460136, and designs/offline-tasks.md §2.4): the Station takes it
//! only on a connection whose latest proof verified, and a new proof, a
//! refusal, a suspension or a disconnect retires it there.
use super::HostKey;
use atem_client::encoding::Hash32;
use atem_client::host_route::{
    HostChallenge, HostRouteBody, RelayReply, host_route_message, sign_host_route,
};
use atem_client::membership::Head;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// runtime.log lines about challenges on one link at most per proof (its
/// first, then each fresh one on its connection), so a long-lived link
/// keeps logging its answers and verdicts ...
const MAX_LINES_PER_LINK: u32 = 8;
/// ... under this cap for the whole socket.
const MAX_LINES_PER_SOCKET: u32 = 32;
/// A link answers a fresh challenge this long after the verdict on its
/// previous proof, on the monotonic clock (the connect loop's retry after a
/// suspension, `app::suspension::RETRY_AFTER`; agreed with Astation, #120
/// 7273981239), or after that proof counted as unanswered
/// ([`UNANSWERED_AFTER`]).
const FRESH_AFTER: Duration = Duration::from_secs(30);
/// A link's proof with no verdict this long after it was answered counts as
/// unanswered (the Station calls' retirement window,
/// `delegated::sync::SYNC_TIMEOUT_MS`): a fresh challenge is answered
/// [`FRESH_AFTER`] after this mark. Its verdict still counts if it comes
/// (ruling R72: the Station never sends an earlier attempt's verdict once
/// it challenged again), so the mark only enables the fresh challenge
/// (agreed with Astation, #120 7273981239: the Station challenges a relay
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

/// A link's proof: when it was answered, and its end, once it has one.
#[derive(Debug, Clone, Copy)]
struct Proof {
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
/// tasks.md §3.7): how many proofs went on the socket, how many retirements of its
/// announcement the host read (each Station challenge, answered or not),
/// how many
/// `host_features` announcements were handed to it, and the proofs and
/// retirements counted when the latest was (a `heads` tells whether a
/// native mailbox is announced only after an announcement newer than every
/// proof and retirement on the socket: host-work-v1 §11.5 rule 6). Kept in
/// one cell ([`ContactCell`]), so a reader never sees a count without the
/// others, and each count in the order the host read what moved it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteContact {
    /// Proofs sent on the socket.
    pub proofs: u64,
    /// Retirements of the socket's announcement the host read: each
    /// Station challenge (a fresh one retires it, answered or not: too
    /// early, ignored, another room's).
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

/// A link's [`RouteContact`], shared between its route (in the relay link's
/// reader) and its client.
pub type ContactCell = Arc<Mutex<RouteContact>>;

/// The announcement [`LinkRoute::announcement`] gave was handed to the
/// socket whose route keeps `cell` (its send succeeded): counted
/// ([`RouteContact::announce`]).
pub fn announced_on(cell: &ContactCell) {
    cell.lock().unwrap_or_else(|e| e.into_inner()).announce();
}

/// One link's challenge state: the room and `atem_id` it was opened with,
/// its latest proof and what became of it, whether Astation authenticated
/// it, the route identity its socket is bound to, the lines written.
pub struct LinkRoute {
    handle: RouteHandle,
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
    /// first proof.
    bound: Option<RouteWho>,
    /// This host's identity changed on the link's socket: nothing more is
    /// answered on it (set by the link's client, from the bridge's identity
    /// rules, or here, at a challenge under another identity).
    retired: Arc<AtomicBool>,
    /// The runtime.log lines of the previous proof (its answer, its
    /// outcome and the challenges left unanswered after it), and of the
    /// latest, on the link's connection: a fresh proof's that repeat the
    /// previous one's aren't
    /// written again, nor a challenge's that either holds, so a Station
    /// retrying at its pace while it refuses, while its verdicts are lost,
    /// while the device list can't serve, or too early, never spends the
    /// link's lines. A challenge's line is kept once (bounded by the
    /// distinct lines).
    lines_before: Vec<String>,
    lines_now: Vec<String>,
    lines: u32,
    /// Lines on the whole socket (each fresh proof's allowance renews under
    /// [`MAX_LINES_PER_SOCKET`]).
    socket_lines: u32,
    /// The lines written, as written (tests).
    #[cfg(test)]
    written: Vec<String>,
}

impl LinkRoute {
    pub fn new(handle: RouteHandle, room: &str, atem_id: &str) -> Self {
        LinkRoute {
            handle,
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
            lines: 0,
            socket_lines: 0,
            #[cfg(test)]
            written: Vec::new(),
        }
    }

    /// This host's identity changed on the link's socket (the bridge's
    /// identity rules, host-work-v1 §11.4): nothing more is answered on it,
    /// whatever its authentication.
    pub fn retire(&mut self) {
        self.retired.store(true, Ordering::SeqCst);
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

    /// A Station's challenge reached the socket, whatever becomes of it (one
    /// the strict reader refuses, too early, of another room or identity
    /// included): a retirement of the socket's announcement (a fresh
    /// challenge retires it, host-work-v1 §11.5 rule 6; designs/offline-
    /// tasks.md §3.7).
    fn read_challenge(&self) {
        self.contact
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retirements += 1;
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
    /// it went, counts as unanswered now (one runtime.log line). The link's
    /// reader calls it at [`LinkRoute::unanswered_at`]; it touches no link,
    /// and a challenge or a verdict finds the same mark without it.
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
        let proof = self.proof?;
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
    /// that it went unanswered): not written when the previous proof on the
    /// connection wrote the same, so a retry that changes nothing writes
    /// nothing.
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
    /// proof's own lines are, and not written when the previous proof's on
    /// the connection hold it: a Station that keeps asking while nothing
    /// changes, or early in every proof cycle, writes it once.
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

    /// The `host_route` answer to `text` (a `{"type":"relay","op":
    /// "host_challenge",…}` message), or `None` (logged).
    pub fn answer(&mut self, text: &str) -> Option<String> {
        self.answer_at(text, Instant::now())
    }

    /// [`LinkRoute::answer`] at `now`: the route's times are the link
    /// reader's (when it read the challenge or the verdict).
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
        match sign_host_route(&key.keys, &key.id, &body) {
            Ok(proof) => {
                // The link's reader hands it to its writer at once, as it
                // read the challenge. The lines so far are the previous
                // proof's (none for a link's first). A fresh proof gets an
                // allowance of its own, under the socket's cap.
                if self.proof.is_some() {
                    self.lines = 0;
                }
                self.lines_before = std::mem::take(&mut self.lines_now);
                self.proof = Some(Proof {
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
    /// never once retired; only while the link isn't routed, its first only
    /// before Astation authenticated it (as when a relay link answered one
    /// challenge only).
    /// A fresh one only from [`FRESH_AFTER`] after the end of the previous
    /// proof (its verdict, or the mark where it counted as unanswered).
    /// Otherwise logged (one too early: once while it repeats,
    /// [`LinkRoute::challenge_line`]), never queued.
    fn may_answer(&mut self, now: Instant) -> bool {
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
        self.unanswered(now);
        let Some(proof) = self.proof else {
            return true;
        };
        let whose = "this link's";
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

    /// The link's live proof, with no verdict [`UNANSWERED_AFTER`] after it
    /// went, counts as unanswered from that mark (logged once). Nothing on a
    /// retired link, which answers no fresh challenge.
    fn unanswered(&mut self, now: Instant) {
        let Some(proof) = self.proof else {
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

    /// Whether `state` is the route identity the link's socket is bound to
    /// (binding it when it isn't bound yet: at the socket's first proof,
    /// while the device list can serve); another one retires the link
    /// (logged once).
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
    /// for a proof that has its verdict, naming another host, or a head
    /// this host doesn't hold.
    pub fn on_reply(&mut self, text: &str) -> Option<RouteResult> {
        self.on_reply_at(text, Instant::now())
    }

    /// [`LinkRoute::on_reply`] at `now`, when the link's reader read it.
    pub fn on_reply_at(&mut self, text: &str, now: Instant) -> Option<RouteResult> {
        let parsed = RelayReply::parse(text.as_bytes())?;
        let reply = match parsed {
            Ok(reply) => reply,
            Err(refusal) => {
                self.log_reply(&format!("ignored: {refusal}"));
                return None;
            }
        };
        // A verdict counts only for the link's latest proof, once, whenever
        // it comes (ruling R72): the Station never sends an earlier
        // attempt's verdict once it issued the next challenge (#120
        // 7273981239), so the 35 s mark only lets a fresh challenge be
        // answered.
        let what = match &reply {
            RelayReply::Ok { .. } => "ok",
            RelayReply::Refused { .. } | RelayReply::Suspended { .. } => "refused",
        };
        self.unanswered(now);
        match self.proof.map(|p| p.end) {
            None => {
                self.log_reply(&format!("{what} ignored: no proof was sent on this link"));
                return None;
            }
            Some(Some(ProofEnd::Verdict(_))) => {
                self.log_reply(&format!("{what} ignored: this proof already has a verdict"));
                return None;
            }
            Some(None) | Some(Some(ProofEnd::Unanswered(_))) => {}
        }
        let (host_id, head) = match reply {
            RelayReply::Refused { code } => {
                self.judged(now);
                self.proof_line(format!("host_route refused: {code}"));
                return Some(RouteResult::Refused(code));
            }
            // The Station's own refusal: the text goes to `atem status`
            // and the App's hourly line, never this one.
            RelayReply::Suspended { text } => {
                self.judged(now);
                self.proof_line("host_route refused: service_suspended".to_owned());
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
        self.judged(now);
        self.routed_ok.store(true, Ordering::SeqCst);
        self.proof_line(format!("host_route ok at head {}", head.seq));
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
    /// 7207832274, agreed with Astation, #120 7212501350 and 7213560895): a
    /// Station's
    /// `service_suspended` refusal is this link's verdict as any refusal
    /// is (only after its own proof, once), with its text; a malformed one
    /// (no text, a blank text, a verifier code with a text) is no verdict,
    /// as any reply the shared reader refuses: ignored with a line, no
    /// trust change.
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

    /// The line a proof gone unanswered writes.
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
    /// 30 s after that verdict.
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
    /// latest proof or its previous one on its connection isn't written
    /// again. So a Station that keeps asking while the device list can't
    /// serve, or a run of early challenges, leaves the lines for what
    /// changes: the proof gone unanswered and the recovery's `ok`.
    #[test]
    fn a_retry_loop_of_unanswered_or_early_challenges_leaves_the_lines_for_the_recovery() {
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        let handle = ready(&log);
        let mut link = LinkRoute::new(handle.clone(), ROOM, "atem-x");
        assert!(link.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        // Astation authenticated the link: the relay leaves it open.
        link.authenticated_flag().store(true, Ordering::SeqCst);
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
                "host_route refused: service_suspended".to_owned(),
                "host_challenge not answered: device list held".to_owned(),
                "host_challenge ignored: this link's proof has no verdict yet".to_owned(),
                UNANSWERED.to_owned(),
                "host_challenge ignored: within 30 s of this link's proof counting as unanswered"
                    .to_owned(),
                format!("host_route ok at head {}", head.seq),
            ]
        );
    }

    /// A challenge's line is carried from proof to proof as a proof's own
    /// lines are: a peer that asks early in every proof cycle (an answer,
    /// an early challenge, the 35 s mark, a fresh proof 65 s on) writes
    /// that line once, however many cycles, so the recovery's `ok` is still
    /// written after them.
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

    /// A relay link's line allowance renews at each fresh proof, under the
    /// socket's cap: a long-lived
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
    /// of a link's route ([`LinkRoute::contact`]): the proofs and the
    /// challenges that went on its socket, and how many `host_features`
    /// announcements were handed to it (each one
    /// [`LinkRoute::announcement`] gave and its client sent,
    /// [`LinkRoute::announced_sent`]), through the cell its client keeps.
    #[test]
    fn a_routes_contact_counts_its_proofs_and_announcements() {
        const NAMES: &[&str] = &["host.native_mail"];
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let head = log.log.head();
        let t0 = Instant::now();
        let at = |ms| after(t0, ms);
        // (proofs, retirements; announcements, and the proofs and
        // retirements at the latest).
        let contact = |(proofs, retirements), (announced, at_p, at_r)| RouteContact {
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
        assert_eq!(relay.contact(), contact((1, 1), (0, 0, 0)));
        assert!(relay.contact().retired(), "a proof with no announcement");
        let verdict = relay.on_reply_at(&ok("host-1", head), at(1_000));
        assert!(relay.announcement(verdict.as_ref(), NAMES).is_some());
        // Counted only once handed to the socket (its send succeeded).
        assert_eq!(relay.contact().announced, 0);
        relay.announced_sent();
        assert_eq!(relay.contact(), contact((1, 1), (1, 1, 1)));
        assert!(!relay.contact().retired());
        // Nothing announced: nothing to count.
        assert_eq!(relay.announcement(verdict.as_ref(), &[]), None);
        assert_eq!(relay.announcement(None, NAMES), None);
        assert_eq!(relay.contact().announced, 1);
        let shared = *cell.lock().unwrap();
        assert_eq!(shared, relay.contact(), "the client's cell");
        // A fresh proof's `ok` on the same socket (Astation authenticated
        // the link, so the relay left it open after its first proof's
        // refusal): the announcement follows it.
        let refused_reply = RelayReply::refused(&HostRouteRefusal::StaleLog)
            .to_json()
            .to_string();
        let mut fresh = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert!(fresh.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        fresh.authenticated_flag().store(true, Ordering::SeqCst);
        let verdict = fresh.on_reply_at(&refused_reply, at(1_000));
        assert_eq!(fresh.announcement(verdict.as_ref(), NAMES), None);
        assert_eq!(fresh.contact(), contact((1, 1), (0, 0, 0)));
        assert!(
            fresh
                .answer_at(&challenge_for(ROOM).1, at(31_000))
                .is_some()
        );
        assert_eq!(fresh.contact(), contact((2, 2), (0, 0, 0)));
        let verdict = fresh.on_reply_at(&ok("host-1", head), at(32_000));
        assert!(fresh.announcement(verdict.as_ref(), NAMES).is_some());
        fresh.announced_sent();
        assert_eq!(fresh.contact(), contact((2, 2), (1, 2, 2)));
        assert!(!fresh.contact().retired());
        // F2: a fresh challenge the host doesn't answer (the link routed
        // now; of another room) retires the announcement all the same, as
        // the Station does at it.
        assert_eq!(fresh.answer_at(&challenge_for(ROOM).1, at(33_000)), None);
        assert_eq!(fresh.contact(), contact((2, 3), (1, 2, 2)));
        assert!(fresh.contact().retired(), "a challenge it doesn't answer");
        fresh.announced_sent();
        assert!(!fresh.contact().retired());
        assert_eq!(
            fresh.answer_at(&challenge_for("another-room").1, at(34_000)),
            None
        );
        assert!(fresh.contact().retired(), "another room's challenge");
        // A verdict alone moves nothing; a challenge the strict reader
        // refuses retires the announcement all the same.
        let mut verdict_only = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert_eq!(verdict_only.on_reply_at(&ok("host-1", head), at(0)), None);
        assert_eq!(verdict_only.contact(), RouteContact::default());
        let mut refused = LinkRoute::new(ready(&log), ROOM, "atem-x");
        let bad = r#"{"type":"relay","op":"host_challenge","nonce":"not a nonce"}"#;
        assert!(is_host_challenge(bad));
        assert_eq!(refused.answer_at(bad, at(0)), None);
        assert_eq!(refused.contact(), contact((0, 1), (0, 0, 0)));
    }

    /// #120 7428460136: `host_features` listing `host.senders` follows each
    /// `ok` the route counts for its latest proof, with the hook's
    /// `host.senders` on: once per proof (a fresh proof's `ok` on the same
    /// socket again), never for a duplicate, a refusal or a suspension,
    /// never on a retired socket, and never with nothing to announce (the
    /// hook off and not opted in).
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

        // A suspended proof: nothing.
        let mut relay = LinkRoute::new(ready(&log), ROOM, "atem-x");
        assert!(relay.answer_at(&challenge_for(ROOM).1, at(0)).is_some());
        relay.authenticated_flag().store(true, Ordering::SeqCst);
        let verdict = relay.on_reply_at(&suspended(), at(1_000));
        assert_eq!(verdict, Some(RouteResult::Suspended(TEXT.into())));
        assert_eq!(
            relay.announcement(verdict.as_ref(), SENDERS),
            None,
            "suspended"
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
