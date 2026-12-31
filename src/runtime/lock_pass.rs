//! The host's lock state in the bridge (designs/credentials.md "Lock
//! states", "Unlock", "A removed host"; session-v1 R9.17). Each pass, on a
//! host with a pinned list: `host.creds`' requests answered, or handed to
//! [`Holder`] or to the runtime's unlock; the Station's newest lock
//! statement asked for when Atem's link to it came up, and again until it
//! answered (after the pause of the other reads there), and when a grant
//! waits for it; the groups the host left, and what it stores and may not
//! hold any more (`memory::may_hold`); the sessions that ended; the holder's
//! turn; and what that changed: the unlocks that end, the unlock the host
//! opens by itself ("Automatic unlock"), the key proxies that drop what they
//! hold, the state the r9 host gives its native members. The access requests'
//! pass goes with it (`cred_requests.rs`).
use super::*;
use crate::runtime::cred_launch;
use crate::runtime::custody::carrier::pending_bytes;
use crate::runtime::custody::jobs::AgentSource;
use crate::runtime::custody::unlock::session_of;
use crate::runtime::delegated::fetch::REFUSAL_BACKOFF_MS;
use crate::runtime::lock_state::{Answer, Caller, Facts, Holder, LOOK_EVERY};
use crate::runtime::protocol::LockedStatus;
use atem_client::account_key::SignedStatement;
use atem_client::credentials::CredRequest;
use atem_client::custody::unlock::AskedBy;
use atem_client::membership::{Head, Membership};
use atem_client::session::agent_options::Refusal;
use atem_client::session::creds::{CredsError, CredsRequest, HostLockResult, LockState};
use std::sync::mpsc;
use std::thread::JoinHandle;

/// Why an unlock ended without a grant, as its command says it.
const HOST_LOCKED: &str = "this host was locked";
const SESSION_ENDED: &str = "the session it was for ended";
const AUTO_OFF: &str = "automatic unlock is off for this host";

/// What the bridge reads of this host's credentials at the Station.
/// Blocking.
pub trait CredReads: Send + Sync {
    /// The newest lock statement for this host.
    fn newest_lock(&self) -> Result<Option<SignedStatement>, String>;

    /// The list of names and the credential of `request`, approved just now,
    /// read again; a failure's code.
    fn read_again(&self, request: &CredRequest) -> Result<(), String>;
}

/// The host's Station.
#[cfg_attr(test, allow(dead_code))]
pub struct StationReads;

impl CredReads for StationReads {
    fn newest_lock(&self) -> Result<Option<SignedStatement>, String> {
        crate::creds::cmd::newest_lock().map_err(|failure| crate::creds::cmd::message(&failure))
    }

    fn read_again(&self, request: &CredRequest) -> Result<(), String> {
        crate::creds::cmd::read_again(request).map_err(|failure| failure.code)
    }
}

/// No Station (unit tests that give none).
#[cfg(test)]
pub struct NoReads;

#[cfg(test)]
impl CredReads for NoReads {
    fn newest_lock(&self) -> Result<Option<SignedStatement>, String> {
        Ok(None)
    }

    fn read_again(&self, _: &CredRequest) -> Result<(), String> {
        Ok(())
    }
}

/// What the bridge keeps for the lock state (see the module docs).
pub struct Locks {
    pub(super) holder: Holder,
    pub(super) station: Arc<dyn CredReads>,
    /// The Station link the statement was last asked on.
    link: Option<(u64, u64)>,
    /// When it is to be asked: at once, or again after it failed.
    pub(super) ask: Option<Instant>,
    /// Why it failed the last time, as runtime.log has it.
    failed: Option<String>,
    asking: Option<mpsc::Receiver<Result<Option<SignedStatement>, String>>>,
    /// Station refuses this host's route now.
    refused: bool,
    /// This host's groups at the head they were last read at; none since
    /// the runtime started.
    groups: Option<(Head, BTreeSet<String>)>,
    /// The stored memory and skills are to be compared with the list
    /// (`memory::may_hold`): the head changed since, or it failed.
    compare: bool,
    /// The comparison under way, which ends with why it failed.
    comparing: Option<JoinHandle<Option<String>>>,
    /// Why it failed the last time, as runtime.log has it.
    pub(super) compare_failed: Option<String>,
    paths: Option<crate::paths::CredPaths>,
    /// The sessions that ran at the last pass.
    ran: BTreeSet<SessionId>,
    /// `unlock_begin`s waiting for the unlock's request: the attachment and
    /// the `id` of each.
    begins: Vec<(String, String)>,
    /// The runtime opens an unlock of the whole host: a person's, once one
    /// of them came, or the host's own.
    wanted: Option<AskedBy>,
    /// The host's own unlock is due: the host started, or a custodian came,
    /// and none was opened since. It stays due until it can be opened.
    due: bool,
    /// The owner denied an unlock of the whole host since the host started:
    /// it asks for none by itself.
    denied: bool,
    /// Local clients whose statement was judged.
    heeded: Vec<(u64, Result<(), String>)>,
}

impl Locks {
    pub fn new(
        agent: Arc<dyn AgentSource>,
        station: Arc<dyn CredReads>,
        paths: Option<crate::paths::CredPaths>,
    ) -> Locks {
        Locks {
            holder: Holder::new(agent, paths.clone(), host_now().wall_ms),
            station,
            link: None,
            ask: None,
            failed: None,
            asking: None,
            refused: false,
            groups: None,
            compare: false,
            comparing: None,
            compare_failed: None,
            paths,
            ran: BTreeSet::new(),
            begins: Vec::new(),
            wanted: None,
            due: false,
            denied: false,
            heeded: Vec::new(),
        }
    }

    /// Whether `list` no longer has this host in a group it was in: the
    /// credential keys opened here go. So does it at the first look since
    /// the runtime started, which may have stopped between the two: `None`.
    pub(super) fn left_group(&mut self, list: &Membership, host_id: &str) -> Option<bool> {
        let head = list.head();
        if self.groups.as_ref().is_some_and(|(at, _)| *at == head) {
            return Some(false);
        }
        let now: BTreeSet<String> = list
            .host_groups(host_id)
            .into_iter()
            .map(|group| group.id.clone())
            .collect();
        let before = self.groups.replace((head, now.clone()));
        self.compare = true;
        before.map(|(_, before)| !before.is_subset(&now))
    }

    /// Compares what is stored with the list when it is to be, off the pass:
    /// one at a time, and one that failed again a second later.
    fn compare(&mut self) {
        if let Some(run) = self.comparing.take_if(|run| run.is_finished()) {
            let failed = run.join().unwrap_or_else(|_| Some("it ended early".into()));
            self.compare |= failed.is_some();
            if let Some(why) = failed.as_ref().filter(|_| failed != self.compare_failed) {
                eprintln!("atem runtime: memory: what this host may not hold stays for now: {why}");
            }
            self.compare_failed = failed;
        }
        if self.compare
            && self.comparing.is_none()
            && let Some(paths) = self.paths.clone()
        {
            self.compare = false;
            self.comparing = Some(std::thread::spawn(move || {
                let error = crate::memory::may_hold::settle(&paths).err()?;
                std::thread::sleep(LOOK_EVERY);
                Some(format!("{error:#}"))
            }));
        }
    }

    /// Whether the Station's newest statement was read on the link that is up
    /// now. A read that failed is asked again, so this comes with one that
    /// succeeds.
    fn newest_read(&self) -> bool {
        self.link.is_some() && self.ask.is_none() && self.asking.is_none()
    }

    /// The Station's statement is being read, or is to be read now.
    fn reading(&self) -> bool {
        self.asking.is_some() || self.ask.is_some_and(|at| at <= Instant::now())
    }

    /// The Station's statement, when it was asked for and has come.
    fn asked(&mut self) -> Option<SignedStatement> {
        if let Some(asking) = &self.asking {
            let came = match asking.try_recv() {
                Err(mpsc::TryRecvError::Empty) => return None,
                Err(mpsc::TryRecvError::Disconnected) => Err("the request ended early".into()),
                Ok(came) => came,
            };
            self.asking = None;
            match came {
                Ok(signed) => {
                    self.failed = None;
                    return signed;
                }
                Err(why) => {
                    // A link that comes up asks by itself.
                    let again = Instant::now() + Duration::from_millis(REFUSAL_BACKOFF_MS);
                    self.ask = self.ask.or(self.link.is_some().then_some(again));
                    if self.failed.as_ref() != Some(&why) {
                        eprintln!("atem runtime: lock state: the Station's lock statement: {why}");
                        self.failed = Some(why);
                    }
                }
            }
        }
        if self.ask.is_some_and(|at| at <= Instant::now()) {
            self.ask = None;
            let (tx, rx) = mpsc::channel();
            let station = self.station.clone();
            self.asking = Some(rx);
            std::thread::spawn(move || {
                let _ = tx.send(station.newest_lock());
            });
        }
        None
    }
}

impl HostBridge {
    /// The lock state's pass (the module docs). `refused`: Station refuses
    /// this host's route, `unknown_host`.
    pub(in crate::runtime::host_bridge) fn lock_pass(&mut self, refused: bool, cx: &mut Cx) {
        let host = host_now();
        let Some(membership) = self.membership.as_ref().filter(|_| self.custody_list()) else {
            self.locks.begins.clear();
            // No list, and not one that is there and doesn't open.
            if self.membership_error.is_none() {
                self.cred_requests_forgotten();
            }
            return self.give_cred(cx);
        };
        let list = membership.membership();
        let host_id = self.host.context().atem_device_id.clone();
        let runs = |sid: &str| runs(cx.sessions, sid);
        let removed = membership.removed(&host);
        let own_removal = removed.is_some_and(|removed| removed.seq.is_some());
        let waits = membership.recovery_wait(&host).is_some();

        // Station refuses this host, and its list doesn't say why.
        if refused && !self.locks.refused && removed.is_none() && !waits {
            self.locks.holder.refused();
        }
        self.locks.refused = refused;

        let left = self.locks.left_group(list, &host_id);
        let running: BTreeSet<SessionId> = cx
            .sessions
            .iter()
            .filter(|(_, session)| session.is_live())
            .map(|(sid, _)| sid.clone())
            .collect();
        // What a session opened, a row kept to it among that, goes with it.
        let ended = !self.locks.ran.is_subset(&running);
        self.locks.ran = running;
        if left != Some(false) || ended {
            self.locks.holder.forget();
        }
        // While a pairing waits for the account's recovery the list doesn't
        // say what this host may hold: compared once it does. What a removed
        // host deletes is the holder's to begin.
        if !waits && !own_removal {
            self.locks.compare();
        }

        let link = self.station.as_ref().and_then(|station| {
            let link = station.link()?;
            Some((link.link_gen, link.socket))
        });
        if link != self.locks.link {
            self.locks.link = link;
            self.locks.ask = link.is_some().then(Instant::now);
        }
        // A grant waits for the statement that clears a manager's lock: it
        // may be there.
        if self.unlock.unlocks.take_lock_due() {
            self.locks.ask = Some(Instant::now());
        }
        if let Some(signed) = self.locks.asked() {
            self.locks.holder.statement(signed, None);
        }

        let mut replies = Vec::new();
        let mut of_requests = Vec::new();
        for call in self.r9.take_creds_calls() {
            match call.request {
                CredsRequest::Requests { .. } | CredsRequest::Answer { .. } => {
                    of_requests.push((call.attachment, call.request));
                }
                CredsRequest::HostLock { id, lock } => {
                    let from = Caller::Channel {
                        attachment: call.attachment,
                        re: id,
                    };
                    self.locks.holder.statement(lock, Some(from));
                }
                CredsRequest::UnlockBegin { id } if self.locks.holder.unlocked() => {
                    let refused = CredsError::StaleTarget("this host is unlocked");
                    replies.push((call.attachment, refused.to_error(Some(&id)).to_bytes()));
                }
                CredsRequest::UnlockBegin { id } => {
                    self.locks.begins.push((call.attachment, id));
                    self.locks.wanted = Some(AskedBy::Person);
                }
            }
        }

        let passed = self.locks.holder.pass(&Facts {
            list,
            host_id: &host_id,
            removed: own_removal,
            runs: &runs,
            now: host.wall_ms,
            at: Instant::now(),
        });
        for (caller, answer) in passed.answers {
            match caller {
                Caller::Channel { attachment, re } => {
                    replies.push((attachment, lock_answer(&re, answer)));
                }
                Caller::Client(client) => self.locks.heeded.push((
                    client,
                    match answer {
                        Answer::Counter(_) => Ok(()),
                        Answer::Refused(why) => Err(why),
                        Answer::NotKept => Err(NOT_KEPT.into()),
                    },
                )),
            }
        }
        // Automatic unlock: due at the host's start, and again when a
        // custodian comes, which may not have seen the one that ended. It
        // opens once the host has the newest lock statement: before Atem's
        // link is up no custodian could be told of it, and a manager may have
        // switched it off while the host was away.
        self.locks.denied &= !passed.started;
        self.locks.due |= passed.started | self.r9.take_custodian_came();
        if self.locks.due
            && !self.locks.denied
            && self.locks.newest_read()
            && self.locks.holder.may_ask()
        {
            self.locks.due = false;
            self.locks.wanted.get_or_insert(AskedBy::Auto);
        }
        let unlocks = &self.unlock.unlocks;
        if passed.ends_unlocks {
            unlocks.withdraw(|_| true, HOST_LOCKED);
        }
        if !self.locks.holder.auto() {
            unlocks.withdraw(|by| *by == AskedBy::Auto, AUTO_OFF);
        }
        unlocks.withdraw(
            |by| session_of(by).is_some_and(|sid| !runs(sid)),
            SESSION_ENDED,
        );
        // After the unlocks that end: a grant that waited for the Station's
        // statement goes on, once that is judged or the lock is cleared.
        let holder = &self.locks.holder;
        if holder.judged() && !(self.locks.reading() && holder.locked_by_manager()) {
            unlocks.lock_read();
        }
        if !self.locks.begins.is_empty()
            && let Some(asked) = unlocks.open_for_host(host.wall_ms)
        {
            for (attachment, re) in std::mem::take(&mut self.locks.begins) {
                let pending = pending_bytes(&re, asked.clone());
                replies.extend(pending.map(|bytes| (attachment, bytes)));
            }
        }
        // The state before the answers: who locked the host reads that it is
        // locked no later than that the statement was applied.
        self.give_cred(cx);
        if removed.is_some() {
            self.cred_requests_forgotten();
        }
        replies.extend(self.cred_requests_pass(of_requests, cx));
        for (attachment, bytes) in replies {
            self.r9.creds_reply(&attachment, &bytes, host.mono_ms);
        }
        if passed.shut {
            let told = cred_launch::drop_all(cx.sessions, Refusal::CredLocked);
            if told > 0 {
                eprintln!("atem runtime: {}", cred_launch::dropped(told));
            }
        } else if left == Some(true) {
            cred_launch::drop_all(cx.sessions, Refusal::CredUnavailable);
        }
    }

    /// The lock state as it is held now, to the r9 host: in the welcomes of
    /// this pass too. None without a pinned list.
    pub(in crate::runtime::host_bridge) fn give_cred(&mut self, cx: &Cx) {
        let cred = self
            .custody_list()
            .then(|| self.locks.holder.cred(&|sid| runs(cx.sessions, sid)));
        self.r9.set_cred(cred, host_now().mono_ms);
    }

    /// `atem cred lock` locked the keys: no unlock that was open goes on.
    pub fn locked_by_command(&mut self) {
        self.unlock.unlocks.withdraw(|_| true, HOST_LOCKED);
        self.locks.holder.look_now();
    }

    /// Client `client`'s read brought this host's newest lock statement: it
    /// is told once it was judged ([`HostBridge::take_heeded`]).
    pub fn lock_statement(&mut self, signed: SignedStatement, client: u64) -> Result<(), String> {
        if !self.custody_list() {
            return Err("this host has no device list".into());
        }
        let from = Some(Caller::Client(client));
        self.locks.holder.statement(signed, from);
        Ok(())
    }

    /// The clients whose lock statement was judged, and why one wasn't
    /// applied.
    pub fn take_heeded(&mut self) -> Vec<(u64, Result<(), String>)> {
        std::mem::take(&mut self.locks.heeded)
    }

    /// Who asked for an unlock of the whole host since the last call: a
    /// person in a custodian's app (`unlock_begin`), or this host by itself.
    pub fn take_unlock_wanted(&mut self) -> Option<AskedBy> {
        self.locks.wanted.take()
    }

    /// The host's own unlock didn't open, or ended for a pairing: it is due
    /// still.
    pub fn unlock_due(&mut self) {
        self.locks.due = true;
    }

    /// The owner denied an unlock of the whole host: the host asks for none
    /// by itself until it starts again.
    pub fn unlock_denied(&mut self) {
        self.locks.denied = true;
    }

    /// The whole host's unlock ended, or couldn't start: an `unlock_begin`
    /// still waiting for its request gets none.
    pub fn no_unlock(&mut self) {
        let mono = host_now().mono_ms;
        for (attachment, re) in std::mem::take(&mut self.locks.begins) {
            let refused = CredsError::StaleTarget("this host can't ask for an unlock now");
            let bytes = refused.to_error(Some(&re)).to_bytes();
            self.r9.creds_reply(&attachment, &bytes, mono);
        }
    }

    /// Since when and why the keys are locked, while they are and a list is
    /// pinned (`atem status`).
    pub fn locked_status(&self) -> Option<LockedStatus> {
        if !self.custody_list() {
            return None;
        }
        let cred = self.locks.holder.cred(&|_| false);
        (cred.state == LockState::Locked).then(|| LockedStatus {
            since: cred.since,
            cause: cred.cause.as_str().into(),
            by: cred.by,
        })
    }
}

/// Whether session `sid` runs.
pub(super) fn runs(sessions: &BTreeMap<SessionId, BrokerSession>, sid: &str) -> bool {
    SessionId::parse(sid)
        .and_then(|id| sessions.get(&id))
        .is_some_and(BrokerSession::is_live)
}

const NOT_KEPT: &str = "the lock statement couldn't be kept on this host";

/// `host_lock`'s answer.
fn lock_answer(re: &str, answer: Answer) -> Vec<u8> {
    let refused = |why: &str| {
        CredsError::InvalidRequest(why.to_string())
            .to_error(Some(re))
            .to_bytes()
    };
    match answer {
        Answer::Counter(counter) => {
            // A JSON integer carries at most 2^53-1 of the counter.
            let counter = counter.min(atem_client::canonical::MAX_SAFE_INTEGER);
            match HostLockResult::new(re, counter) {
                Ok(result) => result.to_json().to_string().into_bytes(),
                Err(why) => refused(why),
            }
        }
        Answer::Refused(why) => refused(&why),
        Answer::NotKept => {
            use atem_client::session::r9::{SessionError, code};
            SessionError {
                re: Some(re.to_owned()),
                detail: Some(NOT_KEPT.into()),
                ..SessionError::new(code::BUSY)
            }
            .to_bytes()
        }
    }
}
