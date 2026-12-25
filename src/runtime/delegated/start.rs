//! The start check (design I.4.3; host-work-v1 §11.6 "The start check";
//! session-v1 R9.14 item 3): whether a task may start, against what the
//! host has committed.
//!
//! - **The view** ([`StartView`]) holds what the check reads: the device list's
//!   state (frozen, held, faulted, deferred, its head and members), the
//!   senders' standings (revoked, held, coverage), the
//!   `runtime.toml` that loaded, the gates and the host's own device-list fetch
//!   (their device-list part, [`StartView::fetched`]), the journal's halt, the
//!   revoked browser grants and the delegated clock's last reading. It sits
//!   behind `Arc<Mutex<_>>`, and what it shows is updated at the moment it
//!   commits (step 4's Decision 16): the device list tells it at each change,
//!   before any fence the change brings reaches the session host
//!   (`MembershipHost::set_publisher`), `runtime.toml` when it loads, the gates
//!   and the revoked grants after each r9 call, the fetch after each of the
//!   Station's messages. So the check, asked inside the session host's
//!   `accepted` → `executing` step, sees a freeze committed earlier in the same
//!   call chain.
//! - **The check** ([`may_start`]) is conditions 2, 2a, 3 and 5, and the
//!   deadline on the delegated clock. It answers the event that stops the
//!   task, if any ([`Event`]), whose state the task takes
//!   ([`Event::outcome`]).
//! - **A launch** ([`launch_check`]) of a delegated sender is checked the
//!   same way at the spawn boundary, before its worker is spawned
//!   ("Launches"): conditions 2, 2a, 3 with `launch`, 4 (the profile it was
//!   approved under) and 5, and its expiry on the delegated clock. A reason
//!   that can clear makes it wait, one that can't fails it
//!   ([`LaunchVerdict`]); the bridge's `launches` acts on it.
//! - **At the start** ([`DelegatedStart`], the session host's `StartCheck`)
//!   the same check runs for the attempt being made `executing`; a refusal
//!   withdraws it (`withdrawn by the host`) and the event is kept with the
//!   attempt, so its end can tell a hold's withdrawal (not counted) from the
//!   rest. The check only locks the view: nothing that holds the view's lock
//!   calls into the session host.
use super::details;
use super::fetch::ListPart;
use super::gate::{GateWait, Gates};
use super::host_senders::{host_sender_permits, messages};
use super::{Admission, DelegatedSender, SenderStanding, grant_issuer, wire_sender};
use crate::runtime::host_work::{Config, Profile, WorkRecord, may_send_task};
use crate::runtime::session_project::Projects;
use crate::session_protocol::host::{StartCheck, StartRequest, StartVerdict};
use crate::session_protocol::membership::ListState;
use crate::session_protocol::wire::Target;
use atem_client::channel::Principal;
use atem_client::encoding::Hash32;
use atem_client::membership::entry::MemberKind;
use atem_client::membership::{MemberState, MemberStatus, Membership};
use atem_client::principal::{Authority, RevokedGrants};
use atem_client::session::host_work::WorkState;
use atem_client::session::items::Aim;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

/// An unstarted task past its deadline (host-work-v1 §4).
pub const EXPIRED_BEFORE_SUBMISSION: &str = "expired before submission";
/// A task its sender cancelled before it started (host-work-v1 §4,
/// `work_cancel`; a host sender's `cancel`, design II.7).
pub const CANCELLED_BEFORE_SUBMISSION: &str = "cancelled before submission";

/// A task that waits for its (next) attempt (host-work-v1 §4).
pub const WAITING_FOR_A_READY_AGENT: &str = "waiting for a ready agent";

/// What stops a task from starting now (design I.3.3, I.4.3).
/// Serialized (snake case) only in a task's `list_stop`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    /// A `revoke` record (I.5.5), or a browser grant's `revoke_grant`.
    Revoked,
    /// Removed from the device list (or a new key: a new member, R9.2); a
    /// browser grant's issuer removed or without `control`.
    Removed,
    /// Held (a `hold` record): waits for `release` or the deadline.
    Held,
    /// The current grant no longer covers the target, `notify` and `prompt`.
    Narrowed,
    /// A launch's profile is no longer the one it was approved under.
    ProfileChanged,
    /// The device list is frozen, held or faulted (or gone).
    AuthorityChanged,
    /// The sender's revocation gate is closed (I.5.8).
    GateClosed,
    /// A native's gate is open but for the native mailbox's part
    /// (designs/offline-tasks.md §3.7): the part closed, or the native's
    /// own inbox row waiting for admission. Waits as [`Event::GateClosed`]
    /// does.
    MailboxClosed,
    /// The host's last carriage stopped at a deferred entry, or the list is
    /// held at an action this build doesn't know (designs/projects.md §8:
    /// nothing starts until an updated build reads on).
    Deferred,
    /// Host-work's effects of the device list's entries aren't written up
    /// to its committed head yet (`StartView::host_effects_at`): a host
    /// sender's task or launch waits, as for a deferred entry. So does a
    /// service's whose `projects` scope may hold the session once a repos
    /// document this host lacks is read (`Projects::untold`). A
    /// withdrawal of an attempt for it isn't counted (design I.6.4, as a
    /// hold's: host-work's own lag, not the sender's).
    EffectsPending,
    /// The session journal halted, the device list usable.
    Halted,
    /// The deadline passed on the delegated clock.
    Expired,
    /// A host sender's own `cancel` (design II.7, II.8): an unstarted task
    /// cancelled, a live attempt withdrawn first.
    Cancelled,
}

impl Event {
    /// The state and detail the task takes (host-work-v1 §11.6 "Details").
    pub fn outcome(&self) -> (WorkState, &'static str) {
        match self {
            Event::Revoked | Event::Removed => (WorkState::Cancelled, details::SENDER_REVOKED),
            Event::Held => (WorkState::Blocked, details::PAUSED),
            Event::Narrowed => (WorkState::Failed, details::AUTHORIZATION_NARROWED),
            Event::ProfileChanged => (WorkState::Failed, details::PROFILE_CHANGED),
            Event::AuthorityChanged => (WorkState::Failed, details::AUTHORITY_CHANGED),
            Event::GateClosed => (WorkState::Blocked, details::REVOCATIONS_NOT_YET_CHECKED),
            Event::MailboxClosed => (
                WorkState::Blocked,
                details::WAITING_FOR_THE_STATIONS_MAILBOX,
            ),
            Event::Deferred | Event::EffectsPending => {
                (WorkState::Blocked, details::DEVICE_LIST_UPDATE_PENDING)
            }
            Event::Halted => (WorkState::Blocked, details::JOURNAL_HALTED),
            Event::Expired => (WorkState::Expired, EXPIRED_BEFORE_SUBMISSION),
            Event::Cancelled => (WorkState::Cancelled, CANCELLED_BEFORE_SUBMISSION),
        }
    }

    /// A task blocked by it keeps its place in its session's queue. Not for
    /// `paused`, `revocations not yet checked`, `waiting for the Station's
    /// mailbox` (designs/offline-tasks.md §3.7) and `device list update
    /// pending` (§11.6, "Waiting doesn't hold the session"): later tasks of
    /// other senders, local ones included, may pass it.
    pub fn holds_session(&self) -> bool {
        !matches!(
            self,
            Event::Held
                | Event::GateClosed
                | Event::MailboxClosed
                | Event::Deferred
                | Event::EffectsPending
        )
    }

    /// A withdrawal of an attempt for it counts toward the attempt limit
    /// (design I.6.4): every event's but a hold's and host-work's own wait
    /// for its device-list effects.
    pub fn counts_withdrawal(&self) -> bool {
        !matches!(self, Event::Held | Event::EffectsPending)
    }
}

/// The project and the session part a task's address names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressedTo {
    pub project_id: String,
    pub session: Option<String>,
}

/// What the check needs of a task: its admission record and the rest of
/// what it was accepted under, from a task record that read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartTask {
    pub task_id: String,
    pub admission: Admission,
    /// `expires_at`, compared with the delegated clock.
    pub deadline: u64,
    /// The address it was sent to; none of a task sent to a session.
    pub address: Option<AddressedTo>,
    /// The agent it runs on; none while no agent matched its address.
    pub agent: Option<Target>,
    /// Its agent's workspace's repo key (`WorkRecord::project`), and the
    /// project its launch named (`WorkRecord::named`).
    pub repo_key: String,
    pub named: Option<String>,
    /// Its host sender's `cancel` reached it while its attempt waited
    /// (`WorkRecord::cancel_id`, review N1): it never starts.
    pub cancelled: bool,
    /// A device-list entry stopped it while its attempt was live
    /// (`WorkRecord::list_stop`, review H1): it never starts, and settles
    /// with this event.
    pub list_stop: Option<Event>,
}

impl StartTask {
    pub fn of(r: &WorkRecord) -> StartTask {
        StartTask {
            task_id: r.task.task_id.clone(),
            admission: r.delegated.clone(),
            deadline: r.task.expires_at,
            address: match r.task.target.aim() {
                Aim::Session { .. } => None,
                Aim::Project {
                    project_id,
                    session,
                    ..
                } => Some(AddressedTo {
                    project_id: project_id.clone(),
                    session: session.clone(),
                }),
            },
            agent: r.agent.clone(),
            repo_key: r.project.clone(),
            named: r.named.clone(),
            cancelled: r.cancel_id.is_some(),
            list_stop: r.list_stop.map(|stop| stop.event),
        }
    }

    /// The session and the project a sender's scope is asked about
    /// ([`may_send_task`]; designs/messages-and-tasks.md §2), the same at its
    /// enqueue, for each request about it and before its start: its agent's
    /// session and the project that one belongs to; while it has no agent,
    /// its address's session part (`""` for none) and project.
    pub fn reaches(&self, projects: &Projects<'_>) -> (&str, Option<String>) {
        match (&self.agent, &self.address) {
            (None, Some(to)) => (
                to.session.as_deref().unwrap_or_default(),
                Some(to.project_id.clone()),
            ),
            (agent, _) => (
                agent.as_ref().map_or("", |agent| &agent.session_id),
                projects.of(&self.repo_key, self.named.as_deref()),
            ),
        }
    }
}

/// The host's own device-list fetch on its Station link, as the
/// revocation gate reads it (design I.5.8): the gate's device-list part.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StationFetch {
    /// The link's Station (`StationLink::origin`): none when the selection
    /// can't be read, and then no Station's gate has this part.
    pub origin: Option<String>,
    pub part: ListPart,
}

/// What the start check reads (see the module doc).
pub struct StartView {
    /// The device list as it committed; none without one that opened
    /// (no task starts then).
    pub list: Option<ListState>,
    /// The session journal halted.
    pub halted: bool,
    /// The senders' standings by principal, as the control feeds
    /// committed them (`FeedStore`'s publisher, Decision 16).
    pub standings: BTreeMap<String, SenderStanding>,
    /// The stored control state couldn't be read (`Feeds::Damaged`): no
    /// sender's revocations can be checked, so no task but `local`'s
    /// starts, `revocations not yet checked`, a native's caught-up channel
    /// included (fail closed, never an empty state in its place).
    pub controls_damaged: bool,
    /// The revoked browser grants as the r9 engine keeps them
    /// (`R9Host::revoked_grants`); none while they can't be read: no
    /// browser grant's task starts then.
    pub revoked_grants: Option<Arc<RevokedGrants>>,
    /// The `runtime.toml` that last loaded.
    pub config: Config,
    pub gates: Gates,
    /// The host's own device-list fetch on its Station link (none without
    /// one): set when the link changes and after each of its messages.
    pub fetch: Option<StationFetch>,
    /// This host's id (a service scope's `hosts`; a host sender's
    /// receiving host, design II.2.3).
    pub host_id: String,
    /// The repos documents held (`project_documents`): with the committed
    /// list, what a session's project is judged by (designs/projects.md §4).
    pub repos: Arc<atem_client::session_project::ProjectRepos>,
    /// Host-work's applied device-list `seq` (design II.3.1) with the
    /// genesis of the list it counts in, as host senders' pass last wrote
    /// or read it (`host_senders_pass`): a host sender's task starts only
    /// once its effects reach the committed head ([`Self::host_effects_at`]).
    /// None until that pass ran.
    pub host_applied: Option<(Hash32, u64)>,
    /// `D`, the delegated clock's reading of this pass (none: no clock, or
    /// a damaged one; deadlines aren't compared then, and the dispatch
    /// waits).
    pub now_d_ms: Option<u64>,
    /// The boot-time counter and its boot at the reading that gave
    /// `now_d_ms` (none without one): the host key pass's due check on a
    /// previous key's ceiling on the counter.
    pub now_boot: Option<crate::session_protocol::r9::host_enc::BootAt>,
    /// The delegated clock as that pass observed it (none: no clock, or a
    /// damaged one): a later reading from it is a fresh `D` (host senders'
    /// key stamps), and its latest repair or lowering.
    pub clock: Option<crate::runtime::host_clock::ClockSnapshot>,
    /// The live attempts the session host may ask about: attempt id → its
    /// task.
    live: HashMap<String, StartTask>,
    /// The event a start refused each attempt for.
    refused: HashMap<String, Event>,
}

impl StartView {
    pub fn new(host_id: &str) -> StartView {
        StartView {
            list: None,
            halted: false,
            standings: BTreeMap::new(),
            controls_damaged: false,
            revoked_grants: None,
            config: Config::default(),
            gates: Gates::default(),
            fetch: None,
            host_id: host_id.to_string(),
            repos: Default::default(),
            host_applied: None,
            now_d_ms: None,
            now_boot: None,
            clock: None,
            live: HashMap::new(),
            refused: HashMap::new(),
        }
    }

    /// The Station whose gate has its device-list part now (design I.5.8:
    /// "fetched the device list up to its head, or up to a deferred
    /// entry"), against `list` as it committed: the host's own Station,
    /// while its fetch is up to the head it announced last or stopped at
    /// the deferred entry `list` still defers ([`ListPart::holds`]). Read
    /// at every check, so it follows the list at the moment it commits
    /// (Decision 16).
    pub fn fetched(&self, list: &ListState) -> Option<&str> {
        let fetch = self.fetch.as_ref()?;
        let deferred = list.deferred.map(|d| d.seq);
        if !fetch.part.holds(&list.membership, deferred) {
            return None;
        }
        fetch.origin.as_deref()
    }

    /// Whether host-work wrote the device list's effects on host senders'
    /// tasks up to `list`'s head ([`Self::host_applied`]). Until it did, an
    /// entry may still have a stop for a task that the head alone doesn't
    /// show: a narrowing a later entry restored, judged per entry (the
    /// owner's decision, 2026-11-22: no start crosses a missing stop).
    pub fn host_effects_at(&self, list: &Membership) -> bool {
        self.host_applied
            .is_some_and(|(genesis, seq)| genesis == list.genesis_hash() && seq >= list.head().seq)
    }

    /// `attempt_id` is about to be submitted for `task` (after its row
    /// committed): the start check may be asked about it.
    pub fn register(&mut self, attempt_id: &str, task: StartTask) {
        self.live.insert(attempt_id.to_string(), task);
    }

    /// Tests: whether `attempt_id` is registered as live.
    #[cfg(test)]
    pub fn is_live(&self, attempt_id: &str) -> bool {
        self.live.contains_key(attempt_id)
    }

    /// Tests: the task the session host's check would read for live attempt
    /// `attempt_id`.
    #[cfg(test)]
    pub fn live_task(&self, attempt_id: &str) -> Option<&StartTask> {
        self.live.get(attempt_id)
    }

    /// What it judges a project by.
    fn projects(&self) -> Projects<'_> {
        Projects {
            list: self.list.as_ref().map(|list| &*list.membership),
            repos: &self.repos,
            host_id: &self.host_id,
        }
    }

    /// The event a start refused `attempt_id` for, if one did.
    pub fn refused(&self, attempt_id: &str) -> Option<Event> {
        self.refused.get(attempt_id).copied()
    }

    /// The task of the live attempt `attempt_id` was cancelled by its host
    /// sender (review N1), in the transaction that just committed: the
    /// session host's check refuses it from now on (`Event::Cancelled`).
    pub fn cancel(&mut self, attempt_id: &str) {
        if let Some(task) = self.live.get_mut(attempt_id) {
            task.cancelled = true;
        }
    }

    /// The task of the live attempt `attempt_id` was stopped by a
    /// device-list entry (`WorkRecord::list_stop`, review H1), in the
    /// transaction that just committed: the session host's check refuses it
    /// with `event` from now on (the first stop kept).
    pub fn list_stop(&mut self, attempt_id: &str, event: Event) {
        if let Some(task) = self.live.get_mut(attempt_id) {
            task.list_stop.get_or_insert(event);
        }
    }

    /// `attempt_id` ended: forgotten, and the event a start refused it
    /// for, if one did.
    pub fn forget(&mut self, attempt_id: &str) -> Option<Event> {
        self.live.remove(attempt_id);
        self.refused.remove(attempt_id)
    }
}

/// Conditions 2, 2a, 3 and 5 of design I.4.3, and the deadline on the
/// delegated clock (`now_d_ms`; none: not compared), for `task` against
/// `view`: `Ok` when it may start, else what stops it. Events that settle
/// the task come before those that only make it wait, so a revoked or
/// removed sender is cancelled however its gate stands:
///
/// 1. the device list frozen, held or faulted (or gone): `failed`,
///    `sender's authority changed` (2a);
/// 2. the sender removed from the list (or another key in its place), a
///    browser grant's issuer removed, under another key or without
///    `control`, then revoked: `cancelled`, `sender revoked` (2);
/// 3. the grant narrowed (3): `failed`;
/// 4. the deadline passed: `expired`;
/// 5. the journal halted (2a), a control state that doesn't read (5), the
///    sender held (2), a deferred entry or the list held at an unknown
///    action (2), the gate closed (5), a native's gate open but for the
///    native mailbox's part (5, designs/offline-tasks.md §3.7), or a repos
///    document this host lacks that decides whether the grant covers the
///    session (3): `blocked`.
///
/// Expiry alone is ignored: a lapsed grant is judged as it stood (3). A browser
/// grant names its ops and session for good, so what admitted the task still
/// holds (3), and a task's deadline is never past the grant's expiry, so the
/// deadline (4) is that expiry's check too. `local` passes 2, 3 and the gate:
/// nobody revokes it; one sent to an address needs its project as a host
/// sender's does. Before all of them, a task its host sender cancelled
/// while its attempt waited never starts: `cancelled`, `cancelled before
/// submission` (design II.8; review N1).
pub fn may_start(view: &StartView, task: &StartTask, now_d_ms: Option<u64>) -> Result<(), Event> {
    if task.cancelled {
        return Err(Event::Cancelled);
    }
    if let Some(event) = task.list_stop {
        return Err(event);
    }
    let adm = &task.admission;
    if matches!(adm.sender, DelegatedSender::Host { .. }) {
        return host_may_start(view, task, now_d_ms);
    }
    let sender = in_effect(view, adm)?;
    if let (DelegatedSender::Local, Some(to)) = (&adm.sender, &task.address)
        && !messages(
            &sender.list.membership,
            &to.project_id,
            &view.host_id,
            &view.host_id,
        )
    {
        return Err(Event::Narrowed);
    }
    let untold = match sender.authority(view)? {
        Some(authority) => {
            let (session, project) = task.reaches(&view.projects());
            let (repo_key, named) = (&task.repo_key, task.named.as_deref());
            project_in_scope(view, project, repo_key, named, |project| {
                may_send_task(&authority, &view.host_id, session, project)
            })?
        }
        None => Ok(()),
    };
    if now_d_ms.is_some_and(|d| d >= task.deadline) {
        return Err(Event::Expired);
    }
    waits(view, sender.list, &sender.standing, adm, false)?;
    untold
}

/// [`may_start`] for a host sender's task (designs/projects.md §6), in the
/// same order:
///
/// 1. the device list usable (2a): else `AuthorityChanged`;
/// 2. its standing (2): a current host at the membership epoch its
///    admission recorded: else `Removed` (`cancelled`, `sender revoked`). A
///    new key changes nothing; a host sender is never held;
/// 3. the rule (3): the project it was sent under still live, `messaging`
///    on, holding both hosts ([`host_sender_permits`]): else `Narrowed`;
/// 4. the deadline, then the waits: the journal halted, a control state that
///    doesn't read, a deferred entry, the host's own Station's gate (its
///    feed and device-list parts, and the mailbox's with none of its own
///    inbox rows waiting for admission; another sender's rows don't hold
///    it), and last host-work's effects of the device list's entries not yet
///    written up to its head ([`StartView::host_effects_at`]):
///    `EffectsPending`, `device list update pending` (an attempt withdrawn
///    for it at `executing` isn't counted), so no start crosses a stop an
///    entry has and the head doesn't show (a project left and joined again
///    by a later entry, per entry).
///
/// A record that names a host sender without what its admission recorded
/// can't be checked: `Narrowed` (fail closed).
fn host_may_start(view: &StartView, task: &StartTask, now_d_ms: Option<u64>) -> Result<(), Event> {
    let adm = &task.admission;
    let list = usable(view)?;
    let Some((host_id, epoch)) = adm.host_admitted() else {
        return Err(Event::Narrowed);
    };
    let project = task.address.as_ref().map_or("", |to| &to.project_id);
    let me = &view.host_id;
    host_sender_permits(&list.membership, me, host_id, project, Some(epoch))?;
    if now_d_ms.is_some_and(|d| d >= task.deadline) {
        return Err(Event::Expired);
    }
    // Its stops are the device list's: never held, never covered (no
    // control record names a host principal).
    waits(view, list, &SenderStanding::default(), adm, false)?;
    if !view.host_effects_at(&list.membership) {
        return Err(Event::EffectsPending);
    }
    Ok(())
}

/// Condition 2a: the device list as it committed, usable (not frozen,
/// held, faulted or removed): else `AuthorityChanged`.
fn usable(view: &StartView) -> Result<&ListState, Event> {
    let Some(list) = &view.list else {
        return Err(Event::AuthorityChanged);
    };
    if list.frozen || list.held || list.faulted || list.unpaired {
        return Err(Event::AuthorityChanged);
    }
    Ok(list)
}

/// A sender as the committed device list and control state have it now
/// (conditions 2a and 2, the parts that settle a task): the list it was
/// checked on, its member entry and principal (a native's or a service's),
/// and its standing.
struct InEffect<'v> {
    list: &'v ListState,
    member: Option<(&'v MemberState, Principal)>,
    standing: SenderStanding,
}

impl InEffect<'_> {
    /// Its authority as its grant stands, whatever its expiry (time 0):
    /// a lapsed grant is judged as it stood (condition 3). None for a
    /// browser grant and `local`, whose authority nothing narrows.
    fn authority(&self, view: &StartView) -> Result<Option<Authority>, Event> {
        let Some((member, principal)) = &self.member else {
            return Ok(None);
        };
        Authority::of_member(principal, &member.member, &view.host_id, 0)
            .map(Some)
            .map_err(|_| Event::Narrowed)
    }
}

/// Conditions 2a and 2 (what settles): the device list usable, else
/// `AuthorityChanged`; the sender a member in effect under the key and kind
/// it was admitted with (a browser grant's issuer a native in effect with
/// `control` under its key then), else `Removed`; then no `revoke` record
/// and no `revoke_grant`, else `Revoked`. `local` needs the list alone.
fn in_effect<'v>(view: &'v StartView, adm: &Admission) -> Result<InEffect<'v>, Event> {
    let list = usable(view)?;
    let of = |member, standing| InEffect {
        list,
        member,
        standing,
    };
    let (device_id, principal) = match &adm.sender {
        DelegatedSender::Native { device_id } => (
            device_id,
            Principal::Native {
                device_id: device_id.clone(),
            },
        ),
        DelegatedSender::Service { device_id } => (
            device_id,
            Principal::Service {
                device_id: device_id.clone(),
            },
        ),
        DelegatedSender::Browser { issuer, issuer_key } => {
            if !grant_issuer(&list.membership, issuer, issuer_key) {
                return Err(Event::Removed);
            }
            if grant_revoked(view, adm) {
                return Err(Event::Revoked);
            }
            return Ok(of(None, SenderStanding::default()));
        }
        DelegatedSender::Local => return Ok(of(None, SenderStanding::default())),
        // Not a member of the list: `may_start` and `launch_check` take a
        // host sender apart (never here; fail closed).
        DelegatedSender::Host { .. } => return Err(Event::Removed),
    };
    let member = list
        .membership
        .member(device_id)
        .filter(|m| m.status == MemberStatus::Active)
        .filter(|m| {
            atem_client::membership::service_key_fingerprint(&m.member.auth_key)
                .is_ok_and(|key| key == adm.principal_key)
        })
        .filter(|m| {
            matches!(
                (&adm.sender, &m.member.kind),
                (DelegatedSender::Native { .. }, MemberKind::Native { .. })
                    | (DelegatedSender::Service { .. }, MemberKind::Service { .. })
            )
        });
    let Some(member) = member else {
        return Err(Event::Removed);
    };
    let standing = view
        .standings
        .get(&adm.principal)
        .cloned()
        .unwrap_or_default();
    if standing.revoked.is_some() {
        return Err(Event::Revoked);
    }
    Ok(of(Some((member, principal)), standing))
}

/// Whether the browser grant `adm` was admitted under is one of the revoked
/// grants the r9 engine keeps (each until its grant's expiry).
fn grant_revoked(view: &StartView, adm: &Admission) -> bool {
    adm.principal
        .strip_prefix("browser:")
        .zip(view.revoked_grants.as_ref())
        .is_some_and(|(grant_id, revoked)| revoked.contains(grant_id, 0))
}

/// Condition 3's scope: `project` (a task's, [`StartTask::reaches`], or the
/// one a launch's session belongs to, designs/projects.md §4, §7) is
/// `in_scope`, else `Narrowed`. While the project of a session with the
/// recorded repo key `repo_key` (`""` for none, or for no session yet), its
/// launch having named `named`, can't be told (`Projects::untold`), the
/// inner wait, `EffectsPending`: the caller's last, after its deadline.
fn project_in_scope(
    view: &StartView,
    project: Option<String>,
    repo_key: &str,
    named: Option<&str>,
    in_scope: impl Fn(Option<&str>) -> bool,
) -> Result<Result<(), Event>, Event> {
    if in_scope(project.as_deref()) {
        Ok(Ok(()))
    } else if view
        .projects()
        .untold(repo_key, named, |id| in_scope(Some(id)))
        .is_some()
    {
        Ok(Err(Event::EffectsPending))
    } else {
        Err(Event::Narrowed)
    }
}

/// What makes it wait: the journal halted (2a), a control state that doesn't
/// read (5), the sender held (2), a deferred entry or the list held at an
/// unknown action (2), the gate closed (5: its Station's part or channel first,
/// `GateClosed`, then, for a native's task, the native mailbox's part alone,
/// `MailboxClosed`, designs/offline-tasks.md §3.7), and for a browser grant's
/// the revoked grants that can't be read. Of these only the halted journal
/// holds `local`'s: the others are remote senders' stops. The control state
/// that doesn't read holds every remote sender's task (fail closed), but of
/// launches (`launch`) a service's only: a native's authority is the device
/// list's, never a control record's (ruling T35a). Nor does the native
/// mailbox's part hold a native's launch (Atem's reading): no native mailbox
/// object names a launch (offline-tasks.md §1.5), and §3.7's reason is a stop
/// of one of its tasks.
fn waits(
    view: &StartView,
    list: &ListState,
    standing: &SenderStanding,
    adm: &Admission,
    launch: bool,
) -> Result<(), Event> {
    if view.halted {
        return Err(Event::Halted);
    }
    if matches!(adm.sender, DelegatedSender::Local) {
        return Ok(());
    }
    // No sender's revocations can be checked (fail closed).
    let native = matches!(adm.sender, DelegatedSender::Native { .. });
    if view.controls_damaged && !(launch && native) {
        return Err(Event::GateClosed);
    }
    if standing.held {
        return Err(Event::Held);
    }
    if list.deferred.is_some() || list.needs_update {
        return Err(Event::Deferred);
    }
    if matches!(adm.sender, DelegatedSender::Browser { .. }) && view.revoked_grants.is_none() {
        return Err(Event::GateClosed);
    }
    let coverage = standing.coverage.as_ref();
    match view
        .gates
        .wait_for(&adm.sender, coverage, view.fetched(list))
    {
        Some(GateWait::Station) => Err(Event::GateClosed),
        Some(GateWait::Mailbox) if !launch => Err(Event::MailboxClosed),
        Some(GateWait::Mailbox) | None => Ok(()),
    }
}

/// What the spawn-boundary check says of a delegated sender's launch
/// (design I.4.3, "Launches"; host-work-v1 §11.6, "Launches").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchVerdict {
    /// It may be spawned now.
    Go,
    /// A reason that can clear (§11.6's `blocked` details: the sender held,
    /// the gate closed, a deferred entry, the journal halted): it waits at the spawn boundary while its expiry
    /// holds, nothing spawned.
    Wait(&'static str),
    /// A reason that can't clear, with the event's detail (the sender
    /// revoked or removed, narrowed, its profile changed, the device list
    /// frozen, held or faulted), or its expiry passed (`expired before the
    /// spawn`): it ends `failed` at once, nothing spawned. Never
    /// `outcome_unknown`.
    Fail(&'static str),
}

/// What the spawn-boundary check needs of a delegated sender's launch
/// (`host_launch`, §3): its admission record, the profile it was approved
/// under (as approved), the workspace it runs
/// in and its expiry; a `projects` scope is compared with the project a session in its
/// workspace belongs to (as the launch itself was authorized).
#[derive(Clone)]
pub struct StartLaunch {
    pub admission: Admission,
    pub profile: Profile,
    /// Where it runs (designs/agent-workspaces.md §5).
    pub workspace: crate::runtime::workspace_launch::ResolvedWorkspace,
    /// The project it names (`host_launch`'s `project_id`).
    pub named: Option<String>,
    /// `expires_at`, compared with the delegated clock.
    pub expires_at: u64,
}

/// Conditions 2, 2a, 3 (with `launch` in place of `notify` and `prompt`, and
/// the profile it was approved under) and 5 of design I.4.3 for a delegated
/// sender's `launch`, and its expiry, against `view` at `now_d_ms` (the delegated clock's reading):
/// checked at the spawn boundary, before the worker is spawned ("Launches").
/// The events and their order are [`may_start`]'s, the deadline being its
/// expiry; what settles
/// a task fails the launch with the event's detail, what blocks one makes it
/// wait, and an expiry passed is `expired before the spawn`. One
/// difference: a control state that doesn't read makes a service's launch
/// wait, never a native's (ruling T35a: a native's authority is the device
/// list's).
///
/// Hosting §5's fences come first and are its callers': a receipt-database
/// fault, a halted session journal alone and hosting switched off fence a
/// launch (`outcome_unknown`), so the halt's wait here is only what the
/// check alone says.
pub fn launch_check(view: &StartView, launch: &StartLaunch, now_d_ms: u64) -> LaunchVerdict {
    match launch_event(view, launch, now_d_ms) {
        Ok(()) => LaunchVerdict::Go,
        Err(Event::Expired) => LaunchVerdict::Fail(details::EXPIRED_BEFORE_THE_SPAWN),
        Err(event) => match event.outcome() {
            (WorkState::Blocked, detail) => LaunchVerdict::Wait(detail),
            (_, detail) => LaunchVerdict::Fail(detail),
        },
    }
}

/// [`launch_check`]'s event, as [`may_start`] gives a task's.
fn launch_event(view: &StartView, launch: &StartLaunch, now_d_ms: u64) -> Result<(), Event> {
    let adm = &launch.admission;
    let sender = in_effect(view, adm)?;
    if view.config.profile(&launch.profile.id) != Some(&launch.profile) {
        return Err(Event::ProfileChanged);
    }
    // None when the launch couldn't read it (ruling R10): a `projects`
    // scope never holds it. A launch names no session.
    let repo_key = launch.workspace.project.as_deref().unwrap_or_default();
    let untold = match sender.authority(view)? {
        // Still `launch` with no `sessions` scope, as the device list gives
        // it (as `host_launch` was authorized, §3).
        Some(authority) if !launch.profile.permits(&authority) => return Err(Event::Narrowed),
        Some(authority) => {
            let named = launch.named.as_deref();
            let project = view.projects().of(repo_key, named);
            project_in_scope(view, project, repo_key, named, |project| {
                authority.session_in_scope(&view.host_id, "", project)
            })?
        }
        None => Ok(()),
    };
    if now_d_ms >= launch.expires_at {
        return Err(Event::Expired);
    }
    waits(view, sender.list, &sender.standing, adm, true)?;
    untold
}

/// Host-work's start check in the session host (session-v1 R9.14 item 3):
/// the attempt being made `executing` may start when it is a task's live
/// attempt, the view has a reading of the delegated clock, and
/// [`may_start`] says so; anything else is withdrawn (fail closed), and the
/// event, when there is one, is kept with the attempt.
pub struct DelegatedStart(pub Arc<Mutex<StartView>>);

impl StartCheck for DelegatedStart {
    fn check(&self, req: &StartRequest<'_>) -> StartVerdict {
        let mut view = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(task) = view.live.get(req.request_id) else {
            return StartVerdict::Withdraw;
        };
        let its = task.task_id == req.provenance.task_id
            && wire_sender(&task.admission.principal, &view.host_id) == req.provenance.sender
            && task.agent.as_ref().is_some_and(|agent| {
                agent.session_id == req.session_id && agent.process_gen == req.process_gen
            });
        if !its {
            return StartVerdict::Withdraw;
        }
        // No reading of the delegated clock: the deadline can't be compared,
        // so the attempt doesn't start (Task 19 review M3).
        if view.now_d_ms.is_none() {
            return StartVerdict::Withdraw;
        }
        match may_start(&view, task, view.now_d_ms) {
            Ok(()) => StartVerdict::Go,
            Err(event) => {
                view.refused.insert(req.request_id.to_string(), event);
                StartVerdict::Withdraw
            }
        }
    }
}

#[cfg(test)]
#[path = "start_tests.rs"]
mod tests;
