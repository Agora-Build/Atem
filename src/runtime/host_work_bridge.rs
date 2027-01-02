//! Host operations. Work reaches agents only through session-v1 receipts.
use super::*;
use crate::runtime::delegated::authority::Caller;
use crate::runtime::delegated::decisions::{Decided, Decision};
use crate::runtime::delegated::feeds::{FeedStore, Feeds, StandingsPublisher};
use crate::runtime::delegated::start::{StartTask, StartView};
use crate::runtime::delegated::{Admission, details};
use crate::runtime::host_clock::HostClock;
use crate::runtime::host_work::{
    self, Config, KEPT_REPLY_BUDGET, LaunchAuth, LaunchRecord, Profile, Store, WorkRecord,
    may_send_task,
};
use crate::runtime::workspace_launch::ResolvedWorkspace;
use crate::session_protocol::host::WaitReason;
use crate::session_protocol::r9::HostWorkError;
use atem_client::principal::{Authority, Need, Op};
use atem_client::session::framing;
use atem_client::session::host_work::{
    self as hw, HostTarget, LaunchState, LaunchStatus, ResultBody,
};
use atem_client::session::items::{self, Item, Kind, Reason, Status};
use atem_client::session::workspace::WorkspaceSpec;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

/// How often the delegated clock takes a reading (host-work-v1 §11.6).
const CLOCK_EVERY: Duration = Duration::from_secs(1);

/// How often `D` and the journal's halt reach the start view outside the
/// scheduling pass (`take_reading`).
const READ_EVERY: Duration = Duration::from_millis(100);

/// How long a host waits before it tries again to open a host-work store
/// that couldn't be opened, with or without a pinned device list
/// (`work_config`; row 7's review, M3).
pub(super) const STORE_RETRY: Duration = Duration::from_secs(60);

/// How often the payloads of host-work records settled a day past their
/// deadline are dropped, and collaboration counters whose windows passed
/// are pruned (counters also at each counted send).
const CLEANUP_EVERY: Duration = Duration::from_secs(60);

/// How far ahead of this host's clock a message's `created_at` may be
/// (designs/messages-and-tasks.md §4.2).
const CREATED_AHEAD_MS: u64 = 60_000;

/// A task completed at its turn's end (host-work-v1 §4,
/// [`HostBridge::reconcile`]): its record goes with its answer, the reply
/// to store (none: the turn had none), in one transaction
/// ([`HostBridge::save_turn_end`]).
#[must_use]
pub(super) struct TurnEnd {
    pub(super) reply: Option<crate::runtime::collab::results::ResultRow>,
}

#[path = "agent_auth_bridge.rs"]
mod agent_auth_bridge;
pub use agent_auth_bridge::{Prepared, Ready, SignInWait};
#[path = "collab_bridge.rs"]
mod collab_bridge;
#[path = "cred_requests_pass.rs"]
mod cred_requests_pass;
#[path = "custody/pass.rs"]
mod custody_pass;
#[path = "custody/unlock_pass.rs"]
mod custody_unlock_pass;
#[path = "delegated/activity_pass.rs"]
mod delegated_activity_pass;
#[path = "delegated/admit_native.rs"]
mod delegated_admit_native;
#[path = "delegated/admit_pass.rs"]
mod delegated_admit_pass;
#[path = "delegated/dispatch.rs"]
mod delegated_dispatch;
#[path = "delegated/feed_pass.rs"]
mod delegated_feed_pass;
#[path = "keys/pass.rs"]
mod keys_pass;
#[path = "lock_pass.rs"]
mod lock_pass;
pub(super) use delegated_feed_pass::sync_clocks;
pub(super) use lock_pass::Locks;
#[cfg(test)]
pub(super) use lock_pass::NoReads;
#[cfg(not(test))]
pub(super) use lock_pass::StationReads;
#[path = "memory_pass.rs"]
mod memory_pass;
pub(super) use memory_pass::{MemoryPass, StationSync};
#[path = "delegated/hints.rs"]
mod delegated_hints;
#[path = "delegated/host_key_pass.rs"]
mod delegated_host_key_pass;
pub(super) use delegated_host_key_pass::{commit_watch, start_watch};
#[path = "delegated/host_pass.rs"]
mod delegated_host_pass;
#[path = "delegated/interrupts.rs"]
mod delegated_interrupts;
#[path = "delegated/launches.rs"]
mod delegated_launches;
#[path = "delegated/mail_pass.rs"]
mod delegated_mail_pass;
#[path = "delegated/recovery.rs"]
mod delegated_recovery;
#[path = "delegated/remote_stops.rs"]
mod delegated_remote_stops;
#[path = "delegated/requests.rs"]
mod delegated_requests;
#[path = "delegated/results_pass.rs"]
mod delegated_results_pass;
#[path = "delegated/schedules_pass.rs"]
mod delegated_schedules_pass;
#[path = "delegated/send_pass.rs"]
mod delegated_send_pass;
#[path = "delegated/target.rs"]
mod delegated_target;
#[path = "task_turns_bridge.rs"]
mod task_turns_bridge;
pub(super) use task_turns_bridge::TaskTurns;
#[path = "workspace_bridge.rs"]
mod workspace_bridge;
#[path = "workspace_lifecycle.rs"]
mod workspace_lifecycle;
#[path = "workspace_requests.rs"]
mod workspace_requests;

/// The local sender exists only on the broker's internal attachment.
#[derive(Clone)]
pub(crate) enum Sender {
    Remote(Box<Authority>),
    Local,
}

impl Sender {
    fn remote(&self) -> Option<&Authority> {
        match self {
            Self::Remote(a) => Some(a),
            Self::Local => None,
        }
    }
    fn name(&self) -> String {
        self.remote()
            .map_or_else(|| "local".into(), Authority::name)
    }
    fn key_json(&self) -> Value {
        self.remote()
            .map_or_else(|| json!("local"), |a| a.key.to_json())
    }
    fn owner(&self) -> String {
        hw::digest(
            &serde_json::to_vec(&(self.name(), self.key_json())).expect("serializable identity"),
        )
    }
    fn allows(&self, need: Need) -> bool {
        self.remote().is_none_or(|a| a.allows(need))
    }
    fn is_browser(&self) -> bool {
        self.remote()
            .is_some_and(|a| a.client_kind == atem_client::principal::ClientKind::Browser)
    }
    /// Whether its scope covers `session` on `host`, a session of
    /// `group` (designs/groups.md §4, §7).
    fn in_scope(&self, host: &str, session: &str, group: Option<&str>) -> bool {
        self.remote()
            .is_none_or(|a| a.session_in_scope(host, session, group))
    }
}

#[derive(Clone)]
pub struct RemoteLaunch {
    pub request_id: String,
    pub profile: Profile,
    /// Where it runs (designs/agent-workspaces.md §5): checked again by its
    /// guard and by its worker at the spawn boundary.
    pub workspace: ResolvedWorkspace,
    /// The group it names (`host_launch`'s `group_id`), kept with its
    /// session.
    pub named: Option<String>,
    /// Where its credentials are looked up from (a `credentials` launch's,
    /// and those its environment names), or why that couldn't be told.
    pub place: Result<crate::runtime::session_group::Place, String>,
    pub session_id: String,
    pub process_gen: String,
    pub guard: super::super::adopt::SpawnGuard,
    /// A delegated sender's launch's check at the spawn boundary, in place
    /// of `guard` there (design I.4.3, "Launches"); none for every other
    /// launch, whose guard decides there as before.
    pub check: Option<super::super::adopt::PreSpawnCheck>,
    /// Its sign-in mode and model (designs/agent-auth.md §2), as approved
    /// when it was reserved.
    pub auth: crate::runtime::agent_auth::AuthMode,
    pub model: Option<String>,
    /// A sign-in it waited on just ended (§4 step 5): only `signed_in`
    /// launches it now.
    pub after_sign_in: bool,
    /// The root of the private directories its status check runs in when
    /// its workspace's configuration stays out, and its login always
    /// (`<runtime>/sign-in`, [`crate::runtime::agent_auth::private_dir`]).
    pub private: PathBuf,
    /// The managed settings its settings check reads
    /// ([`crate::runtime::agent_auth::managed_settings`]).
    pub managed: Vec<PathBuf>,
    /// What resolves those credentials before its spawn (`cred_launch`).
    pub creds: crate::runtime::cred_launch::Resolver,
}

/// A remote launch accepted, as its record is reserved and as it is handed
/// to the launcher once its workspace is resolved
/// ([`HostBridge::hand_launch`]): at once for a workspace that exists, once
/// it is ready for one being created (`workspace_bridge.rs`).
#[derive(Clone)]
pub(super) struct LaunchOrder {
    request_id: String,
    /// The attachment it came on, and its sender then.
    attachment: String,
    principal: String,
    sender: Sender,
    /// Its principal's control generation when it was accepted (§H): a
    /// fence after that rejects it, whenever it is handed on.
    control_gen: u64,
    profile: Profile,
    expires_at: u64,
    digest: String,
    status: LaunchStatus,
    /// Its sign-in mode and model (designs/agent-auth.md §2), as approved.
    auth: crate::runtime::agent_auth::AuthMode,
    model: Option<String>,
    /// The group it names (`group_id`).
    named: Option<String>,
}

impl LaunchOrder {
    /// Its record, `starting`, its workspace as it is known now.
    fn record(
        &self,
        workspace: Option<crate::runtime::workspace_launch::LaunchedWorkspace>,
    ) -> LaunchRecord {
        LaunchRecord {
            principal: self.principal.clone(),
            profile_id: self.profile.id.clone(),
            profile_revision: self.profile.revision,
            expires_at: self.expires_at,
            digest: self.digest.clone(),
            status: self.status.clone(),
            workspace,
            group_id: self.named.clone(),
            report: LaunchAuth::pending(self.auth, self.model.clone()),
        }
    }
}

struct PendingLaunch {
    attachment: String,
    principal: String,
    control_gen: u64,
    profile: Profile,
    workspace: ResolvedWorkspace,
    expires_at: u64,
    permit: Arc<AtomicBool>,
    /// A launch checked at the spawn boundary, never fenced by its sender's
    /// authority (`delegated_launches`).
    delegated: Option<delegated_launches::DelegatedLaunch>,
    /// Waiting on a sign-in, or let through by one (designs/agent-auth.md
    /// §4): fenced on its principal, never the channel it came on, which
    /// it outlives (`agent_auth_bridge`, `fence_sign_in_launch`).
    signing_in: bool,
}

/// What the checks of return grants depend on, besides time
/// (`work_inputs`): they are re-run only when one of these changed;
/// deadlines are found by their due times.
#[derive(Clone, PartialEq)]
struct WorkInputs {
    /// `local`'s control generation.
    control_gen: u64,
    host: HostTarget,
    /// Each live session with its process generation.
    sessions: Vec<(SessionId, String)>,
}

/// What the host key pass last brought the key file to: the identity and
/// list head, when, and the previous key's deadline on `D` and its elapsed
/// ceiling on the boot-time counter, if any.
type HostKeyChecked = (
    HostTarget,
    u64,
    atem_client::encoding::Hash32,
    Instant,
    Option<u64>,
    Option<crate::session_protocol::r9::host_enc::BootAt>,
);

pub(super) struct State {
    available: bool,
    dir: PathBuf,
    config: Config,
    store: Option<Store>,
    /// A receipt database fault: hosting stays off until a restart.
    error: bool,
    /// What of `runtime.toml` isn't in use, and why, as last read
    /// (`Loaded::problems`): each is logged when it first appears, and
    /// `atem status` shows them.
    config_problems: Vec<String>,
    /// `runtime.toml` was read at least once (`work_config`).
    config_read: bool,
    /// The workspace records (`runtime/workspaces.sqlite`), opened when
    /// first needed (`workspace_db`).
    workspaces: Option<crate::runtime::workspaces::WorkspaceDb>,
    /// Why they last couldn't be opened, as `runtime.log` said.
    workspaces_error: Option<String>,
    /// A host-work store that couldn't be opened: why, as `runtime.log`
    /// said (once per reason), and when it is tried again
    /// ([`STORE_RETRY`]). None once it opened.
    store_retry: Option<(String, Instant)>,
    /// What the directories launches and lists name contain (their
    /// repo, the clones on their way down, their Git work), read off the
    /// pass (ruling R7).
    facts: std::sync::Mutex<crate::runtime::workspace_launch::DirFactsCache>,
    /// The directories `workspace_browse` read off the pass.
    browses: workspace_requests::BrowseCache,
    /// The `workspace_list` reads under way and done, driven by the pass.
    lists: workspace_requests::ListReads,
    /// The configured roots as `runtime.toml` last loaded them, checked on
    /// disk, with the configured spellings they were checked for
    /// (`work_roots`).
    roots: std::sync::Mutex<Option<(Vec<String>, crate::runtime::workspaces::Roots)>>,
    /// The workspaces being created, prepared off the pass (one job per
    /// repo at a time; the last run's settled first).
    preparing: crate::runtime::workspaces::prepare::Preparing,
    /// The launches whose workspace is being created, by request id:
    /// reserved `starting`, handed to the launcher once it is ready
    /// (`hand_create`).
    creates: HashMap<String, workspace_bridge::CreateLaunch>,
    /// The created workspaces being deleted or expired, off the pass, and
    /// what was last read of their work (`workspace_lifecycle.rs`).
    lifecycle: crate::runtime::workspaces::lifecycle::Lifecycle,
    /// `atem status`'s `Workspaces:` counts as last read, when, and whether
    /// they're to be read again at the next pass
    /// (`refresh_workspaces_status`).
    workspaces_status: Option<crate::runtime::protocol::WorkspacesStatus>,
    status_at: Instant,
    status_due: bool,
    /// Tests: the wall clock the expiry judges idleness on.
    #[cfg(test)]
    expiry_now: Option<u64>,
    /// Tests: the free disk space a created workspace's checks read, in
    /// place of the disk's (`[workspaces] min_free_gb`).
    #[cfg(test)]
    free_gb: Option<u64>,
    refresh: Instant,
    scheduled: Instant,
    recovered: bool,
    pending: HashMap<String, PendingLaunch>,
    launches: VecDeque<RemoteLaunch>,
    context_jobs:
        HashMap<String, tokio::sync::oneshot::Receiver<anyhow::Result<Vec<hw::ContextSnapshot>>>>,
    /// When the next cleanup (`work_cleanup`) runs.
    cleanup: Instant,
    /// What the checks of return grants last ran under.
    inputs: Option<WorkInputs>,
    /// Those inputs changed: every return grant (`collab_result_pass`) is
    /// to be checked again.
    recheck_grants: bool,
    /// The sign-ins launches wait on (designs/agent-auth.md §4).
    sign_ins: agent_auth_bridge::SignIns,
    /// What resolves a `credentials` launch's credential and its
    /// session's refreshes (`cred_launch`; tests set their own).
    pub(super) creds: crate::runtime::cred_launch::Resolver,
    /// The delegated clock (host-work-v1 §11.6), beside the store whose
    /// `clock` table holds its record: built once the store is open. While it
    /// is `None`, as with a damaged record, tasks wait.
    clock: Option<HostClock>,
    /// When the clock next takes a reading (`clock_pass`).
    clock_due: Instant,
    /// The store was asked whether it holds an open task
    /// (`ensure_clock`, no device list pinned).
    clock_checked: bool,
    /// When the next reading of `D` is due outside the scheduling pass
    /// (`take_reading`).
    read_due: Instant,
    /// The host's control feeds (design I.5.5): loaded from the store for
    /// the pinned device list before the start's recovery and any
    /// dispatch.
    pub(super) feeds: crate::runtime::delegated::feeds::Feeds,
    /// The device list's head (`seq`, hash) the pending control records
    /// were last applied again at (`feeds_reverify`): none since the feeds
    /// loaded, so once at start.
    reverified: Option<(u64, atem_client::encoding::Hash32)>,
    /// Pending control records a re-verification applied, their effects
    /// written with them, kept for Task 36's acknowledgments
    /// (`keep_reapplied`).
    reapplied: Vec<crate::runtime::delegated::feeds::Reapplied>,
    /// What control records' effects asked of the bridge once their
    /// transaction committed, not carried out yet (`effects_pass`); host
    /// senders' device-list effects add theirs (`host_senders_pass`).
    followups: Vec<crate::runtime::delegated::effects::Followup>,
    /// The identity and committed device-list head (`seq`, hash) host
    /// senders' device-list effects were last written up to
    /// (`host_senders_pass`): a pass where neither moved reads nothing.
    host_applied: Option<(HostTarget, u64, atem_client::encoding::Hash32)>,
    /// Host senders' mailbox's pass state, and the native mailbox's (
    /// designs/offline-tasks.md §3.2): the identity whose store has its
    /// tables, when its waiting objects were judged again and its records
    /// pruned (`delegated/mail_pass.rs`).
    mail: delegated_mail_pass::MailState,
    native_mail: delegated_mail_pass::MailState,
    /// A retired store's owed mailbox dones, as read for the identity
    /// whose store is loaded (Astation's answer (b), #120 7808168877;
    /// `delegated/retired_dones.rs`).
    retired: delegated_mail_pass::RetiredState,
    /// When the sending host's outbox last pruned its final rows' bytes.
    outbox_pruned_at: Option<Instant>,
    /// How many times the host encryption key file changed in this run (a
    /// rotation's promotion, a retirement): the keys this host accepts may
    /// have, so the waiting objects are judged again.
    host_keys_changed: u64,
    /// What the host key pass last brought the key file to (`host_key_pass`).
    host_key_checked: Option<HostKeyChecked>,
    /// What each mailbox keeps at most (`mailbox_store::Limits`; tests
    /// lower them).
    mail_limits: crate::runtime::delegated::mailbox_store::Limits,
    /// Admission's rows and reports that failed, by key: their tries in a
    /// row so far and when the first of them failed, on the session host's
    /// monotonic clock (reviews M2, N2: one is settled after a bound of
    /// both). This store's: cleared when another opens.
    admit_failures: HashMap<String, (u32, u64)>,
    /// The native inbox's rows admission failed to decide, by row number,
    /// as [`Work::admit_failures`] (designs/offline-tasks.md §3.3). This
    /// store's.
    native_admit_failures: HashMap<i64, (u32, u64)>,
    /// Something a held native inbox row waits on may have changed (an
    /// early stop taken or pruned, a task stored): held rows are decided
    /// again on the next pass, else only every few seconds
    /// (`admit_native.rs`, row 6 review M4).
    native_held_due: bool,
    /// When held native rows were last decided (the session host's
    /// monotonic clock, ms).
    native_held_at: Option<u64>,
    /// The mailbox whose `mailbox_sync` went last on the link: with both
    /// waiting, the other goes first (`mail_outgoing`: rule 8's one live
    /// sync per link, shared).
    mail_sync_last: Option<crate::runtime::delegated::mailbox::MailboxKind>,
    /// The mailbox committed objects since admission last ran: it runs on
    /// the next pass (review L1; else on the scheduling pass's cadence).
    admit_due: bool,
    /// The mailbox kept an object since the sending host's results were
    /// last judged: judged on the next pass (else once a minute,
    /// `results_pass`).
    results_due: bool,
    /// When the kept results were last judged.
    results_drained_at: Option<Instant>,
    /// Acknowledgments whose `sent` mark failed to write, and those the
    /// shared builder refused, in this run (their log lines: the first,
    /// then at powers of two).
    ack_failures: u64,
    ack_unbuilt: u64,
    /// Why a result a reader would refuse wasn't sent (`workspace_list` or
    /// `workspace_browse` answered `busy`), by op and reason, and when
    /// runtime.log last said so (`answer_unsent`).
    answers_unsent: HashMap<String, Instant>,
    /// The control state this host keeps (ruling T35d, A), as the store's
    /// open found it (`read_kept`); none while there is no store.
    kept: Option<KeptControls>,
    /// The channels that follow the activity list, by attachment
    /// (`delegated_activity_pass`).
    followers: HashMap<String, delegated_activity_pass::Follower>,
    /// The schedules as the store has them (`delegated_schedules_pass`); none
    /// until first needed, and after an error.
    schedules: Option<Vec<crate::runtime::delegated::schedules::Scheduled>>,
    /// The channels that follow the schedules, by attachment, each with them
    /// as it was last told.
    schedule_followers: HashMap<String, Vec<items::Schedule>>,
    /// The schedules that can't be told, which runtime.log has said.
    schedules_untold: std::cell::RefCell<HashSet<String>>,
    /// The run's control-alert tally the feed stores count into (it
    /// outlives a store loaded again: ruling T33c, N3).
    alert_tally: crate::runtime::delegated::feeds::AlertTally,
    /// What this run delivered of the interrupt intents (memory only: a
    /// restart delivers once more to a turn still current; design I.5.7).
    intents: crate::runtime::delegated::intents::Runs,
    /// Debug builds: host-work's scheduling passes (and the stops without a list) so
    /// far, for the state dump (a test waits for passes, not ticks).
    #[cfg(debug_assertions)]
    pub(super) passes: u64,
    /// Tests: the test sets the start view's standings itself, in place of
    /// the control feeds.
    #[cfg(test)]
    controls_stood_in: bool,
    /// Tests: the steps the start's recovery of the tasks took
    /// (`recover_delegated`), in their order.
    #[cfg(test)]
    recovery: Vec<delegated_recovery::RecoveryStep>,
    /// Tests: the detail each delegated launch failed with before its
    /// spawn (production only logs it).
    #[cfg(test)]
    failed_before_spawn: HashMap<String, &'static str>,
    /// Tests: channels' attachments and their current authority, beside
    /// the r9 engine's (`work_authority`, `work_attachments`).
    #[cfg(test)]
    channels: Vec<(String, Authority)>,
    /// Tests: each `activity_changed` with its attachment, as it was handed
    /// to the r9 engine.
    #[cfg(test)]
    changes_sent: Vec<(String, items::Entry)>,
    /// Tests: each `schedule_changed` the same way.
    #[cfg(test)]
    schedules_sent: Vec<(String, items::Schedule)>,
    /// Tests: each ack as it was handed to the link (its results' record
    /// ids) with the principals the r9 engine held attachments of then.
    #[cfg(test)]
    acks_handed: Vec<(Vec<String>, Vec<String>)>,
    /// Tests: each ack as it was handed to the link (its results' record
    /// ids) with the session host's remote principals then (attachments,
    /// leases, accepted work, `control`): a fenced one is none of them.
    #[cfg(test)]
    acks_remote: Vec<(Vec<String>, Vec<String>)>,
}

/// Whose control state the host keeps (ruling T35d, A): every store keeps
/// one, and the service refusals for it (a `hello`'s `busy`, host work's)
/// apply where there is a store, for this host's identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum KeptControls {
    /// The open store's, bound to this identity.
    Of(HostTarget),
    /// A store that exists and can't be opened or read: fail closed.
    Unreadable,
}

impl State {
    pub(super) fn open(journal: &Path, available: bool) -> Self {
        let dir = journal
            .parent()
            .and_then(Path::parent)
            .unwrap_or(journal)
            .to_path_buf();
        // Sign-ins' private directories a run that stopped left behind
        // (designs/agent-auth.md §4): nothing of a sign-in survives it.
        crate::runtime::agent_auth::clear_private_dirs(
            &journal.parent().unwrap_or(journal).join("sign-in"),
        );
        // Every background read of the workspaces: one deadline, one bound
        // on those given up.
        let budget = crate::runtime::workspace_launch::JobBudget::default();
        Self {
            available,
            dir,
            config: Config::default(),
            store: None,
            error: false,
            config_problems: Vec::new(),
            config_read: false,
            workspaces: None,
            workspaces_error: None,
            store_retry: None,
            facts: std::sync::Mutex::new(crate::runtime::workspace_launch::DirFactsCache::new(
                budget.clone(),
            )),
            browses: workspace_requests::BrowseCache::new(budget.clone()),
            lists: workspace_requests::ListReads::new(budget),
            roots: std::sync::Mutex::new(None),
            preparing: Default::default(),
            creates: HashMap::new(),
            lifecycle: Default::default(),
            workspaces_status: None,
            status_at: Instant::now(),
            status_due: true,
            #[cfg(test)]
            expiry_now: None,
            #[cfg(test)]
            free_gb: None,
            refresh: Instant::now(),
            scheduled: Instant::now(),
            recovered: false,
            pending: HashMap::new(),
            launches: VecDeque::new(),
            context_jobs: HashMap::new(),
            cleanup: Instant::now(),
            inputs: None,
            recheck_grants: true,
            sign_ins: Default::default(),
            creds: crate::runtime::cred_launch::host_resolver(),
            // Constructed once the store is open (`ensure_clock`).
            clock: None,
            clock_due: Instant::now(),
            clock_checked: false,
            read_due: Instant::now(),
            feeds: crate::runtime::delegated::feeds::Feeds::Unloaded,
            reverified: None,
            reapplied: Vec::new(),
            followups: Vec::new(),
            host_applied: None,
            mail: Default::default(),
            native_mail: Default::default(),
            retired: Default::default(),
            outbox_pruned_at: None,
            host_keys_changed: 0,
            host_key_checked: None,
            mail_limits: Default::default(),
            admit_failures: HashMap::new(),
            native_admit_failures: HashMap::new(),
            native_held_due: true,
            native_held_at: None,
            mail_sync_last: None,
            admit_due: true,
            results_due: true,
            results_drained_at: None,
            ack_failures: 0,
            ack_unbuilt: 0,
            answers_unsent: HashMap::new(),
            kept: None,
            followers: HashMap::new(),
            schedules: None,
            schedule_followers: HashMap::new(),
            schedules_untold: Default::default(),
            alert_tally: Default::default(),
            intents: Default::default(),
            #[cfg(debug_assertions)]
            passes: 0,
            #[cfg(test)]
            controls_stood_in: false,
            #[cfg(test)]
            recovery: Vec::new(),
            #[cfg(test)]
            failed_before_spawn: HashMap::new(),
            #[cfg(test)]
            channels: Vec::new(),
            #[cfg(test)]
            changes_sent: Vec::new(),
            #[cfg(test)]
            schedules_sent: Vec::new(),
            #[cfg(test)]
            acks_handed: Vec::new(),
            #[cfg(test)]
            acks_remote: Vec::new(),
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        for p in self.pending.values() {
            p.permit.store(false, Ordering::SeqCst);
        }
    }
}

impl HostBridge {
    /// Hosting is on whenever the host has a pinned device list: no
    /// setting turns it off. A receipt database fault stops it until a
    /// restart (`work_fail`); a store that couldn't be opened holds it
    /// until an open succeeds (tried again every minute, `work_config`).
    pub fn hosting_enabled(&self) -> bool {
        self.list_pinned() && !self.work.error && self.work.store_retry.is_none()
    }

    /// The launches to start now. A host without a pinned list and a
    /// receipt database fault, which lasts until a restart (`work_fail`),
    /// fence a launch that has not started. Fences are evaluated first, so
    /// what changed while it waited is not started on the old approval (a
    /// fenced one is handed out to fail at its guard).
    pub fn take_remote_launches(&mut self) -> Vec<RemoteLaunch> {
        if self.work.launches.is_empty() {
            return Vec::new();
        }
        #[cfg(debug_assertions)]
        if crate::runtime::test_hooks::launches_held() {
            return Vec::new();
        }
        self.work_fence_launches();
        // A launch that isn't fenced: the check at the spawn boundary
        // (design I.4.3, "Launches").
        let delegated = self.delegated_handouts();
        let (mut ready, mut waiting, mut failed) = (Vec::new(), VecDeque::new(), Vec::new());
        for launch in self.work.launches.drain(..) {
            match delegated.get(&launch.request_id) {
                Some(delegated_launches::Handout::Now) => ready.push(launch),
                Some(delegated_launches::Handout::Wait(_)) => waiting.push_back(launch),
                Some(delegated_launches::Handout::Fail(detail)) => {
                    failed.push((launch.request_id, *detail))
                }
                None => ready.push(launch),
            }
        }
        self.work.launches = waiting;
        for (id, detail) in failed {
            self.launch_failed_before_spawn(&id, detail);
        }
        ready
    }

    /// Launch `order`, its record reserved, handed to the launcher in its
    /// workspace `ws` (its permit `permit`; `delegated`, its record, guard
    /// and check at the spawn boundary: [`HostBridge::delegated_launch`]):
    /// a scoped caller's keeps its workspace's repo hashed (its check at
    /// the spawn boundary compares it); every other launch gets the guard
    /// that checks, at the spawn, the profile as approved and its workspace
    /// still the same directory at the same place, of the same repo and
    /// agent configuration decision.
    fn hand_launch(
        &mut self,
        order: LaunchOrder,
        ws: ResolvedWorkspace,
        delegated: Option<(
            crate::runtime::delegated::start::StartLaunch,
            super::super::adopt::SpawnGuard,
            super::super::adopt::PreSpawnCheck,
        )>,
        permit: Arc<AtomicBool>,
    ) {
        let (guard, check, delegated) = match delegated {
            Some((launch, guard, check)) => (guard, Some(check), Some(launch)),
            None => {
                let (flag, approved, at, dir, deadline) = (
                    permit.clone(),
                    order.profile.clone(),
                    ws.clone(),
                    self.work.dir.clone(),
                    order.expires_at,
                );
                let guard: super::super::adopt::SpawnGuard = Arc::new(move || {
                    flag.load(Ordering::SeqCst)
                        && host_now().wall_ms < deadline
                        && crate::runtime::workspace_launch::still_approved(&dir, &approved, &at)
                });
                (guard, None, None)
            }
        };
        let launch = RemoteLaunch {
            request_id: order.request_id.clone(),
            profile: order.profile.clone(),
            workspace: ws.clone(),
            named: order.named.clone(),
            place: self.place_in(
                &order.status.session_id,
                ws.repo.as_deref(),
                order.named.as_deref(),
            ),
            session_id: order.status.session_id.clone(),
            process_gen: order.status.process_gen.clone(),
            guard,
            check,
            auth: order.auth,
            model: order.model.clone(),
            after_sign_in: false,
            private: self.sign_in_root(),
            managed: self.managed_settings(),
            creds: self.cred_resolver(),
        };
        self.work.pending.insert(
            order.request_id.clone(),
            PendingLaunch {
                attachment: order.attachment,
                control_gen: order.control_gen,
                principal: order.principal,
                profile: order.profile,
                workspace: ws,
                expires_at: order.expires_at,
                permit,
                delegated: delegated.map(|d| Self::delegated_pending(d, &launch)),
                signing_in: false,
            },
        );
        self.work.launches.push_back(launch);
    }

    /// The runtime refused to start launch `request_id` (`why`: the
    /// live-session limit, a restart): it failed, nothing was started.
    pub fn launch_refused(&mut self, request_id: &str, why: String) {
        self.remote_launched_with(request_id, LaunchState::Failed, Some(&why));
    }

    pub fn remote_launched(&mut self, request_id: &str, state: LaunchState) {
        self.remote_launched_with(request_id, state, None);
    }

    /// Launch `request_id` reached `state`, its record saying so with
    /// `detail` for a `failed` one (`host_launch_query` shows it: a fixed
    /// text naming no path; one not of a detail's form is left out).
    fn remote_launched_with(&mut self, request_id: &str, state: LaunchState, detail: Option<&str>) {
        if self.work.pending.remove(request_id).is_none() {
            // Fenced when the host's identity changed: its record went
            // aside with the old database (`work_store_ready`).
            return;
        }
        let result = (|| -> anyhow::Result<()> {
            let store = self
                .work
                .store
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("no work store"))?;
            let mut record = store
                .launch(request_id)?
                .ok_or_else(|| anyhow::anyhow!("missing launch"))?;
            // A start failure can follow a delivered worker Start. Never retry it.
            record.status.state = state;
            record.status.detail = detail
                .filter(|d| state == LaunchState::Failed && hw::failure_detail_ok(d))
                .map(str::to_string);
            store.save_launch(&record)
        })();
        if result.is_err() {
            self.work_fail();
        }
    }

    /// A receipt database fault: a write's outcome may be unknown, so
    /// hosting stays off until a restart (like a halted session journal).
    fn work_fail(&mut self) {
        if !self.work.error {
            eprintln!(
                "atem runtime: agent hosting stopped: its receipt database ({}) failed; run `atem runtime restart`",
                self.dir
                    .parent()
                    .unwrap_or(&self.dir)
                    .join("host-work.sqlite")
                    .display()
            );
        }
        self.work.error = true;
        self.r9.enable_host_work(false);
        // Launches that haven't started are fenced, remote and local: this
        // pause lasts until a restart, so none can wait it out.
        for p in self.work.pending.values() {
            p.permit.store(false, Ordering::SeqCst);
        }
    }

    pub(super) fn work_config(&mut self) {
        if !self.work.available {
            return;
        }
        // A store that couldn't be opened is tried again only after a
        // minute, with or without a list (row 7's review, M3), so a store
        // another process holds locked never stalls every pass.
        let held_back = self
            .work
            .store_retry
            .as_ref()
            .is_some_and(|(_, retry)| Instant::now() < *retry);
        // A list pinned since the last read (`atem pair` on a running
        // runtime): the host hosts from this pass on, so its store opens
        // now, not at the next second's read.
        let opens =
            self.work.store.is_none() && !self.work.error && !held_back && self.list_pinned();
        if !opens && Instant::now() < self.work.refresh {
            return;
        }
        self.work.refresh = Instant::now() + Duration::from_secs(1);
        // The file is read tolerantly: one mistake never turns the host
        // off. What holds is in use; what doesn't is skipped, logged when
        // it first appears and shown by `atem status`.
        let loaded = Config::load(&self.work.dir);
        for problem in &loaded.problems {
            if !self.work.config_problems.contains(problem) {
                eprintln!("atem runtime: runtime.toml: {problem}");
            }
        }
        self.work.config_problems = loaded.problems;
        self.work.config_read = true;
        let config = loaded.config;
        // The folders this load checked on disk, for this pass's lookups
        // (`work_roots`).
        *self
            .work
            .roots
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((config.folders.clone(), loaded.roots));
        // What the start check reads, as it loaded (Decision 16).
        self.start_view().config = config.clone();
        self.work.config = config;
        // On a host with a pinned list (hosting on) the store opens, made
        // if need be; one that exists opens without a pinned list too, so a
        // control state it keeps loads (ruling T35d, A).
        let state = self.dir.parent().unwrap_or(&self.dir).to_path_buf();
        let exists = state.join("host-work.sqlite").exists();
        let pinned = self.list_pinned();
        let wanted = pinned || exists;
        if wanted && !held_back && self.work.store.is_none() && !self.work.error {
            match Store::open(&state) {
                Ok(store) => {
                    if self.work.store_retry.take().is_some() {
                        eprintln!("atem runtime: the host-work store opened");
                    }
                    self.read_kept(&store);
                    self.work.store = Some(store);
                    // Admission's failure counts are a store's (its rows'
                    // numbers; review N2).
                    self.work.admit_failures.clear();
                    self.work.native_admit_failures.clear();
                }
                Err(error) => {
                    // No revocation can be read here, whether the store was
                    // there or couldn't be made: a service is refused.
                    self.work.kept = Some(KeptControls::Unreadable);
                    // Nothing was written, so it is tried again after a
                    // minute, and said once per reason. With a pinned list,
                    // hosting and the delegated clock (which unlock custody
                    // dates its copies on) wait for it.
                    let why = format!("{error:#}");
                    if self
                        .work
                        .store_retry
                        .as_ref()
                        .is_none_or(|(said, _)| *said != why)
                    {
                        eprintln!(
                            "atem runtime: the host-work store ({}) can't be opened ({why}); {}tried again every minute",
                            state.join("host-work.sqlite").display(),
                            if pinned {
                                "agent hosting and the delegated clock wait for it, "
                            } else {
                                ""
                            }
                        );
                    }
                    self.work.store_retry = Some((why, Instant::now() + STORE_RETRY));
                }
            }
        }
        self.r9
            .enable_host_work(self.hosting_enabled() && self.work.store.is_some());
    }

    /// `runtime.toml` as this runtime uses it (`atem status`'s `Folders:`
    /// and `runtime.toml:` lines): the folders in use and what its last
    /// read skipped; none before the first read.
    pub fn host_config_status(&self) -> Option<crate::runtime::protocol::HostConfigStatus> {
        self.work
            .config_read
            .then(|| crate::runtime::protocol::HostConfigStatus {
                folders: self.work.config.folders.clone(),
                problems: self.work.config_problems.clone(),
            })
    }

    /// The host's device list while it is open and serving (pinned, opened,
    /// with its channel key; not held, frozen or faulted): the only list a
    /// task is admitted on (design I.1.3).
    pub(super) fn open_list(&self) -> Option<&atem_client::membership::Membership> {
        match (&self.membership, &self.membership_error, &self.host_key) {
            (Some(m), None, Some(_))
                if !m.unpaired()
                    && !m.is_frozen()
                    && m.held().is_none()
                    && m.faulted().is_none() =>
            {
                Some(m.membership())
            }
            _ => None,
        }
    }

    /// The host's control state can't be checked for services (ruling
    /// T32b; T35d): where this host keeps one (`KeptControls`, A), the
    /// feeds aren't loaded, don't read, or were never read in full (B), or
    /// the receipt database faulted (no page applies until a restart, so
    /// the committed standings may be stale: damage loosens nothing)
    /// (tests: and no control view stands in for them). A service's
    /// revocation, hold and coverage are unknown then. A host that keeps
    /// none refuses nothing for it.
    pub(super) fn controls_unchecked(&self) -> bool {
        if self.controls_stood_in() || self.work.kept.is_none() {
            return false;
        }
        if self.work.error {
            return true;
        }
        // Another identity's store: this identity never read its feed
        // (ruling T35e).
        if self.kept_elsewhere() {
            return true;
        }
        match &self.work.feeds {
            Feeds::Loaded(feeds) => feeds.never_read(),
            _ => true,
        }
    }

    /// The control state kept is this identity's own (only that one loads).
    pub(super) fn kept_here(&self) -> bool {
        matches!(&self.work.kept, Some(KeptControls::Of(identity)) if *identity == self.work_host())
    }

    /// The control state kept is another identity's (a re-verify or a
    /// re-pair since, its store not replaced yet: hosting does that when on).
    /// This identity never read its feed, so its services wait for its own
    /// store and that store's first complete read (ruling T35e: revoke is
    /// final).
    pub(super) fn kept_elsewhere(&self) -> bool {
        matches!(&self.work.kept, Some(KeptControls::Of(identity)) if *identity != self.work_host())
    }

    /// Whose control state the store that just opened keeps: before any
    /// service's `hello` ([`HostBridge::sync_services`]).
    pub(super) fn read_kept(&mut self, store: &Store) {
        self.work.kept = Some(match store.bound() {
            Ok(Some(identity)) => KeptControls::Of(identity),
            // Not bound yet: bound to this identity at its first use.
            Ok(None) => KeptControls::Of(self.work_host()),
            Err(_) => KeptControls::Unreadable,
        });
    }

    /// Tests: the test sets the start view's standings in place of the
    /// control feeds (`State::controls_stood_in`). The feeds still load
    /// then, but don't publish their load or tell the view they don't read.
    /// Never in a build.
    fn controls_stood_in(&self) -> bool {
        #[cfg(test)]
        return self.work.controls_stood_in;
        #[cfg(not(test))]
        false
    }

    /// The host's control feeds (design I.5.5; Task 21 review m8):
    /// loaded from the bound store for the pinned device list before the
    /// start's recovery and any dispatch, their standings published into
    /// the start view then and at each commit (Decision 16); their own
    /// Station's origin kept current (the link's: positions name it only).
    /// A stored control state that doesn't read leaves them damaged: no
    /// remote sender's task starts (fail closed) until a start reads it. A new
    /// host identity moves the store aside, and the next store loads empty.
    fn ensure_feeds(&mut self) {
        let own = self
            .station
            .as_ref()
            .and_then(|station| station.link())
            .and_then(|link| link.origin.clone());
        match &mut self.work.feeds {
            Feeds::Loaded(feeds) => {
                feeds.set_own_origin(own);
                return;
            }
            Feeds::Damaged => return,
            Feeds::Unloaded => {}
        }
        let (Some(store), Some(m)) = (self.work.store.as_ref(), self.membership.as_ref()) else {
            return;
        };
        // The results owed the Station too (Task 36).
        let loaded =
            FeedStore::load(store, m.membership()).and_then(|feeds| feeds.with_acks(store));
        let stood_in = self.controls_stood_in();
        match loaded {
            Ok(mut feeds) => {
                for line in feeds.take_lines() {
                    eprintln!("{line}");
                }
                feeds.set_own_origin(own);
                feeds.set_alert_tally(self.work.alert_tally.clone());
                feeds.set_publisher(standings_publisher(&self.start_view));
                if !stood_in {
                    feeds.publish();
                    self.start_view().controls_damaged = false;
                }
                self.work.feeds = Feeds::Loaded(Box::new(feeds));
                // Its pending records applied again once, at the next
                // re-verification (`feeds_reverify`).
                self.work.reverified = None;
                // The store keeps a control state of this identity now.
                self.work.kept = Some(KeptControls::Of(self.work_host()));
            }
            Err(error) => {
                eprintln!(
                    "atem runtime: the stored control state doesn't read ({error:#}); no remote sender's task starts until it is repaired"
                );
                if !stood_in {
                    // Never an earlier state's standings in their place
                    // (Task 32 review m5): services are unchecked meanwhile.
                    let mut view = self.start_view();
                    view.standings.clear();
                    view.controls_damaged = true;
                }
                self.work.feeds = Feeds::Damaged;
                self.work.kept = Some(KeptControls::Of(self.work_host()));
            }
        }
    }

    /// The control feeds' due work outside a record's transaction
    /// (evidence counted in memory, written once a minute; hourly alert
    /// lines), and their `runtime.log` lines.
    fn feeds_tick(&mut self) {
        let State {
            feeds: Feeds::Loaded(feeds),
            store: Some(store),
            ..
        } = &mut self.work
        else {
            return;
        };
        // A write that fails is tried again at the next pass; the evidence
        // stays counted in memory meanwhile.
        let _ = feeds.tick(store);
        for line in feeds.take_lines() {
            eprintln!("{line}");
        }
    }

    /// The admission record of a task `a` sends now (design I.4.1): `busy`
    /// with no open device list, and for a service while the control state
    /// can't be checked (ruling T32b); `forbidden` for a browser grant whose
    /// issuer the list doesn't name. Nothing is stored.
    fn admission(&self, a: &Sender) -> Result<Admission, &'static str> {
        let list = self.open_list().ok_or("busy")?;
        let Some(authority) = a.remote() else {
            return Ok(Admission::for_local(list.head().seq));
        };
        if self.controls_unchecked()
            && crate::runtime::delegated::active_service(&authority.name(), list).is_some()
        {
            return Err("busy");
        }
        Admission::freeze(authority, list).ok_or("forbidden")
    }

    /// A new task of `a`, admitted as `admission`, before its checks:
    /// Delivered, its repo its session's workspace's (fixed at launch;
    /// `""`: none, or not read yet, and then the task isn't admitted). `work_enqueue`'s, a native's mailbox task's, a
    /// rollback task's (`work_interrupt` with `rollback`) and a delivery's.
    fn new_work_record(
        &self,
        a: &Sender,
        admission: Admission,
        digest: String,
        task: &hw::WorkTask,
    ) -> WorkRecord {
        let mut record = WorkRecord::new(admission, a.owner(), None, task.clone(), digest);
        if let Some(agent) = record.agent.clone() {
            self.record_agent(&mut record, agent);
        }
        record
    }

    /// The checks a new task of `a` faces before it is stored, as
    /// `work_enqueue` makes them (host-work-v1 §4 "Enqueue"): the
    /// session at its process generation and the sender's right to send it
    /// a task (`work_allowed`, `forbidden`); the deadline within the task
    /// lifetime from `wall` and, for a browser grant, within the grant's
    /// (`invalid_request`: so its task's deadline ends it by the grant's
    /// expiry). Nothing is stored.
    fn admit_new_task(
        &self,
        record: &WorkRecord,
        a: &Sender,
        sessions: &BTreeMap<SessionId, BrokerSession>,
        wall: u64,
    ) -> Result<(), HostWorkError> {
        if !self.work_allowed(record, a, sessions) {
            return Err("forbidden".into());
        }
        let expires_at = record.task.expires_at;
        let outlives_grant = a.is_browser()
            && record
                .delegated
                .grant_expires_at
                .is_none_or(|grant| expires_at > grant);
        if expires_at <= wall
            || expires_at > wall.saturating_add(hw::MAX_LIFETIME_MS)
            || outlives_grant
        {
            return Err("invalid_request".into());
        }
        Ok(())
    }

    /// Stores `record`, a new task that passed [`HostBridge::admit_new_task`],
    /// durable before the reply, with its admission record.
    fn store_new_task(&self, record: &WorkRecord) -> Result<(), HostWorkError> {
        self.work
            .store
            .as_ref()
            .ok_or("busy")?
            .enqueue(record)
            .map_err(crate::runtime::store_busy::store_busy("enqueue"))?;
        Ok(())
    }

    fn work_host(&self) -> HostTarget {
        let ctx = self.host.context();
        HostTarget {
            account_id: ctx.account_id.clone(),
            atem_device_id: ctx.atem_device_id.clone(),
            host_trust_gen: ctx.host_trust_gen,
        }
    }

    fn work_authority(&mut self, attachment: &str) -> Option<Sender> {
        if !attachment.is_empty() && attachment == self.local_attachment() {
            return self.local_healthy().then_some(Sender::Local);
        }
        #[cfg(test)]
        if let Some((_, a)) = self.work.channels.iter().find(|(att, _)| att == attachment) {
            return Some(Sender::Remote(Box::new(a.clone())));
        }
        self.r9_call(|r9, parts| r9.current_work_authority(attachment, parts))
            .map(|authority| Sender::Remote(Box::new(authority)))
    }

    /// The attachments a sender may be on now: the runtime's own (`local`),
    /// then each r9 channel's.
    fn work_attachments(&self) -> Vec<String> {
        let local = Some(self.local_attachment().to_string()).filter(|a| !a.is_empty());
        #[allow(unused_mut)]
        let mut attachments: Vec<String> = local
            .into_iter()
            .chain(self.r9.attachments().into_iter().map(|(a, _)| a))
            .collect();
        #[cfg(test)]
        attachments.extend(self.work.channels.iter().map(|(a, _)| a.clone()));
        attachments
    }

    /// Whether `authority` may see `profile` (with `launch`, launch it):
    /// the `launch` op, and a scope covering this
    /// host (a `sessions` scope covers no profile, nor an empty `groups`
    /// one). A profile names no group: a `groups` scope bounds the
    /// workspaces a launch may use (`resolve_workspace`), not the profiles.
    fn profile_allowed(&self, profile: &Profile, authority: &Sender, launch: bool) -> bool {
        let host = &self.host.context().atem_device_id;
        (!launch || authority.remote().is_none_or(|a| profile.permits(a)))
            && authority
                .remote()
                .and_then(|a| a.scope.as_ref())
                .is_none_or(|scope| {
                    scope.sessions.is_none()
                        && scope.groups.as_ref().is_none_or(|p| !p.is_empty())
                        && scope
                            .hosts
                            .as_ref()
                            .is_none_or(|hosts| hosts.contains(host))
                })
    }

    /// Whether `a` may send `record`'s new task to its target: a session on
    /// this host at the target's process generation, its launch record read
    /// (so the task records its group), or an address on this host; and
    /// `a`'s right to send it there ([`HostBridge::task_in_scope`]).
    fn work_allowed(
        &self,
        record: &WorkRecord,
        a: &Sender,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> bool {
        let there = record.agent.as_ref().is_none_or(|agent| {
            SessionId::parse(&agent.session_id)
                .and_then(|id| sessions.get(&id))
                .is_some_and(|s| s.process_gen == agent.process_gen)
                && self.repos.repo_of(&agent.session_id).is_some()
        });
        there && self.task_in_scope(record, a)
    }

    /// Whether `a` may send `record`'s new task where it goes: this host, and
    /// what its scope covers ([`may_send_task`] of [`StartTask::reaches`]).
    fn task_in_scope(&self, record: &WorkRecord, a: &Sender) -> bool {
        let host = self.work_host();
        let task = StartTask::of(record);
        let (session, group) = task.reaches(&self.groups());
        record.task.target.host() == &host
            && a.remote()
                .is_some_and(|a| may_send_task(a, &host.atem_device_id, session, group.as_deref()))
    }

    /// The launch repo a task to `sid` is recorded with: its session's
    /// (`""` when it has none, ruling R10, or isn't known).
    fn session_task_repo(&self, sid: &str) -> String {
        self.repos.key_of(sid).unwrap_or_default().to_string()
    }

    /// Whether `repo`, a task's recorded launch repo, is still its
    /// session's `sid`: the same key, or `""` for a session recorded with
    /// none; false while the session's repo isn't known.
    fn session_repo_is(&self, sid: &str, repo: &str) -> bool {
        self.repos
            .repo_of(sid)
            .is_some_and(|key| key.unwrap_or_default() == repo)
    }

    /// Whether `a`'s scope covers the live session `session_id` on
    /// `host_id`: the host, the session and the group it belongs to.
    fn authority_session(&self, a: &Sender, host_id: &str, session_id: &str) -> bool {
        a.in_scope(host_id, session_id, self.group_of(session_id).as_deref())
    }

    /// The `Tasks:` line's data (`atem status`): the tasks that wait for a
    /// decision, on a host with a pinned device list, or while a task is
    /// open. Read from the store as it is; none without one.
    pub fn tasks_status(&self) -> Option<crate::runtime::protocol::TasksStatus> {
        let store = self.work.store.as_ref()?;
        if !self.custody_runs() && !store.has_open_tasks().ok()? {
            return None;
        }
        let undecided = store.undecided_tasks().ok()?;
        Some(crate::runtime::protocol::TasksStatus { undecided })
    }

    /// The delegated clock (host-work-v1 §11.6), when there is one: once a
    /// second while the store is open and healthy, hosting on or not, so its
    /// record goes on (`HostClock::tick` writes it when due).
    fn clock_pass(&mut self) {
        self.ensure_clock();
        let (Some(clock), Some(store)) = (self.work.clock.as_mut(), self.work.store.as_ref())
        else {
            return;
        };
        if self.work.error || Instant::now() < self.work.clock_due {
            return;
        }
        self.work.clock_due = Instant::now() + CLOCK_EVERY;
        clock.tick(store);
    }

    /// The delegated clock, built once the store is open (host-work-v1
    /// §11.6): the tasks' deadlines, the control feeds'
    /// acknowledgments and the Station's time run on it, and unlock
    /// custody's copies (#234: `created_at` and the 24 h keep-alive are
    /// readings of `D`). Only on a host with a pinned device list, or whose
    /// store holds an open task (which still expires on it; a store that
    /// can't say gets one). Once built, it stays for the run.
    fn ensure_clock(&mut self) {
        if self.work.clock.is_some() || self.work.error {
            return;
        }
        let Some(store) = self.work.store.as_ref() else {
            return;
        };
        // Asked once: only a host with a list admits a task.
        if !self.list_pinned()
            && (std::mem::replace(&mut self.work.clock_checked, true)
                || !store.has_open_tasks().unwrap_or(true))
        {
            return;
        }
        self.work.clock = Some(HostClock::load(store));
        self.work.clock_due = Instant::now();
    }

    /// The delegated clock's `D` now: none without a clock, with a damaged
    /// record, or with no reading at all (tasks wait then). Taken
    /// once a scheduling pass, and every 100 ms whatever the pass does,
    /// hosting on or off (Task 19 review M3), into the start view with the
    /// journal's halt.
    fn take_reading(&mut self) -> Option<u64> {
        self.work.read_due = Instant::now() + READ_EVERY;
        let reading = self
            .work
            .clock
            .as_ref()
            .filter(|c| !c.damaged())
            .and_then(|c| c.reading_with_boot());
        let now_d = reading.map(|(n, _)| n.d_ms);
        let halted = self.host.journal_halted();
        let clock = self.work.clock.as_ref().and_then(HostClock::snapshot);
        let mut view = self.start_view();
        view.now_d_ms = now_d;
        view.now_boot = reading.and_then(|(_, boot)| boot);
        view.clock = clock;
        view.halted = halted;
        drop(view);
        now_d
    }

    /// The parts of the start view that follow the scheduling pass: the
    /// device list and `runtime.toml` (which also tell it at commit) and
    /// the host's id.
    fn refresh_start_view(&mut self) {
        self.sync_list_view();
        let host_id = self.host.context().atem_device_id.clone();
        let config = self.work.config.clone();
        let mut view = self.start_view();
        view.host_id = host_id;
        // As `work_config` gave it when it loaded (a pass runs only with a
        // file that loaded and hosting on).
        view.config = config;
    }

    /// At an orderly stop: the Git of the workspaces being created, deleted
    /// or expired killed (none outlives the runtime; the next start settles
    /// what they left), and the delegated clock's last reading written.
    pub(super) fn work_close(&mut self) {
        self.work.preparing.kill_running();
        self.work.lifecycle.kill_running();
        if let (Some(clock), Some(store)) = (self.work.clock.as_mut(), self.work.store.as_ref())
            && !self.work.error
        {
            clock.close(store);
        }
    }

    /// The delegated clock's `atem status` line (`HostClock::status_line`):
    /// while it holds deadlines back, while its record is damaged, and for a
    /// day after a repair or a lowering.
    pub fn clock_status(&self) -> Option<String> {
        self.work.clock.as_ref()?.status_line()
    }

    pub(super) fn work_pass(&mut self, cx: &mut Cx) {
        self.clock_pass();
        // The workspaces' facts read off the pass since the last one, and
        // the lists under way.
        self.dir_facts_pass();
        self.list_reads_pass();
        // What a removal, or the start's settling of the workspaces left
        // preparing, must not run under, as of now.
        self.work
            .lifecycle
            .holds()
            .set_live(self.live_sessions(cx.sessions));
        // The workspaces being created: what ended, the launches waiting
        // for them handed on or failed.
        self.prepare_pass();
        // The workspaces being deleted or expired, and the daily expiry.
        self.lifecycle_pass(cx.sessions);
        if Instant::now() >= self.work.read_due {
            self.take_reading();
        }
        // The host encryption key brought to the committed list (a rotation's promotion, a
        // retirement at its deadline), hosting on or off, before anything
        // of the pass opens mail.
        self.host_key_pass();
        let identity = self.work_host();
        // Hosting is on whenever a device list is pinned. Without one (an
        // unpaired or unverified host, a list that doesn't open) no channel
        // is open and the r9 engine answers every host-work request `busy`;
        // so it does while the store can't be opened (tried again every
        // minute) and after a receipt database fault, until a restart.
        if !self.hosting_enabled() || identity.account_id == UNPAIRED {
            for request in self.r9.take_host_work() {
                self.r9.host_work_reply(
                    &request.attachment,
                    &request.request,
                    Err("busy".into()),
                    self.clock.now(),
                );
            }
            self.work_fence_launches();
            // Fenced launches stop waiting on their sign-ins.
            self.sign_in_pass();
            // A control state this host keeps for its identity loads
            // whatever hosting's state (ruling T35d, A). Never a store moved aside
            // by this pass: another identity's store is replaced by hosting,
            // or by an owner's command that opens the store (ruling T35f,
            // m4), after which this identity's own loads here.
            if self.kept_here() {
                self.ensure_feeds();
                self.host_senders_pass();
                self.feeds_reverify();
            }
            // A stop always wins: what control records' effects asked once
            // they committed is carried out here too.
            self.effects_pass(cx);
            if Instant::now() >= self.work.scheduled {
                self.work.scheduled = Instant::now() + Duration::from_millis(100);
                // A stop always wins: on a host whose device list stopped
                // being pinned while it ran, the deadline's interrupt and
                // every pending intent still run (ruling T26a); host-work
                // dispatches nothing.
                if identity.account_id != UNPAIRED {
                    self.stops_without_a_list(cx);
                }
                // Host senders' receipts owed (the device list's effects
                // change their tasks here too).
                if self.kept_here() {
                    self.mail_receipts();
                }
            }
            return;
        }
        if !self.work_store_ready(&identity) {
            self.work_fail();
            return;
        }
        // The control feeds into the start view before the recovery reads
        // it and before any dispatch (Task 21 review m8), their pending
        // records applied again once loaded and whenever the device list
        // moved (Task 32 review).
        self.ensure_feeds();
        // Host senders' device-list effects after host-work's applied
        // `seq`: at a start, replayed before the recovery below.
        self.host_senders_pass();
        self.feeds_reverify();
        // A load that found the control state damaged (or a new identity's
        // store not loaded yet) closes the services' r9 access at once
        // (ruling T35c).
        self.sync_services(cx);
        if !self.work.recovered {
            // The tasks are recovered after the session journal (design
            // I.6.2 step 2: `SessionHost::recover`, run in this pass before
            // this one), which withdrew host-work's `accepted` attempts.
            if !self.recovered {
                return;
            }
            // A launch whose created workspace never got ready (its record
            // readable and `preparing` or `failed`, or missing) provably
            // never spawned: `failed`, not `outcome_unknown` (review N5;
            // only a `{create}` launch's, `Store::recover`). A row there that
            // can't be read, or records that can't be opened, prove nothing.
            self.workspace_db();
            let records = self.work.workspaces.as_ref().map(|db| db.store());
            let never_ready = |id: &str| {
                records.as_ref().is_some_and(|store| match store.by_id(id) {
                    Ok(Some(row)) => matches!(
                        row.state,
                        atem_client::session::workspace::WorkspaceState::Preparing
                            | atem_client::session::workspace::WorkspaceState::Failed
                    ),
                    Ok(None) => store.has_row(id).is_ok_and(|there| !there),
                    Err(_) => false,
                })
            };
            let recovered = self
                .work
                .store
                .as_ref()
                .unwrap()
                .recover(cx.sessions, &never_ready);
            drop(records);
            if recovered.is_err() {
                self.work_fail();
                return;
            }
            // The tasks, in design I.6.2's order.
            match self.recover_delegated(cx) {
                #[cfg(test)]
                Ok(steps) => self.work.recovery = steps,
                #[cfg(not(test))]
                Ok(_) => {}
                Err(_) => {
                    self.work_fail();
                    return;
                }
            }
            self.work.recovered = true;
        }
        // What control records' effects asked once they committed (design
        // I.5.5), the store recovered.
        self.effects_pass(cx);
        self.feeds_tick();
        // Launches' sign-ins as they stand, before this pass answers.
        self.sign_in_pass();
        for request in self.r9.take_host_work() {
            let reply = self.work_request(&request.attachment, &request.request, cx);
            self.r9.host_work_reply(
                &request.attachment,
                &request.request,
                reply,
                self.clock.now(),
            );
        }
        self.work_fence_launches();
        // Host senders' mail the mailbox committed: every inbox row decided,
        // gate open or not, before anything of this pass is dispatched; on the
        // pass a page committed, else on the scheduling pass's cadence (review
        // L1).
        if self.work.admit_due || Instant::now() >= self.work.scheduled {
            self.work.admit_due = false;
            self.admit_mail(cx);
            // Natives' objects the native mailbox committed (with
            // `host.native_mail`; designs/offline-tasks.md §3.3).
            self.admit_native(cx);
        }
        if Instant::now() >= self.work.scheduled {
            self.work.scheduled = Instant::now() + Duration::from_millis(100);
            let inputs = self.work_inputs(cx.sessions);
            if self.work.inputs.as_ref() != Some(&inputs) {
                self.work.inputs = Some(inputs);
                self.work.recheck_grants = true;
            }
            // The sending host's results back: what came back judged, the
            // replies delivered or kept, before this pass dispatches.
            self.results_pass(cx.sessions);
            let passed = self
                .collab_pass(cx, self.work.recheck_grants)
                .and_then(|looked| {
                    if looked {
                        self.work.recheck_grants = false;
                    }
                    self.collab_reply_pass()
                })
                .and_then(|_| {
                    // Debug builds: held by the test (`hold_host_work`).
                    if crate::runtime::test_hooks::host_work_held() {
                        return Ok(());
                    }
                    self.schedule_work(cx)
                })
                .and_then(|_| self.work_cleanup());
            if passed.is_err() {
                self.work_fail();
            }
            // The receipts owed to host senders, now that this pass has
            // looked at their tasks: one it just took has its reason.
            self.mail_receipts();
            self.tell_schedules(cx.sessions);
        }
        self.activity_pass();
    }

    /// The inputs of the checks of return grants (`WorkInputs`). Its cost
    /// doesn't depend on how many grants there are.
    fn work_inputs(&self, sessions: &BTreeMap<SessionId, BrokerSession>) -> WorkInputs {
        WorkInputs {
            control_gen: self.host.control_gen("local"),
            host: self.work_host(),
            sessions: sessions
                .values()
                .filter(|s| s.is_live())
                .map(|s| (s.id.clone(), s.process_gen.clone()))
                .collect(),
        }
    }

    /// The store, bound to `identity`. One bound to another identity (this
    /// host was verified or paired again since) is moved aside and a new one
    /// started; launches not yet started under the old one are fenced. Never
    /// for a host without an identity ([`UNPAIRED`]): its pairing may only not
    /// have been read, and the records are still the paired host's.
    fn work_store_ready(&mut self, identity: &HostTarget) -> bool {
        if identity.account_id == UNPAIRED {
            return false;
        }
        let Some(store) = self.work.store.as_ref() else {
            return false;
        };
        let account = match store.bound() {
            Ok(Some(bound)) if bound != *identity => bound.account_id,
            Ok(Some(_)) => return store.bind(identity).is_ok(),
            Ok(None) => {
                if store.bind(identity).is_err() {
                    return false;
                }
                // Its first use binds it: the control state it keeps is this
                // identity's from now on, whoever was the host when it was
                // read (ruling T35f, m3).
                if matches!(self.work.kept, Some(KeptControls::Of(_))) {
                    self.work.kept = Some(KeptControls::Of(identity.clone()));
                }
                // Feeds it loaded unbound apply and acknowledge for this
                // identity now (Task 36: only a bound store's do).
                if let Feeds::Loaded(feeds) = &mut self.work.feeds {
                    feeds.bind(identity.clone());
                }
                return true;
            }
            Err(_) => return false,
        };
        for p in self.work.pending.drain().map(|(_, p)| p) {
            p.permit.store(false, Ordering::SeqCst);
        }
        self.work.launches.clear();
        // Launches waiting for a workspace being created went aside with
        // their records: what isn't started isn't, what is goes on (its
        // workspace kept, as any created one).
        self.work.creates.clear();
        self.work.preparing.cancel_all();
        self.work.context_jobs.clear();
        self.work.recovered = false;
        // The next store's own, loaded before its recovery; nothing of this
        // identity's shows meanwhile. What its records applied, and asked of
        // the bridge after, goes with it (Task 33 re-review N4): the new
        // store's tasks are none of theirs.
        self.work.feeds = Feeds::Unloaded;
        self.work.reapplied.clear();
        self.work.followups.clear();
        self.r9.set_revoked_services(HashSet::new());
        if !self.controls_stood_in() {
            self.start_view().standings.clear();
        }
        let store = self.work.store.take().expect("checked above");
        // This account's schedules go on in the new store
        // (designs/messages-and-tasks.md §16.7).
        self.work.schedules = None;
        let schedules = match account == identity.account_id {
            true => store.carried_schedules(),
            false => vec![],
        };
        // The new identity's store keeps a control state from its start,
        // unread until its first complete read (ruling T35d, B: the old
        // identity's revokes are read again from its Station's feed, revoke
        // is final), and replaces the old one in one step (ruling T35f, m1):
        // a failure or a crash never leaves the host with no control state
        // while the old identity's revokes matter.
        let next = store.replace(host_now().wall_ms, |next| {
            crate::runtime::host_work::replace_step("bind")?;
            next.bind(identity)?;
            schedules.iter().try_for_each(|s| next.save_schedule(s))
        });
        self.work.kept = Some(KeptControls::Of(identity.clone()));
        match next {
            Ok((store, aside)) => {
                eprintln!(
                    "atem runtime: agent hosting records of this host's previous identity moved aside to {}",
                    aside.display()
                );
                // The clock is the host's, not the identity's: its record
                // goes on in the new store.
                if let Some(clock) = self.work.clock.as_mut() {
                    clock.moved(&store);
                }
                self.work.store = Some(store);
                // The new store numbers its inbox rows afresh: no failure
                // count of the old one's carries over (review N2).
                self.work.admit_failures.clear();
                self.work.native_admit_failures.clear();
                true
            }
            Err(_) => false,
        }
    }

    fn work_fence_launches(&mut self) {
        let ids: Vec<String> = self.work.pending.keys().cloned().collect();
        for id in ids {
            // Checked at the spawn boundary: hosting §5's fences only; what
            // its sender's authority, its profile and its expiry say is the
            // check's at the spawn boundary, which waits or fails it, never
            // a fence (design I.4.3, "Launches"; `delegated_launches`).
            if self.work.pending[&id].delegated.is_some() {
                if self.delegated_launch_fenced() {
                    self.work.pending[&id].permit.store(false, Ordering::SeqCst);
                }
                continue;
            }
            // Waiting on its sign-in, or let through by one: fenced on its
            // principal, never the channel it came on (designs/agent-auth.md
            // §4).
            if self.work.pending[&id].signing_in {
                self.fence_sign_in_launch(&id);
                continue;
            }
            let attachment = self.work.pending[&id].attachment.clone();
            let authority = self.work_authority(&attachment);
            let p = &self.work.pending[&id];
            // Its sender's authority must hold (the same attachment and
            // principal, the same control generation), and its profile as
            // it was approved; a list no longer pinned fences it.
            let allowed = host_now().wall_ms < p.expires_at
                && self.host.control_gen(&p.principal) == p.control_gen
                && authority.as_ref().is_some_and(|a| {
                    a.name() == p.principal
                        && self.hosting_enabled()
                        && self.work.config.profile(&p.profile.id) == Some(&p.profile)
                        && self.profile_allowed(&p.profile, a, true)
                });
            if !allowed {
                p.permit.store(false, Ordering::SeqCst);
            }
        }
    }

    fn work_request(
        &mut self,
        attachment: &str,
        req: &hw::Request,
        cx: &mut Cx,
    ) -> Result<ResultBody, HostWorkError> {
        if req.host() != &self.work_host() {
            return Err("stale_target".into());
        }
        let a = self.work_authority(attachment).ok_or("unauthorized")?;
        self.work_request_as(attachment, req, a, cx)
    }

    /// [`HostBridge::work_request`] from `a`, the current authority of the
    /// request's `attachment`, once the request names this host.
    fn work_request_as(
        &mut self,
        attachment: &str,
        req: &hw::Request,
        a: Sender,
        cx: &mut Cx,
    ) -> Result<ResultBody, HostWorkError> {
        use hw::Request;
        // A service whose control standing decides: `busy` while it can't
        // be read, `forbidden` once revoked, whatever it asks (design I.5.5
        // step 2, ruling T32b).
        self.service_refused(&a)?;
        let principal = a.name();
        let wall = host_now().wall_ms;
        if let Request::AttachmentPut {
            attachment,
            offset,
            data,
            ..
        } = req
        {
            use base64::Engine;
            if !a.allows(Need::Op(Op::Message))
                || a.is_browser()
                || a.remote()
                    .and_then(|a| a.scope.as_ref())
                    .and_then(|s| s.hosts.as_ref())
                    .is_some_and(|hosts| !hosts.contains(&req.host().atem_device_id))
            {
                return Err("forbidden".into());
            }
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(data)
                .map_err(|_| "invalid_request")?;
            let upload = self.work.store.as_ref().ok_or("busy")?.put_attachment(
                &a.owner(),
                attachment,
                *offset,
                &bytes,
            )?;
            return Ok(ResultBody::Attachment { upload });
        }
        let store = self.work.store.as_ref().ok_or("busy")?;
        match req {
            Request::Profiles { .. } => Ok(ResultBody::Profiles {
                profiles: self
                    .work
                    .config
                    .profiles
                    .iter()
                    .filter(|p| self.profile_allowed(p, &a, true))
                    .map(Profile::info)
                    .collect(),
            }),
            Request::Launch {
                request_id,
                profile_id,
                profile_revision,
                expires_at,
                workspace,
                auth,
                model,
                group_id,
                ..
            } => {
                let p = self
                    .work
                    .config
                    .profile(profile_id)
                    .filter(|p| {
                        p.revision == *profile_revision && self.profile_allowed(p, &a, true)
                    })
                    .cloned()
                    .ok_or("forbidden")?;
                // Its mode and model, as the profile approves them
                // (designs/agent-auth.md §3).
                let unapproved = |u: crate::runtime::agent_auth::Unapproved| HostWorkError {
                    code: "forbidden",
                    detail: Some(u.text().into()),
                };
                let mode = p.auth_mode(*auth).map_err(unapproved)?;
                let launch_model = p.launch_model(model.as_deref()).map_err(unapproved)?;
                let digest = req.launch_digest().ok_or("invalid_request")?;
                if let Some(old) = store
                    .launch(request_id)
                    .map_err(crate::runtime::store_busy::store_busy("launch"))?
                {
                    if old.principal != principal || old.digest != digest {
                        return Err("request_id_reused".into());
                    }
                    return Ok(ResultBody::Launch { launch: old.status });
                }
                if *expires_at <= wall || *expires_at > wall.saturating_add(hw::MAX_LIFETIME_MS) {
                    return Err("invalid_request".into());
                }
                if cx.sessions.values().filter(|s| s.is_live()).count()
                    + self.work.pending.len()
                    + self.work.creates.len()
                    >= crate::session::MAX_LIVE
                {
                    return Err("busy".into());
                }
                let order = LaunchOrder {
                    request_id: request_id.clone(),
                    attachment: attachment.to_string(),
                    control_gen: self.host.control_gen(&principal),
                    principal: principal.clone(),
                    sender: a.clone(),
                    profile: p.clone(),
                    expires_at: *expires_at,
                    digest,
                    status: LaunchStatus {
                        request_id: request_id.clone(),
                        session_id: SessionId::new().to_string(),
                        process_gen: uuid::Uuid::new_v4().to_string(),
                        state: LaunchState::Starting,
                        detail: None,
                    },
                    auth: mode,
                    model: launch_model,
                    named: group_id.clone(),
                };
                // A workspace to create: its launch reserved now, handed to
                // the launcher once the workspace is ready
                // (designs/agent-workspaces.md §4; `workspace_bridge.rs`).
                if let WorkspaceSpec::Create { create } = workspace {
                    return self.launch_create(order, create);
                }
                // Where it runs (designs/agent-workspaces.md §4, §5):
                // checked on disk, its group (read off the pass) in the
                // caller's scope. An existing directory's record may be
                // written here, before the launch is reserved or refused:
                // bookkeeping only.
                let ws = self.resolve_workspace(&a, workspace, group_id.as_deref())?;
                // Codex in a clone whose repo's configuration is off (owner
                // decision 2026-12-12): refused.
                if crate::runtime::workspace_launch::codex_refused(&p.provider, ws.no_repo_config) {
                    return Err(workspace_bridge::forbidden(
                        crate::runtime::workspace_launch::CODEX_REPO_CONFIG_OFF,
                    ));
                }
                let store = self.work.store.as_ref().ok_or("busy")?;
                let permit = Arc::new(AtomicBool::new(true));
                // Checked at the spawn boundary (design I.4.3, "Launches");
                // `busy` for a service whose control state can't be checked
                // (ruling T32b), before the launch is stored.
                let delegated =
                    self.delegated_launch(&a, &p, &ws, group_id.as_deref(), *expires_at, &permit)?;
                store
                    .reserve_launch(&order.record(Some(ws.launched())))
                    .map_err(crate::runtime::store_busy::store_busy("launched"))?;
                let status = order.status.clone();
                self.hand_launch(order, ws, delegated, permit);
                Ok(ResultBody::Launch { launch: status })
            }
            Request::LaunchQuery { request_id, .. } => Ok(ResultBody::Launch {
                launch: self.queryable_launch(&a, request_id)?.status,
            }),
            Request::Enqueue { task, .. } => {
                let digest = hw::digest(
                    &serde_json::to_vec(&(req.host(), task)).map_err(|_| "invalid_request")?,
                );
                if let Some(old) = store
                    .work(&task.task_id)
                    .map_err(crate::runtime::store_busy::store_busy("work"))?
                {
                    if old.principal != principal || old.digest != digest {
                        return Err("request_id_reused".into());
                    }
                    return self.retried(&a, &old);
                }
                let mut record = self.new_work_record(&a, self.admission(&a)?, digest, task);
                self.admit_new_task(&record, &a, cx.sessions, wall)?;
                // A native's early stops its native mailbox kept for this
                // task taken with it (designs/offline-tasks.md §3.5).
                self.store_enqueued_task(&mut record)?;
                item(&record.task.task_id, &record.state)
            }
            // A message to this host's agents (designs/messages-and-tasks.md
            // §4.2), its checks in that order.
            Request::Item(items::Request::MessagePublish { message, .. }) => {
                if a.is_browser() || message.sender != principal {
                    return Err("forbidden".into());
                }
                let digest = hw::digest(
                    &serde_json::to_vec(&(req.host(), message)).map_err(|_| "invalid_request")?,
                );
                if let Some(old) = store
                    .work(&message.message_id)
                    .map_err(crate::runtime::store_busy::store_busy("work"))?
                {
                    if old.principal != principal {
                        return Err("forbidden".into());
                    }
                    if old.digest != digest {
                        return Err("request_id_reused".into());
                    }
                    return self.retried(&a, &old);
                }
                let content = hw::WorkTask {
                    task_id: message.message_id.clone(),
                    workflow_id: message.workflow_id.clone(),
                    target: message.target.clone(),
                    expires_at: message.expires_at,
                    prompt: message.text.clone(),
                    context: message.context.clone(),
                    attachments: vec![],
                    mark: None,
                };
                let mut record = self
                    .new_work_record(&a, self.admission(&a)?, digest, &content)
                    .of_kind(Kind::Message);
                record.created_at = message.created_at;
                // Its lifetime counts from its creation, which the sender's
                // clock may put a minute ahead.
                self.admit_new_task(&record, &a, cx.sessions, wall.max(message.created_at))?;
                if message.created_at > wall.saturating_add(CREATED_AHEAD_MS) {
                    return Err("invalid_request".into());
                }
                self.store_new_task(&record)?;
                item(&record.task.task_id, &record.state)
            }
            // The reply an item's agent submitted, to its sender with
            // current authority (design I.4.5), or the owner.
            Request::ReplyQuery { task_id, .. } => {
                let r = store
                    .work(task_id)
                    .map_err(crate::runtime::store_busy::store_busy("work"))?
                    .ok_or("forbidden")?;
                self.delegated_caller(&a, &r)
                    .map_err(|refused| refused.code())?;
                let reply = crate::runtime::collab::results::load(&store.db, task_id)
                    .map_err(crate::runtime::store_busy::store_busy("query"))?;
                Ok(ResultBody::Reply {
                    reply: reply.map(|row| row.wire()),
                })
            }
            Request::Item(items::Request::WorkQuery { task_id, .. }) => {
                self.item_request(&a, task_id, Some(Kind::Task), None, cx)
            }
            Request::Item(items::Request::WorkCancel { task_id, .. }) => {
                let request_id = uuid::Uuid::new_v4().to_string();
                let cancel = (Decision::Cancel, request_id.as_str());
                self.item_request(&a, task_id, None, Some(cancel), cx)
            }
            Request::Item(items::Request::MessageQuery { message_id, .. }) => {
                self.item_request(&a, message_id, Some(Kind::Message), None, cx)
            }
            Request::Item(items::Request::WorkResume {
                task_id,
                request_id,
                ..
            }) => {
                let resume = (Decision::Resume, request_id.as_str());
                self.item_request(&a, task_id, Some(Kind::Task), Some(resume), cx)
            }
            Request::Item(items::Request::WorkDone {
                task_id,
                request_id,
                ..
            }) => {
                let done = (Decision::Done, request_id.as_str());
                self.item_request(&a, task_id, Some(Kind::Task), Some(done), cx)
            }
            Request::Item(items::Request::WorkInterrupt {
                task_id, rollback, ..
            }) => self.work_interrupt(&a, req.host(), task_id, rollback.as_ref(), wall, cx),
            Request::Item(items::Request::ActivityList {
                group_id, after, ..
            }) => self.activity_list(attachment, &a, group_id.as_deref(), *after),
            // Schedules (designs/messages-and-tasks.md §16).
            Request::Item(items::Request::ScheduleList { .. }) => {
                self.schedule_list(attachment, &a, cx.sessions)
            }
            Request::Item(items::Request::ScheduleGet { schedule_id, .. }) => {
                self.schedule_get(&a, schedule_id, cx.sessions)
            }
            Request::Item(items::Request::SchedulePut {
                schedule_id,
                request_id,
                rev,
                text,
                run_ms,
                timing,
                session,
                ..
            }) => self.schedule_put(
                &a,
                schedule_id,
                request_id,
                *rev,
                (text, *run_ms),
                timing.as_ref(),
                session.as_ref(),
                cx.sessions,
            ),
            Request::Item(items::Request::ScheduleAct {
                schedule_id,
                request_id,
                rev,
                act,
                ..
            }) => self.schedule_act(&a, schedule_id, request_id, *rev, *act, cx.sessions),
            // Agent workspaces (designs/agent-workspaces.md §4, `host.workspaces`):
            // reads under the `launch` op, nothing reserved or granted.
            Request::WorkspaceList { root, repo, .. } => {
                self.workspace_list(&a, root.as_deref(), repo.as_deref(), cx.sessions)
            }
            Request::WorkspaceBrowse { root, path, .. } => {
                self.workspace_browse(&a, root, path, cx.sessions)
            }
            // Under the `view` op: any admitted caller may ask
            // (`workspace_lifecycle.rs`).
            Request::WorkspaceDelete {
                request_id,
                workspace_id,
                discard,
                ..
            } => self.workspace_delete(
                &a,
                request_id,
                workspace_id,
                *discard == Some(true),
                cx.sessions,
            ),
            // Sign-in modes and models (designs/agent-auth.md §3,
            // `host.agent_options`): reads under the `launch` op, and a
            // launch's sign-in.
            Request::AgentOptions { .. } => self.agent_options(&a),
            Request::LaunchReport { request_id, .. } => self.launch_report(&a, request_id),
            Request::LaunchSignIn {
                request_id,
                action,
                kind,
                code,
                ..
            } => self.launch_sign_in(&a, request_id, *action, *kind, code.as_ref()),
            Request::AttachmentPut { .. } => unreachable!(),
        }
    }

    /// The answer of an enqueue or a publish sent again, `old` the item it
    /// made: its status, while its sender still has the authority for it
    /// (design I.4.5).
    fn retried(&self, a: &Sender, old: &WorkRecord) -> Result<ResultBody, HostWorkError> {
        match self.delegated_caller(a, old) {
            Ok(Caller::Sender) => item(&old.task.task_id, &old.state),
            Ok(Caller::Owner) => Err("forbidden".into()),
            Err(refused) => Err(refused.code().into()),
        }
    }

    /// About once a minute, after a scheduling pass: the tasks no one decided
    /// are Cancelled (`Store::never_decided`, on the delegated clock's `D`);
    /// the payloads of host-work records settled a day past their deadline
    /// go, remote and local alike (`Store::drop_payloads`; every record stays, one
    /// runtime.log line says how many), a task's reply, kept 30 days after
    /// its task settled, then goes (`Store::drop_kept_replies`;
    /// over the kept replies' budget the oldest go early, and one
    /// runtime.log line says how many), the items finished 30 days ago leave
    /// the activity list (`Store::unlist`), the schedules that ended 30 days
    /// ago go, and so do collaboration counters whose windows passed.
    fn work_cleanup(&mut self) -> anyhow::Result<()> {
        if Instant::now() < self.work.cleanup {
            return Ok(());
        }
        self.work.cleanup = Instant::now() + CLEANUP_EVERY;
        if let Some(now_d) = self.take_reading() {
            let store = self.work.store.as_ref().unwrap();
            for mut r in store.never_decided(now_d)? {
                self.stop_task(&mut r, Reason::NoDecision)?;
            }
        }
        let store = self.work.store.as_ref().unwrap();
        let now = host_now().wall_ms;
        let dropped = store.drop_payloads(now)?;
        // Their prompts go from their turns' marks too
        // (designs/task-results.md §3.4).
        self.task_turns
            .payloads_dropped(dropped.task_sessions.iter().cloned());
        if dropped != Default::default() {
            let count =
                |n: usize, what: &str| format!("{n} {what}{}", if n == 1 { "" } else { "s" });
            eprintln!(
                "atem runtime: host work: dropped the payloads of {}, {}, {} (records kept)",
                count(dropped.tasks, "task"),
                count(dropped.sends, "send"),
                count(dropped.uploads, "upload")
            );
        }
        let kept = store.drop_kept_replies(now, KEPT_REPLY_BUDGET)?;
        if kept.early > 0 {
            eprintln!("atem runtime: host work: {}", kept_early_line(kept.early));
        }
        store.unlist(now)?;
        crate::runtime::collab::prune_counters(&store.db, now)?;
        self.drop_ended_schedules(now)
    }

    /// The sessions the last run left a waiting rollback task on; none while
    /// the store isn't open or can't be read.
    pub(super) fn stored_rollbacks(&self) -> Option<HashSet<String>> {
        let tasks = self.work.store.as_ref()?.active_tasks().ok()?;
        let next = tasks.iter().filter(|r| r.rolls_back_next());
        Some(next.map(|r| r.session_id().to_string()).collect())
    }

    /// One scheduling pass. It runs only while hosting runs.
    fn schedule_work(&mut self, cx: &mut Cx) -> anyhow::Result<()> {
        #[cfg(debug_assertions)]
        {
            self.work.passes += 1;
        }
        // `D`, read once a pass (each read is a full OS reading).
        let now_d = self.take_reading();
        self.refresh_start_view();
        // What became of the interrupt intents' writes, before any receipt
        // is reconciled below (design I.4.4's detail; Task 26 review M1).
        self.take_interrupt_reports();
        // The messages, their agents found (each has a row below).
        let waiting = self.work.store.as_ref().unwrap().waiting_messages()?;
        for mut r in waiting {
            self.schedule_message(&mut r, now_d, cx)?;
        }
        let store = self.work.store.as_ref().unwrap();
        let mut tasks = store.active_tasks()?;
        let live = store.live_tasks()?;
        // FIFO per session, with two exceptions: a rollback task runs next on
        // its session, after the turn it follows and ahead of all that waits
        // there (owner decision 2026-12-15), and a message goes ahead of
        // every other queued task (designs/messages-and-tasks.md §11). A
        // stable sort: what is in flight first (its session held before
        // anything waiting is looked at), then the waiting rollback tasks,
        // the messages and the rest, each in rowid order.
        tasks.sort_by_key(|r| dispatch_rank(r, live.contains(&r.task.task_id)));
        // The principals of launches that wait for the workspace they create
        // or for their sign-in (their generation is compared until they are
        // handed on): their control states stay known.
        let kept = self
            .create_principals()
            .into_iter()
            .chain(self.sign_in_principals())
            .collect();
        self.host.keep_principals(kept);
        let mut occupied = HashSet::new();
        let mut waits = delegated_dispatch::Waits::default();
        for mut r in tasks {
            self.schedule_delegated(&mut r, &mut occupied, &mut waits, now_d, cx)?;
        }
        // The schedules, whose runs wait until nothing else does for their
        // agent.
        self.schedules_pass(&mut occupied, &mut waits, now_d, cx)?;
        self.waiting.rollbacks = Some(waits.rollbacks);
        // The interrupt intents (design I.5.7), after every task's record
        // was settled above: what they change, they read fresh.
        self.carry_out_intents(cx)?;
        self.follow_messages(cx.sessions)
    }

    /// `r`'s prompt, rendered now from the records with a tag drawn for this
    /// attempt (delegated host-work design III.2): Atem's lines name the
    /// sender (a delivered reply's its task); the stored prompt is only the
    /// sender's text or reply. None when it can't be rendered (a runtime.log
    /// line says why): the enqueue checked it with the longest lines any
    /// frame gets, but not its attachments' paths here.
    fn render_task_prompt(
        &self,
        r: &WorkRecord,
        paths: &[PathBuf],
    ) -> anyhow::Result<Option<(String, framing::Tag)>> {
        let delivered = self.collab_delivered(r)?;
        // A rollback task (`work_interrupt` with `rollback`): the task it
        // undoes, and that task's prompt as the host keeps it now (`""` once
        // its payload was dropped, or its record can't be read).
        let rollback = match &r.rollback_of {
            Some(of) => {
                let store = self
                    .work
                    .store
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("no host-work store"))?;
                // One that can't be read is as one whose payload went:
                // the instruction alone, never a halt of host work.
                let request: String = store
                    .work(&of.task_id)
                    .ok()
                    .flatten()
                    .map(|of| of.task.prompt)
                    .unwrap_or_default();
                Some((of.task_id.as_str(), request))
            }
            None => None,
        };
        let tag = framing::Tag::random();
        let unrendered = |e| format!("the prompt could not be rendered: {e}");
        let paths: Option<Vec<String>> = paths
            .iter()
            .map(|p| p.to_str().map(str::to_string))
            .collect();
        let prompt = match (&paths, rollback) {
            (None, _) => Err("a screenshot path is not UTF-8".to_string()),
            // Atem's instruction, then the request as data (owner decision
            // 2026-12-15): its own first line names the rollback task and
            // its requester, as any task's.
            (Some(_), Some((of, request))) => framing::rollback_prompt(
                framing::Header::Task {
                    task_id: &r.task.task_id,
                    workflow_id: &r.task.workflow_id,
                    sender: &r.principal,
                    session: None,
                },
                of,
                &request,
            )
            .map_err(unrendered),
            (Some(_), None) if r.atem_line => Ok(framing::Prompt::new(&r.task.prompt)),
            (Some(paths), None) => {
                let screenshots: Vec<framing::Screenshot> = r
                    .task
                    .screenshots()
                    .into_iter()
                    .zip(paths)
                    .map(|(attachment, path)| framing::Screenshot { attachment, path })
                    .collect();
                crate::runtime::collab::task_prompt(r, delivered.as_ref(), &screenshots)
                    .prompt()
                    .map_err(unrendered)
            }
        };
        let rendered = prompt.and_then(|prompt| {
            let prompt = match r.resumed() {
                true => prompt.resumed(&r.task.task_id),
                false => prompt,
            };
            prompt.render(&tag).map_err(unrendered)
        });
        let checked = rendered.and_then(|prompt| {
            if prompt.len() > wire::MAX_PROMPT_BYTES {
                Err(if r.task.screenshots().is_empty() {
                    "the prompt is over 32 KiB once framed".into()
                } else {
                    "attachment paths exceed the prompt bounds".into()
                })
            } else if prompt
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
            {
                Err("the prompt has control characters".into())
            } else {
                Ok((prompt, tag))
            }
        });
        if let Err(why) = &checked {
            eprintln!(
                "atem runtime: host work: {} {}: {why}; not accepted",
                r.state.kind.as_str(),
                r.task.task_id
            );
        }
        Ok(checked.ok())
    }

    /// The tag and the terminal pause of the prompt `receipt_id` on `sid`,
    /// kept durably before the prompt can reach the agent: chat-v1 hides the
    /// tag from attachments without `control`, and the session's terminal
    /// frames are held from them until the prompt's turn ends, after a
    /// restart too (`prompt_tags`). A failed write records nothing (the task
    /// waits, `agent not ready`, the error logged by the caller), so an
    /// attempt that can't be made leaves no tag or pause behind; the next one
    /// draws a fresh tag. Unless the prompt only `delivers` something, a chat
    /// message waits from here on (`wait_reason`).
    fn record_prompt_pause(
        &mut self,
        sid: &str,
        receipt_id: &str,
        tag: &framing::Tag,
        delivers: bool,
    ) -> Result<(), (&'static str, std::io::Error)> {
        let state = self.dir.parent().unwrap_or(&self.dir).to_path_buf();
        self.load_pauses(&state, sid);
        // The pause is bounded by the host (a day from now on both clocks),
        // never by the task's deadline: the sender chooses it, and a turn
        // may outlive it (its interrupt pending).
        let held = self.view_pauses.get(sid).cloned().unwrap_or_default();
        let mut pauses = held.clone();
        pauses.push(crate::runtime::prompt_tags::Pause {
            delivers,
            ..crate::runtime::prompt_tags::Pause::new(receipt_id, tag, &host_now())
        });
        let recorded = crate::runtime::prompt_tags::write_pauses(&state, sid, &pauses)
            .map_err(|e| ("waiting to record the prompt's terminal pause", e))
            .and_then(|()| {
                self.prompt_tags.record(&state, sid, tag).map_err(|e| {
                    (
                        "waiting to record the prompt's framing tag",
                        std::io::Error::other(e.to_string()),
                    )
                })
            });
        if recorded.is_err() {
            // Even a pause write that failed may have replaced the file (its
            // directory's sync failing after the rename): the file goes back
            // to what is held, or is rewritten from memory at a later pass
            // (`write_pauses`).
            self.write_pauses(sid, &held);
            return recorded;
        }
        self.view_pauses.insert(sid.to_string(), pauses);
        if !delivers {
            self.host.set_wait_reason(sid, Some(WaitReason::Task));
        }
        Ok(())
    }

    /// The prompt `receipt_id` was never admitted, so never pasted: its
    /// terminal pause goes.
    fn drop_prompt_pause(&mut self, sid: &str, receipt_id: &str) {
        if let Some(pauses) = self.view_pauses.get_mut(sid) {
            pauses.retain(|p| p.receipt_id != receipt_id);
            let left = pauses.clone();
            if left.is_empty() {
                self.view_pauses.remove(sid);
            }
            self.write_pauses(sid, &left);
        }
    }

    /// The receipt of `r`'s prompt: its current attempt's, as host-work's
    /// request for that task only (`attempt_receipt`).
    pub(super) fn task_receipt(&self, r: &WorkRecord) -> Option<wire::Receipt> {
        self.host
            .attempt_receipt(r.attempt_id.as_deref()?, r.item_id())
    }

    /// `r`, whose attempt started, follows its receipt (designs/messages-and-
    /// tasks.md §5, §6): Consumed until the turn its prompt became is known,
    /// then Working, Paused while that turn waits for a person, and what its
    /// turn's end makes it ([`Self::task_turn_end`]). With the receipt gone
    /// (evicted or lost), or the outcome not known (its agent exited, the host
    /// restarted), a person decides: what ends the task ends it only once its
    /// agent's process is gone, since its turn may go on. One that only hands
    /// its session something ([`Store::delivers`]) is Completed at its turn's
    /// end, however that ended, nothing captured. A message ends with its
    /// agent taking it: nothing follows from its turn.
    /// `Some` when it completed with an answer to store, written with the
    /// record by [`Self::save_turn_end`].
    pub(super) fn reconcile(
        &self,
        r: &mut WorkRecord,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> anyhow::Result<Option<TurnEnd>> {
        use crate::session_protocol::wire::ReceiptState;
        if r.state.kind == Kind::Message {
            return Ok(None);
        }
        let receipt = self
            .task_receipt(r)
            .filter(|rc| rc.state != ReceiptState::OutcomeUnknown);
        let ended = receipt
            .as_ref()
            .is_none_or(|rc| rc.state == ReceiptState::Completed);
        if ended
            && self
                .work
                .store
                .as_ref()
                .unwrap()
                .delivers(&r.task.task_id)?
        {
            r.state.enter(Status::Completed);
            return Ok(None);
        }
        let Some(receipt) = receipt else {
            let may_run = SessionId::parse(r.session_id())
                .and_then(|sid| sessions.get(&sid))
                .is_some_and(|s| s.process_gen == r.process_gen() && s.may_still_run());
            match may_run {
                true => r.state.set(Reason::NeedsADecision),
                false => r.turn_over(Reason::NeedsADecision),
            }
            return Ok(None);
        };
        match receipt.state {
            // Settled with its attempt (`settle_attempt`), not here.
            ReceiptState::Accepted | ReceiptState::Rejected | ReceiptState::OutcomeUnknown => {}
            // After a restart, until its turn is matched to its worker's
            // chat: as it was.
            ReceiptState::Executing if self.host_work_reconciling(&receipt.request_id) => {}
            ReceiptState::Executing => match self.waits_for_a_person(r, sessions) {
                Some(reason) => r.state.set(reason),
                None if r.turn_id.is_some() => r.state.enter(Status::Working),
                None => r.state.enter(Status::Consumed),
            },
            ReceiptState::Completed => return self.task_turn_end(r, &receipt, sessions),
        }
        Ok(None)
    }

    /// What `r`'s running turn waits for a person to do, if it does: an
    /// approval, or an answer to a question on its screen.
    fn waits_for_a_person(
        &self,
        r: &WorkRecord,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Option<Reason> {
        use crate::runtime::worker_protocol::Held;
        let sid = r.session_id();
        let s = sessions.get(&SessionId::parse(sid)?)?;
        let its_turn = s.is_live()
            && s.process_gen == r.process_gen()
            && s.chat.current_request_id() == r.attempt_id.as_deref();
        if !its_turn {
            return None;
        }
        if s.held == Some(Held::Question) {
            return Some(Reason::WaitingForAnAnswer);
        }
        let approval = s.held == Some(Held::Approval)
            || s.chat.status().state == ChatState::Waiting
            || self.host.waits_for_an_answer(sid);
        approval.then_some(Reason::WaitingForApproval)
    }

    /// A task's turn ended, its prompt's receipt `completed`
    /// (designs/messages-and-tasks.md §8, host-work-v1 §4),
    /// whoever sent it. Interrupted, it didn't finish the task: Cancelled
    /// when what stopped it says so ([`WorkRecord::turn_over`]), else Paused.
    /// Done, its explicit reply is its answer once submitted (Working until
    /// its context is published), else its turn's final answer, read from
    /// `sessions` (`history::turn_answer`), replacing a reply refused for
    /// good; Working while its session's history settles, unless what ends
    /// the task applies.
    /// Whatever its explicit reply, an interrupted turn's stays readable.
    fn task_turn_end(
        &self,
        r: &mut WorkRecord,
        receipt: &wire::Receipt,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> anyhow::Result<Option<TurnEnd>> {
        use crate::chat::history::{Answer, turn_answer};
        use crate::runtime::collab::results::{Binding, Reply, ReplyState, ResultRow};
        if turn_interrupted(receipt) {
            r.turn_over(Reason::Interrupted);
            return Ok(None);
        }
        let store = self.work.store.as_ref().unwrap();
        let explicit = crate::runtime::collab::results::load(&store.db, &r.task.task_id)?;
        match explicit.map(|row| row.state) {
            Some(ReplyState::Submitted) => {
                r.state.enter(Status::Completed);
                return Ok(None);
            }
            Some(ReplyState::Publishing) => {
                match r.ending.clone() {
                    Some(reason) => r.state.set(reason),
                    None => r.state.enter(Status::Working),
                }
                return Ok(None);
            }
            // Refused for good, or none: the turn's final answer.
            _ => {}
        }
        let session = SessionId::parse(r.session_id())
            .and_then(|sid| sessions.get(&sid))
            .filter(|s| s.process_gen == r.process_gen());
        // Its expiry bounds the wait: a worker that never answers holds
        // neither the task nor its agent.
        if session.is_some_and(BrokerSession::history_settling) && r.ending.is_none() {
            r.state.enter(Status::Working);
            return Ok(None);
        }
        // The receipt names the turn (r8 §D); the record, what the runtime
        // saw of it.
        let (turn_id, user_message_id) = match &receipt.result {
            Some(result) => (
                Some(result.turn_id.clone()),
                Some(result.user_message_id.clone()),
            ),
            None => (r.turn_id.clone(), r.user_message_id.clone()),
        };
        let answer = match (session, &turn_id) {
            (Some(s), Some(turn)) if !s.history_settling() => {
                turn_answer(&s.chat, turn, user_message_id.as_deref().unwrap_or(""))
            }
            // Its session or process gone, its turn never named, or its
            // history still settling at its deadline (a reload's gap may
            // hold the answer; an adopted chat never arrived): no history
            // of it to read.
            _ => Answer::Unreadable,
        };
        let reply = match answer {
            Answer::Text { text, .. } => {
                let binding = Binding {
                    task_id: r.task.task_id.clone(),
                    session_id: r.session_id().to_owned(),
                    process_gen: r.process_gen().to_owned(),
                    turn_id: turn_id.unwrap_or_default(),
                };
                Some(ResultRow::new(
                    Reply::answer(binding, text),
                    host_now().wall_ms,
                ))
            }
            Answer::None => None,
            Answer::Unreadable => {
                r.turn_over(Reason::AnswerNotRead);
                return Ok(None);
            }
            Answer::Failed => {
                r.turn_over(Reason::Failed);
                return Ok(None);
            }
        };
        r.state.enter(Status::Completed);
        if r.turn_id.is_none() {
            r.turn_id = reply.as_ref().map(|row| row.reply.binding.turn_id.clone());
        }
        Ok(Some(TurnEnd { reply }))
    }

    /// Whether `r`'s turn is over and only its explicit reply's context is
    /// still being published: its agent is free.
    pub(super) fn awaits_its_reply(&self, r: &WorkRecord) -> anyhow::Result<bool> {
        use crate::runtime::collab::results::{ReplyState, load};
        let ended = self
            .task_receipt(r)
            .is_some_and(|rc| rc.state == wire::ReceiptState::Completed);
        let store = self.work.store.as_ref().unwrap();
        Ok(ended
            && load(&store.db, &r.task.task_id)?
                .is_some_and(|row| row.state == ReplyState::Publishing))
    }

    /// Writes `r` as reconciled: with the answer its turn's end read
    /// (`ended`), both in one transaction (`Store::complete_task`, a
    /// refused reply replaced or, with no answer, gone); else when it
    /// changed from `before` (its status and turn).
    fn save_turn_end(
        &self,
        r: &mut WorkRecord,
        ended: Option<TurnEnd>,
        before: &(host_work::State, Option<String>, Option<String>),
    ) -> anyhow::Result<()> {
        let store = self.work.store.as_ref().unwrap();
        match ended {
            Some(ended) => store.complete_task(r, ended.reply.as_ref()),
            None if (&r.state, &r.turn_id, &r.user_message_id)
                != (&before.0, &before.1, &before.2) =>
            {
                store.save_work(r)
            }
            None => Ok(()),
        }
    }

    /// Whether `a` is on a channel and `check` (`authority::owner` or
    /// `authority::manager`) holds of it at the committed head.
    fn holds(
        &self,
        a: &Sender,
        check: fn(&str, &[u8], &atem_client::membership::Membership) -> bool,
    ) -> bool {
        a.remote()
            .zip(self.open_list())
            .is_some_and(|(a, list)| check(&a.name(), a.key.as_bytes(), list))
    }

    /// `a`'s request about the item `id` (designs/messages-and-tasks.md §4.2,
    /// §9), which must be of `kind`, if one is named: `decision`, with the
    /// `request_id` it is asked under, or, with none, its status. One this
    /// host runs, by its sender with current authority (design I.4.5) or the
    /// owner; one it sent to other hosts, by the owner; one to the people in
    /// Astation, its [`Self::astation_read`]. The answer is its status as it
    /// is then, `n` 0 until its target's first receipt; `busy` for a decision
    /// that can't hold now.
    fn item_request(
        &mut self,
        a: &Sender,
        id: &str,
        kind: Option<Kind>,
        decision: Option<(Decision, &str)>,
        cx: &mut Cx,
    ) -> Result<ResultBody, HostWorkError> {
        use crate::runtime::collab::{self, To};
        use crate::runtime::delegated::authority;
        use crate::runtime::store_busy::store_busy;
        let asked = |of: Kind| kind.is_none_or(|kind| kind == of);
        let store = self.work.store.as_ref().ok_or("busy")?;
        if let Some(mut r) = store.work(id).map_err(store_busy("work"))? {
            let caller = self
                .delegated_caller(a, &r)
                .map_err(|refused| refused.code())?;
            if !asked(r.state.kind) {
                return Err("forbidden".into());
            }
            if let Some((decision, request_id)) = decision {
                let by = match caller {
                    Caller::Sender => Reason::BySender,
                    Caller::Owner => Reason::ByOwner,
                };
                let decided = self
                    .decide_task(&mut r, decision, by, request_id)
                    .map_err(store_busy("decision"))?;
                if !matches!(decided, Decided::Taken(_)) {
                    return Err("busy".into());
                }
                self.carry_out_intents(cx).map_err(store_busy("decision"))?;
                let store = self.work.store.as_ref().ok_or("busy")?;
                r = store
                    .work(id)
                    .map_err(store_busy("work"))?
                    .ok_or("forbidden")?;
            }
            return item(id, &r.state);
        }
        let row = collab::sent(&store.db, id)
            .map_err(store_busy("sent"))?
            .filter(|row| asked(row.sent.kind))
            .ok_or("forbidden")?;
        if matches!(row.sent.to, To::Astation { .. }) && decision.is_none() {
            return match self.holds(a, authority::manager) {
                true => self.astation_read(id),
                false => Err("forbidden".into()),
            };
        }
        if !self.holds(a, authority::owner) {
            return Err("forbidden".into());
        }
        if let Some((decision, request_id)) = decision
            && !self
                .decide_sent(&row, decision, &Reason::ByOwner, request_id)
                .map_err(store_busy("decision"))?
        {
            return Err("busy".into());
        }
        let row = collab::sent(&store.db, id).map_err(store_busy("sent"))?;
        item(id, row.as_ref().and_then(|r| r.state()).ok_or("forbidden")?)
    }

    /// A member device holding `manage` reads the message `id` to the people
    /// in Astation (designs/messages-and-tasks.md §4.3): the first read makes
    /// it Consumed, `n` 1. The answer of one that is carries its text, its
    /// context and its sending session, while they are kept.
    fn astation_read(&self, id: &str) -> Result<ResultBody, HostWorkError> {
        use crate::runtime::collab;
        use crate::runtime::store_busy::store_busy;
        let store = self.work.store.as_ref().ok_or("busy")?;
        let row = collab::astation_read(store, id, host_now().wall_ms)
            .map_err(store_busy("sent"))?
            .ok_or("forbidden")?;
        let state = row.state().ok_or("forbidden")?;
        let ResultBody::Item { item } = item(id, state)? else {
            return Err("busy".into());
        };
        let content = items::Content {
            from_session: row.sent.sender_session().map(str::to_owned),
            text: row.sent.text.clone(),
            context: row.sent.context.clone(),
        };
        let item = match state.status == Status::Consumed && content.valid() {
            true => item.with_content(content).map_err(|_| "busy")?,
            false => item,
        };
        Ok(ResultBody::Item { item })
    }
}

/// The answer of a request about the item `id` (designs/messages-and-tasks.md
/// §7): its status as it stands.
fn item(id: &str, state: &host_work::State) -> Result<ResultBody, HostWorkError> {
    let reason = state.reason.clone();
    match Item::new(id, state.kind, state.status, reason, state.n, state.at) {
        Ok(item) => Ok(ResultBody::Item { item }),
        Err(part) => {
            eprintln!("atem runtime: host work: item {id}: no answer can be made of it ({part})");
            Err("busy".into())
        }
    }
}

/// The control feeds' publisher into the start view (Decision 16): the
/// standings as each record's transaction committed.
fn standings_publisher(view: &std::sync::Arc<std::sync::Mutex<StartView>>) -> StandingsPublisher {
    let view = view.clone();
    Box::new(move |standings| {
        view.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .standings = standings;
    })
}

/// What runtime.log says when kept replies go before their 30 days, the
/// kept replies' budget full (design I.4.7, step 4's open question 3).
fn kept_early_line(n: usize) -> String {
    format!(
        "the replies kept for tasks are over their {} MiB budget: dropped the text and context of {n} {} before {} 30 days, oldest first (records kept)",
        KEPT_REPLY_BUDGET >> 20,
        if n == 1 { "reply" } else { "replies" },
        if n == 1 { "its" } else { "their" }
    )
}

/// A prompt receipt completed with the outcome `interrupted` (journaled as
/// its detail).
fn turn_interrupted(receipt: &wire::Receipt) -> bool {
    receipt.state == wire::ReceiptState::Completed
        && receipt.kind == wire::ReceiptKind::Prompt
        && receipt.detail.as_deref() == Some("interrupted")
}

/// Whether `a` is a remote sender scoped to `groups`.
fn groups_scoped(a: &Sender) -> bool {
    a.remote()
        .and_then(|a| a.scope.as_ref())
        .is_some_and(|scope| scope.groups.is_some())
}

/// Where `schedule_work` looks at a row among the active ones (a stable
/// sort; each group in rowid order): 0 in flight (its attempt is `live`, or
/// its turn runs), 1 a waiting rollback task (`work_interrupt` with
/// `rollback`: ahead of all that waits on its session), 2 a message's agent, 3
/// every other waiting task.
fn dispatch_rank(r: &WorkRecord, live: bool) -> u8 {
    if live || r.state.in_turn() {
        0
    } else if r.rollback_of.is_some() {
        1
    } else if r.state.kind == Kind::Message {
        2
    } else {
        3
    }
}

#[cfg(test)]
mod local_tests {
    use super::*;
    /// The delegated dispatch's tests and the delegated lifecycle's
    /// (interaction authority, the event rules), beside the rig they share;
    /// task turns' marks in the chat history (`chat.task_turns`), local and
    /// delegated, with them.
    mod delegated_tests {
        use super::*;
        include!("delegated/dispatch_tests.rs");
        include!("task_turns_bridge_tests.rs");
        include!("delegated/lifecycle_tests.rs");
        include!("delegated/recovery_tests.rs");
        include!("delegated/feed_pass_tests.rs");
        include!("delegated/task_hints_tests.rs");
        include!("delegated/intents_tests.rs");
        include!("delegated/work_interrupt_tests.rs");
        include!("delegated/launch_tests.rs");
        include!("delegated/effects_tests.rs");
        include!("delegated/hold_fence_tests.rs");
        include!("delegated/reverify_tests.rs");
        include!("delegated/host_effects_tests.rs");
        include!("delegated/mail_pass_tests.rs");
        include!("delegated/native_mail_pass_tests.rs");
        include!("delegated/admit_native_tests.rs");
        include!("delegated/host_key_tests.rs");
        include!("delegated/send_pass_tests.rs");
        include!("delegated/admit_tests.rs");
        include!("delegated/results_tests.rs");
        include!("delegated/remote_stops_tests.rs");
        include!("delegated/decisions_tests.rs");
        include!("delegated/messages_tests.rs");
        include!("delegated/activity_pass_tests.rs");
        include!("delegated/schedules_pass_tests.rs");
        include!("delegated/needs_update_tests.rs");
        // Results at the turn's end (designs/task-results.md §1), on the
        // helpers above.
        include!("delegated/turn_end_tests.rs");
        // The machine's numbers (`load_bridge.rs`), on the channels of the
        // helpers above.
        include!("load_bridge_tests.rs");
        // The owner's commands (`command_pass.rs`), with them.
        include!("command_pass_tests.rs");
        // The `!` commands of the chat, with those.
        include!("chat_command_tests.rs");
    }
    /// Unlock custody's plumbing (#234, the custody plan's row 7), beside
    /// the rig.
    mod custody_tests {
        use super::*;
        use atem_client::custody::CustodyObject;
        include!("custody/bridge_tests.rs");
        // The lock state's pass (`lock_pass.rs`), with that agent.
        include!("lock_pass_tests.rs");
        // The access requests (`cred_requests_pass.rs`), with both.
        include!("cred_requests_tests.rs");
    }
    /// K rotation v2's keys pass in the bridge (review 2 of PR B, M8),
    /// beside the rig.
    mod keys_tests {
        use super::*;
        include!("keys/bridge_tests.rs");
    }
    /// Unlock custody's r9 carrier (#234, the custody plan's row 11),
    /// beside the rig.
    mod custody_unlock_tests {
        use super::*;
        include!("custody/unlock_bridge_tests.rs");
    }
    /// Who may send a task to which session, beside the rig.
    mod task_senders_tests {
        use super::*;
        include!("task_senders_tests.rs");
    }
    /// Sign-in modes and models (`host.agent_options`), beside the rig.
    mod agent_auth_tests {
        use super::*;
        include!("agent_auth_bridge_tests.rs");
    }
    /// Launches into workspaces, listing, browsing and deleting workspaces,
    /// and their expiry, beside the rig.
    mod workspace_tests {
        use super::*;
        include!("workspace_bridge_tests.rs");
        include!("workspace_requests_tests.rs");
        include!("workspace_lifecycle_tests.rs");
    }
    use crate::runtime::adopt::SpawnRequest;
    use crate::runtime::broker::{InProcess, Launcher};
    use crate::runtime::collab::results::{self, Origin, ReturnGrant};
    use crate::runtime::protocol::LaunchEnv;
    use crate::session_protocol::membership::r9log::{TestLog, secret};
    use atem_client::session::items::{Aim, Target};
    use hw::WorkTask;

    struct LocalRig {
        /// The start view's device list while `list_fails` holds it.
        parked_list: Option<crate::session_protocol::membership::ListState>,
        bridge: HostBridge,
        app: App,
        sessions: BTreeMap<SessionId, BrokerSession>,
        sid: SessionId,
        fake: PathBuf,
        /// The rig's root, its one workspace root (canonical): its session
        /// runs in `<root>/repo`.
        root: PathBuf,
    }

    /// The rig's `runtime.toml` header: the rig's root as its one folder.
    fn rig_toml_head(root: &Path) -> String {
        format!("folders = [{root:?}]\n")
    }

    /// The worker request of a Claude session `session_id` (process
    /// `process_gen`) in `cwd`, in the workspace `cwd` is under `config`'s
    /// roots (recorded in `root`'s runtime state), as a local launch there
    /// resolves it.
    fn rig_request(
        config: &Config,
        root: &Path,
        session_id: SessionId,
        process_gen: String,
        cwd: &Path,
    ) -> SpawnRequest {
        let workspace =
            crate::runtime::workspace_launch::workspace_in(config, &root.join("runtime"), cwd);
        SpawnRequest {
            group_id: None,
            model: None,
            models: Vec::new(),
            session_id,
            process_gen,
            provider: crate::session::Provider::Claude,
            args: vec![],
            cwd: cwd.into(),
            rows: 24,
            cols: 80,
            repo_key: match &workspace {
                Some(_) => None,
                None => crate::memory::repo::repo_key_for(cwd),
            },
            no_repo_config: workspace.as_ref().is_some_and(|w| w.no_repo_config),
            workspace: workspace
                .as_ref()
                .map(crate::runtime::adopt::SpawnWorkspace::of),
            cred_rows: Default::default(),
            credentials: false,
            profile_id: None,
        }
    }

    /// The rig's own device list: this host, three member devices holding
    /// `control`, and two services no control feed covers.
    fn rig_log() -> TestLog {
        let mut log = TestLog::genesis("acct", &secret("rig astation"));
        log.add_host("host", 1, &secret("rig host"));
        for device in ["dev-phone", "other", "tablet"] {
            log.add_native(device, &["control", "view"]);
        }
        let document = group_document();
        log.set_group_repos(GROUP, &["host"], true, Some(document.repos_hash()));
        let expires_at = host_now().wall_ms + 24 * 3_600_000;
        for service in RIG_SERVICES {
            log.add_service(service, &["host"], None, &["launch", "view"], expires_at);
        }
        log
    }

    /// The group on [`rig_log`], of one repo; the rig's sessions belong to
    /// none until `joins` puts them in it.
    const GROUP: &str = "build";
    const GROUP_REPO: &str = "github.com/agora-build/build";

    /// The group's document, the same at every call: each one built has a
    /// salt of its own.
    fn group_document() -> atem_client::group_repos::ReposDocument {
        static DOCUMENT: std::sync::LazyLock<atem_client::group_repos::ReposDocument> =
            std::sync::LazyLock::new(|| {
                let id = crate::session_protocol::membership::r9log::group_id(GROUP);
                atem_client::group_repos::ReposDocument::build(&id, &[GROUP_REPO]).unwrap()
            });
        DOCUMENT.clone()
    }

    /// `document` kept under the rig's `root` as one its host accepted.
    fn keep_document(root: &Path, document: &atem_client::group_repos::ReposDocument) {
        use std::os::unix::fs::PermissionsExt;
        let dir = root
            .join("runtime")
            .join(crate::runtime::group_documents::DIR);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(document.repos_hash().to_hex());
        std::fs::write(&path, document.bytes()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// The services on [`rig_log`]: a launch of theirs keeps to its channel.
    const RIG_SERVICES: [&str; 2] = ["svc-rig", "svc-rig-2"];

    /// `service`'s authority on the rig's own device list.
    fn rig_service(service: &str) -> Authority {
        Authority::resolve(
            &rig_log().log,
            &atem_client::channel::Principal::Service {
                device_id: service.into(),
            },
            None,
            "host",
            1,
            &host_now(),
            &|_| false,
        )
        .unwrap()
    }

    impl LocalRig {
        /// The rig's repo directory (where its session runs) as a
        /// `host_launch` workspace: `{root, path}`, the rig's root and
        /// `repo`.
        fn workspace(&self) -> atem_client::session::workspace::WorkspaceSpec {
            atem_client::session::workspace::WorkspaceSpec::Path(
                atem_client::session::workspace::RootPath {
                    root: self.root.to_str().unwrap().into(),
                    path: "repo".into(),
                },
            )
        }

        /// `log` pinned in the profile `profile` (this host at trust
        /// generation 1, its key from `host_secret`), and opened as the
        /// runtime opens a list pinned while it runs. Nothing else of the
        /// pairing takes part.
        ///
        /// It starts on an empty store with no Station link, as another
        /// pairing does.
        fn pin(&mut self, profile: &Path, log: &TestLog, host_secret: &str) {
            use crate::session_protocol::membership::{HostPin, MembershipHost};
            self.fresh_store();
            self.bridge.station = None;
            let pin = HostPin {
                host_id: "host".into(),
                host_trust_gen: 1,
            };
            let secret = secret(host_secret);
            let pairing = crate::profile::Sources::in_dir(profile).paths.pairing;
            MembershipHost::pin(&pairing, &self.bridge.dir, &pin, &log.log, &secret).unwrap();
            self.bridge.pairing = Some(pairing);
            self.reopen_list();
            self.bridge.pairing = None;
            assert!(self.bridge.membership.is_some() && self.bridge.host_key.is_some());
        }

        /// An empty store in place of the rig's, bound to the rig's host.
        fn fresh_store(&mut self) {
            let state = self.root.join("runtime");
            let work = &mut self.bridge.work;
            work.store = None;
            for name in ["", "-wal", "-shm", "-journal"] {
                let _ = std::fs::remove_file(state.join(format!("host-work.sqlite{name}")));
            }
            let store = Store::open(&state).unwrap();
            if let Some(clock) = work.clock.as_mut() {
                clock.moved(&store);
            }
            work.store = Some(store);
            work.schedules = None;
            work.feeds = Feeds::Unloaded;
            work.kept = None;
            work.reverified = None;
            work.host_applied = None;
            work.mail = Default::default();
            work.native_mail = Default::default();
            work.retired = Default::default();
            let identity = self.bridge.work_host();
            assert!(self.bridge.work_store_ready(&identity));
        }

        /// The rig with no device list, as a host that was never paired.
        fn unpin(&mut self) {
            let nothing = crate::profile::Sources::in_dir(&self.root.join("unpaired"));
            self.bridge.pairing = Some(nothing.paths.pairing);
            self.reopen_list();
            self.bridge.pairing = None;
            self.bridge.station = None;
            // The journal keeps the rig's list's mark, as an unpaired host's
            // wouldn't.
            self.bridge.membership_error = None;
            assert!(!self.bridge.list_pinned());
        }

        fn reopen_list(&mut self) {
            self.bridge.reopen_list_if_changed(&mut Cx {
                client: &self.app.astation_client,
                sessions: &mut self.sessions,
            });
        }

        /// `config` as the runtime loads it, and what else a native's launch
        /// waits for at the spawn boundary, at once: a reading of the
        /// delegated clock and this host's own Station's gate open. The
        /// control state counts as read, with no feed covering a service.
        fn launches_spawn(&mut self, config: Config) {
            self.bridge.work.config = config;
            self.bridge.work.controls_stood_in = true;
            self.bridge.clock_pass();
            self.bridge.take_reading();
            self.bridge.refresh_start_view();
            let mut view = self.bridge.start_view();
            view.gates
                .open_own_station("https://station-dev.agora.build");
            assert!(view.now_d_ms.is_some(), "a reading of the clock");
        }

        /// The rig's device list stops opening, as one that failed to open
        /// while the runtime ran (its error recorded, the start view with
        /// no list): nothing is hosted until `list_opens`.
        fn list_fails(&mut self) {
            self.bridge.membership_error = Some("the rig's device list doesn't open".into());
            self.parked_list = self.bridge.start_view().list.take();
            assert!(!self.bridge.hosting_enabled());
        }

        /// From here on the bridge's monotonic clock keeps its reading and
        /// moves only with `skip` (`Clock::manual`), so a "not yet"
        /// assertion needs no margin against real time.
        fn manual_clock(&mut self) {
            let now = self.bridge.clock.now();
            self.bridge.clock = Clock::manual();
            self.bridge.clock.skip(now);
        }

        /// The rig's device list opens again: hosting is on.
        fn list_opens(&mut self) {
            self.bridge.membership_error = None;
            let list = self.parked_list.take();
            self.bridge.start_view().list = list;
            assert!(self.bridge.hosting_enabled());
        }

        /// The worker request of a new Claude session in `cwd` (under the
        /// rig's root: in the workspace a local launch there resolves to).
        fn request_in(&self, cwd: &Path) -> SpawnRequest {
            rig_request(
                &self.bridge.work.config,
                &self.root,
                SessionId::new(),
                uuid::Uuid::new_v4().to_string(),
                cwd,
            )
        }

        async fn new(root: &Path) -> Self {
            let root = &root.canonicalize().unwrap();
            let app = App::new();
            let mut bridge =
                HostBridge::open(&root.join("runtime/journal"), None, Clock::default()).unwrap();
            keep_document(root, &group_document());
            let cwd = root.join("repo");
            std::fs::create_dir_all(&cwd).unwrap();
            let fake = root.join("fake");
            std::fs::create_dir_all(&fake).unwrap();
            let config = Config::parsed(&format!(
                r#"{head}
[[profiles]]
id = "p"
revision = 1
label = "p"
provider = "claude"
"#,
                head = rig_toml_head(root)
            ));
            let launcher = Launcher::InProcess(InProcess {
                state: root.join("runtime"),
                socket_dir: root.join("ws"),
                chat_root: root.join("chat"),
            });
            let sid = SessionId::new();
            let request = rig_request(
                &config,
                root,
                sid.clone(),
                uuid::Uuid::new_v4().to_string(),
                &cwd,
            );
            assert!(request.workspace.is_some(), "the rig's session's workspace");
            bridge.work.config = config;
            bridge.work.store = Some(Store::open(&root.join("runtime")).unwrap());
            let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/approvals/fake-agent.py");
            let (handle, created) = launcher
                .spawn(
                    request.clone(),
                    LaunchEnv(vec![
                        ("PATH".into(), "/usr/bin:/bin".into()),
                        ("HOME".into(), root.display().to_string()),
                        ("CLAUDE_CLI_BIN".into(), bin.display().to_string()),
                        ("FAKE_DIR".into(), fake.display().to_string()),
                    ]),
                )
                .await
                .unwrap();
            let mut sessions = BTreeMap::from([(
                sid.clone(),
                BrokerSession::launched(handle, &request, created),
            )]);
            let mut cx = Cx {
                client: &app.astation_client,
                sessions: &mut sessions,
            };
            assert!(bridge.adopt_identity(
                &Identity {
                    account_id: "acct".into(),
                    atem_device_id: "host".into(),
                    host_trust_gen: 1
                },
                &mut cx
            ));
            let mut rig = Self {
                parked_list: None,
                bridge,
                app,
                sessions,
                sid,
                fake,
                root: root.to_path_buf(),
            };
            // A host with a pinned device list: no task runs anywhere else.
            rig.pin(&root.join("runtime/rig-profile"), &rig_log(), "rig host");
            // The first agent on a cold machine (CI's x86_64 macOS job under
            // Rosetta) can take minutes to start; this only bounds a failure.
            rig.until_within(Duration::from_secs(300), |r| {
                r.sessions[&r.sid].chat_v1
                    && r.sessions[&r.sid].chat.status().state == ChatState::Ready
            })
            .await;
            rig
        }

        /// Passes until `predicate` holds; the deadline only bounds a
        /// failure (slow CI hosts take several times longer).
        async fn until(&mut self, predicate: impl FnMut(&Self) -> bool) {
            self.until_within(Duration::from_secs(60), predicate).await;
        }

        /// `until`, failing after `limit`.
        async fn until_within(
            &mut self,
            limit: Duration,
            mut predicate: impl FnMut(&Self) -> bool,
        ) {
            let deadline = Instant::now() + limit;
            loop {
                for s in self.sessions.values_mut() {
                    s.pump();
                }
                self.bridge.tick(&mut self.app, &mut self.sessions, false);
                if predicate(self) {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "local work did not progress: {:?}",
                    self.open_statuses()
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }

        /// Each open task's status, with its reason.
        fn open_statuses(&self) -> Vec<String> {
            let open = self.bridge.work.store.as_ref().unwrap().open_tasks();
            open.unwrap()
                .into_iter()
                .map(|r| r.state.to_string())
                .collect()
        }

        /// Session `sid`, once its launch record is read, as one in a
        /// checkout of [`GROUP`]'s repo.
        async fn joins(&mut self, sid: &SessionId) {
            let id = sid.as_str();
            self.until(|r| {
                r.bridge.per.contains_key(id) && !r.bridge.group_unread.contains_key(id)
            })
            .await;
            let repo = Some(GROUP_REPO.to_string());
            self.bridge.repos.session(id, repo, None);
        }

        /// The rig's session as a task's target names it directly.
        fn target(&self) -> Target {
            session_at(&self.agent())
        }

        /// The rig's session, as a task of its records what it runs on.
        fn agent(&self) -> wire::Target {
            let host = self.bridge.work_host();
            wire::Target {
                account_id: host.account_id,
                atem_device_id: host.atem_device_id,
                host_trust_gen: host.host_trust_gen,
                session_id: self.sid.to_string(),
                process_gen: self.sessions[&self.sid].process_gen.clone(),
            }
        }

        /// A task for the rig's session.
        fn task(&self) -> WorkTask {
            WorkTask {
                task_id: uuid::Uuid::new_v4().to_string(),
                workflow_id: uuid::Uuid::new_v4().to_string(),
                target: self.target(),
                expires_at: host_now().wall_ms + 60_000,
                prompt: "COLLAB_TEST_PROMPT".into(),
                context: vec![],
                attachments: vec![],
                mark: None,
            }
        }

        /// `task` as `local`'s, just taken, from a session that isn't there.
        fn record(&self, task: &WorkTask) -> WorkRecord {
            let mut record = WorkRecord::new(
                Admission::for_local(0),
                Sender::Local.owner(),
                Some(SessionId::new().to_string()),
                task.clone(),
                hw::digest(task.task_id.as_bytes()),
            );
            if let Some(agent) = record.agent.clone() {
                self.bridge.record_agent(&mut record, agent);
            }
            record
        }

        /// `task` queued as a task of this host's own (`collab_accept`).
        fn enqueue(&self, task: &WorkTask) {
            let record = self.record(task);
            let store = self.bridge.work.store.as_ref().unwrap();
            assert!(store.enqueue(&record).unwrap());
        }

        fn work(&self, task: &WorkTask) -> WorkRecord {
            stored_record(self, &task.task_id)
        }

        /// Carries out what the session host asked for.
        fn run(&mut self, effects: Vec<Effect>) {
            let mut cx = Cx {
                client: &self.app.astation_client,
                sessions: &mut self.sessions,
            };
            self.bridge.exec(effects, &mut cx);
        }
    }

    impl Drop for LocalRig {
        fn drop(&mut self) {
            for s in self.sessions.values() {
                let _ = s.stop();
            }
        }
    }

    /// `agent` as a task's target names it.
    fn session_at(agent: &wire::Target) -> Target {
        crate::runtime::host_work::session_target(agent).unwrap()
    }

    /// The account's signed encryption mode is `on` in the profile at
    /// `root`, as vault context needs it (spec section 8).
    fn encryption_on(root: &Path) {
        use crate::memory::fake_astation::{pin, set_state};
        let paths = crate::paths::CredPaths::in_dir(root);
        std::fs::create_dir_all(&paths.dir).unwrap();
        let astation = crate::memory::statements::FakeAstation::new();
        let keys = crate::memory::device_keys::DeviceKeys::generate();
        pin(&paths, &astation, &keys, true);
        // K rotation v2: what counts is judged at the committed device list.
        crate::memory::fake_astation::custodian_list(&paths, &astation);
        set_state(
            &paths,
            &astation,
            crate::memory::crypto::EncryptionMode::On,
            Some("0a1b2c3d"),
            2,
        );
    }

    fn local_test(body: impl AsyncFnOnce(&Path)) {
        let dir = tempfile::Builder::new()
            .prefix("atem-cw")
            .tempdir_in("/tmp")
            .unwrap();
        let _profile = crate::test_profile::use_dir(dir.path());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // Canonical (macOS's `/tmp` is a symlink): the rig's workspace root.
        let root = dir.path().canonicalize().unwrap();
        tokio::task::LocalSet::new().block_on(&rt, body(&root));
    }

    fn stored_clock(rig: &LocalRig) -> Option<rusqlite::types::Value> {
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .load_clock()
            .unwrap()
    }

    /// The delegated clock (host-work-v1 §11.6), once constructed, lives
    /// beside the store: the pass reads it once a second and writes its
    /// record (here its first reading), and an orderly stop writes a last
    /// reading.
    #[test]
    fn the_pass_keeps_the_host_clock_and_an_orderly_stop_writes_it() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let stored = stored_clock;
            let store = rig.bridge.work.store.as_ref().unwrap();
            rig.bridge.work.clock = Some(crate::runtime::host_clock::HostClock::load(store));
            rig.bridge.work.clock_due = Instant::now();
            one_pass(&mut rig);
            let first = stored(&rig).expect("written at its first reading");
            // Within the second, no reading.
            std::thread::sleep(Duration::from_millis(5));
            one_pass(&mut rig);
            assert_eq!(stored(&rig), Some(first.clone()));
            // An orderly stop takes one and writes it.
            rig.bridge.close_cleanly();
            assert_ne!(stored(&rig), Some(first));
            assert_eq!(rig.bridge.clock_status(), None);
        });
    }

    #[test]
    fn a_local_task_dispatches_as_a_prompt_with_a_receipt() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let sent = rig.task();
            rig.enqueue(&sent);
            rig.until(|r| {
                r.fake.join("input").is_file()
                    && std::fs::read_to_string(r.fake.join("input"))
                        .unwrap()
                        .contains("COLLAB_TEST_PROMPT")
            })
            .await;
            std::fs::write(rig.fake.join("complete"), "").unwrap();
            rig.until(|r| r.work(&sent).state.status == Status::Completed)
                .await;
            let work = rig.work(&sent);
            let receipt = rig.bridge.host.receipt(&work.attempt_id.unwrap()).unwrap();
            assert_eq!(receipt.state, wire::ReceiptState::Completed);
            assert_eq!(receipt.sender.as_deref(), Some("host:host"));
            assert_eq!(
                std::fs::read_to_string(rig.fake.join("input"))
                    .unwrap()
                    .matches("COLLAB_TEST_PROMPT")
                    .count(),
                1
            );
        });
    }

    #[test]
    fn a_local_task_waits_for_a_remote_lease_and_never_takes_it() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let att = uuid::Uuid::new_v4().to_string();
            rig.bridge
                .host
                .connect(Attach {
                    client: "test-controller".into(),
                    principal: "service:holder".into(),
                    attachment_gen: att.clone(),
                    permissions: vec![Permission::View, Permission::Control],
                    authorization_ms: 60_000,
                })
                .unwrap();
            rig.bridge
                .host
                .welcome_r9(&att, rig.bridge.clock.now())
                .unwrap();
            let sent = rig.task();
            let target = rig.agent();
            let (binding, _) = rig.bridge.host.binding_for_work(&att, &target).unwrap();
            let acquire = json!({"type":"session","data":{"v":1,"op":"acquire","id":uuid::Uuid::new_v4().to_string(),"binding":binding,"takeover":false}});
            let effects = rig.bridge.host.receive(
                &att,
                acquire.to_string().as_bytes(),
                rig.bridge.clock.now(),
            );
            rig.bridge.exec(
                effects,
                &mut Cx {
                    client: &rig.app.astation_client,
                    sessions: &mut rig.sessions,
                },
            );
            assert_eq!(
                rig.bridge.host.lease_holder(rig.sid.as_str()),
                Some(att.as_str())
            );
            assert_eq!(rig.bridge.controller(rig.sid.as_str()), Some("Integration"));
            rig.enqueue(&sent);
            rig.until(|r| r.work(&sent).state.to_string() == "delivered (agent not ready)")
                .await;
            assert_eq!(
                rig.bridge.host.lease_holder(rig.sid.as_str()),
                Some(att.as_str())
            );
            let mut binding = binding;
            binding.lease_epoch = rig.bridge.host.lease_epoch(rig.sid.as_str());
            let release = json!({"type":"session","data":{"v":1,"op":"release","id":uuid::Uuid::new_v4().to_string(),"binding":binding}});
            let effects = rig.bridge.host.receive(
                &att,
                release.to_string().as_bytes(),
                rig.bridge.clock.now(),
            );
            rig.bridge.exec(
                effects,
                &mut Cx {
                    client: &rig.app.astation_client,
                    sessions: &mut rig.sessions,
                },
            );
            rig.until(|r| r.work(&sent).state.in_turn()).await;
            assert_eq!(
                rig.bridge.host.lease_holder(rig.sid.as_str()),
                rig.bridge.host_work_attachment(),
                "the host's own, free by then"
            );
            assert_eq!(rig.bridge.controller(rig.sid.as_str()), Some("Task"));
            // The wheel scrolls through the turn and leaves its control, as the
            // window's focus does; a key takes it, as an empty input does.
            for look in [&b"\x1b[<64;10;5M"[..], b"\x1b[I", b"\x1b[O"] {
                rig.bridge
                    .local_input(
                        &rig.sid,
                        look.to_vec(),
                        &rig.app.astation_client,
                        &mut rig.sessions,
                    )
                    .unwrap();
                assert_eq!(
                    rig.bridge.host.lease_holder(rig.sid.as_str()),
                    rig.bridge.host_work_attachment(),
                    "{look:?}"
                );
            }
            rig.bridge
                .local_input(
                    &rig.sid,
                    vec![],
                    &rig.app.astation_client,
                    &mut rig.sessions,
                )
                .unwrap();
            assert_eq!(rig.bridge.host.lease_holder(rig.sid.as_str()), None);
        });
    }

    /// A task's turn keeps chat messages for as long as it runs, past the day
    /// its pause lasts too.
    #[test]
    fn a_tasks_turn_keeps_messages_past_its_pauses_day() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let sent = rig.task();
            rig.enqueue(&sent);
            rig.until(|r| r.work(&sent).state.in_turn()).await;
            let sid = rig.sid.to_string();
            for pause in rig.bridge.view_pauses.get_mut(&sid).unwrap() {
                (pause.until_wall_ms, pause.until_mono_ms) = (0, 0);
            }
            rig.until(|r| !r.bridge.view_pauses.contains_key(&sid))
                .await;
            for _ in 0..2 {
                rig.until(|_| true).await;
                assert_eq!(rig.bridge.host.wait_reason(&sid), Some(WaitReason::Task));
            }
            std::fs::write(rig.fake.join("complete"), "").unwrap();
            rig.until(|r| r.bridge.host.wait_reason(&sid).is_none())
                .await;
        });
    }

    /// `principal`'s chat message to the rig's session, its rights as
    /// `authority` has them.
    fn message_from(rig: &mut LocalRig, principal: &str, authority: Option<Authority>) {
        let att = uuid::Uuid::new_v4().to_string();
        let attach = Attach {
            client: principal.into(),
            principal: principal.into(),
            attachment_gen: att.clone(),
            permissions: vec![Permission::View, Permission::Control],
            authorization_ms: 60_000,
        };
        let now = rig.bridge.clock.now();
        let effects = rig.bridge.host.connect(attach).unwrap();
        if let Some(authority) = authority {
            rig.bridge.host.scope_attachment(&att, authority);
        }
        rig.bridge.host.welcome_r9(&att, now).unwrap();
        rig.run(effects);
        chat_message(rig, &att);
    }

    /// The attachment `att` sends FROM_THE_CHAT, which waits.
    fn chat_message(rig: &mut LocalRig, att: &str) {
        let id = uuid::Uuid::new_v4().to_string();
        let now = rig.bridge.clock.now();
        let (mut binding, _) = (rig.bridge.host)
            .binding_for_work(att, &rig.agent())
            .unwrap();
        binding.lease_epoch = None;
        let submit = json!({"type": "session", "data": {"v": 1, "op": "submit",
            "id": uuid::Uuid::new_v4().to_string(), "binding": binding, "request_id": id,
            "kind": "prompt", "payload": {"text": "FROM_THE_CHAT"},
            "acquire": true, "deliver": "queue"}});
        let effects = (rig.bridge.host).receive(att, submit.to_string().as_bytes(), now);
        rig.run(effects);
        assert_eq!(rig.bridge.host.kept(rig.sid.as_str()).len(), 1);
    }

    /// A service's message waits as long as the group of its session can't be
    /// told (a restart, a changed group whose document isn't here yet), and is
    /// refused once the session is known to be in none of its groups.
    #[test]
    fn a_services_message_waits_while_its_sessions_group_cant_be_told() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let sid = rig.sid.clone();
            rig.joins(&sid).await;
            let sent = rig.task();
            rig.enqueue(&sent);
            rig.until(|r| r.work(&sent).state.in_turn()).await;
            let group = rig.bridge.group_of(sid.as_str()).unwrap();
            let mut may = rig_service("svc-rig");
            may.scope.as_mut().unwrap().groups = Some(vec![group.clone()]);
            message_from(&mut rig, "service:svc-rig", Some(may));
            let waits = |r: &LocalRig| r.bridge.host.kept(r.sid.as_str()).len() == 1;

            // The group's document goes, and with it the session's group.
            let document = group_document();
            let state = root.join("runtime");
            let kept = state.join(crate::runtime::group_documents::DIR);
            std::fs::remove_file(kept.join(document.repos_hash().to_hex())).unwrap();
            document_station(&mut rig, root);
            rig.until(|r| r.bridge.host.session_group(r.sid.as_str()).is_none())
                .await;
            idle(&mut rig, 500).await;
            assert!(waits(&rig));

            // It is back.
            keep_document(root, &document);
            document_station(&mut rig, root);
            let is_in = |r: &LocalRig| r.bridge.host.session_group(r.sid.as_str()) == Some(&group);
            rig.until(is_in).await;
            idle(&mut rig, 500).await;
            assert!(waits(&rig));

            // The session is in another repo.
            let other = Some("github.com/a/b".to_string());
            rig.bridge.repos.session(sid.as_str(), other, None);
            rig.until(|r| !waits(r)).await;
        });
    }

    /// The next runtime knows a task's turn by its pause on disk alone, once
    /// the task's receipt says no more what became of it: that is read before
    /// a chat message that waits can go into the turn.
    #[test]
    fn a_message_after_a_restart_waits_for_the_tasks_pause() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let sent = rig.task();
            rig.enqueue(&sent);
            rig.until(|r| r.work(&sent).state.in_turn()).await;
            let sid = rig.sid.to_string();
            message_from(&mut rig, "member:dev-phone", None);
            let attempt = rig.work(&sent).attempt_id.unwrap();
            let unknown = DispatchReport::Unknown;
            let effects = rig.bridge.host.dispatch_report(&attempt, unknown);
            rig.run(effects);
            restart(&mut rig, &root.join("runtime/rig-profile"), |_| {});
            // As a session adopted before it left it: the list was asked then.
            let own = HashSet::from(["member:dev-phone".to_string()]);
            rig.bridge.host.set_members(Some(own));
            let given = |r: &LocalRig| {
                let input = std::fs::read_to_string(r.fake.join("input"));
                input.unwrap().contains("FROM_THE_CHAT")
            };
            idle(&mut rig, 500).await;
            assert_eq!(rig.bridge.host.kept(&sid).len(), 1, "into the task's turn");
            assert_eq!(rig.bridge.host.wait_reason(&sid), Some(WaitReason::Task));
            std::fs::write(rig.fake.join("complete"), "").unwrap();
            rig.until(given).await;
        });
    }

    /// Host work gives the session back once the agent took a prompt that
    /// only `delivers` something, whatever an earlier prompt left behind.
    #[test]
    fn a_delivery_the_agent_took_holds_no_lease() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let sent = rig.task();
            rig.enqueue(&sent);
            rig.until(|r| r.work(&sent).state.in_turn()).await;
            let sid = rig.sid.to_string();
            let holder = rig.bridge.host.lease_holder(&sid);
            assert_eq!(holder, rig.bridge.host_work_attachment());
            assert!(holder.is_some());
            let pauses = rig.bridge.view_pauses.get_mut(&sid).unwrap();
            pauses[0].delivers = true;
            let left = crate::runtime::prompt_tags::Pause {
                receipt_id: uuid::Uuid::new_v4().to_string(),
                tag: "0000-0000-0000".into(),
                delivers: false,
                ..pauses[0].clone()
            };
            pauses.insert(0, left);
            rig.until(|r| r.bridge.host.lease_holder(&sid).is_none())
                .await;
        });
    }

    /// Counts the rows written to `return_grants`, `results` and `work` from
    /// now on (temporary triggers: inserts, updates, deletes).
    fn count_writes(rig: &LocalRig) {
        let mut sql = "CREATE TEMP TABLE writes(t TEXT NOT NULL);".to_string();
        for table in ["return_grants", "results", "work"] {
            for (n, event) in ["INSERT", "UPDATE", "DELETE"].iter().enumerate() {
                sql.push_str(&format!(
                    "CREATE TEMP TRIGGER w_{table}_{n} AFTER {event} ON main.{table}
                    BEGIN INSERT INTO writes VALUES('{table}'); END;"
                ));
            }
        }
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .execute_batch(&sql)
            .unwrap();
    }

    fn writes(rig: &LocalRig, table: &str) -> i64 {
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .query_row("SELECT count(*) FROM writes WHERE t=?1", [table], |r| {
                r.get(0)
            })
            .unwrap()
    }

    /// Passes of the runtime for `ms` (each a scheduling pass, 100 ms apart).
    async fn idle(rig: &mut LocalRig, ms: u64) {
        let until = Instant::now() + Duration::from_millis(ms);
        rig.until(|_| Instant::now() >= until).await;
    }

    /// The rig's documents read from a Station's `Copies`, by an unlocked agent.
    fn document_station(
        rig: &mut LocalRig,
        root: &Path,
    ) -> Arc<crate::runtime::group_documents::tests::Copies> {
        use crate::runtime::group_documents::{GroupDocuments, tests};
        let station = Arc::new(tests::Copies::default());
        let agent = tests::Agent::default();
        agent.0.store(true, Ordering::SeqCst);
        let state = root.join("runtime");
        rig.bridge.documents = GroupDocuments::new(&state, station.clone(), Arc::new(agent));
        station
    }

    /// The task `sent` under an open return grant whose sender is the rig's
    /// own session.
    fn grant(rig: &LocalRig, sent: &WorkTask) {
        grant_from(rig, sent, origin_of(rig));
    }

    /// The task `sent` under an open return grant whose sender is `origin`,
    /// as `collab_accept` makes it.
    fn grant_from(rig: &LocalRig, sent: &WorkTask, origin: Origin) {
        let store = rig.bridge.work.store.as_ref().unwrap();
        let tx = store.db.unchecked_transaction().unwrap();
        results::save_grant(
            &tx,
            &ReturnGrant {
                task_id: sent.task_id.clone(),
                workflow_id: sent.workflow_id.clone(),
                origin,
            },
        )
        .unwrap();
        tx.commit().unwrap();
    }

    fn reply(rig: &mut LocalRig, task: &str, text: &str, vault: &[&str]) -> Result<String, String> {
        rig.bridge
            .collab_reply(
                &rig.sid,
                crate::runtime::collab::ReplyRequest {
                    id: task.into(),
                    text: text.into(),
                    memory: vec![],
                    vault: vault.iter().map(|v| v.to_string()).collect(),
                },
                &rig.sessions,
            )
            .map(|made| match made {
                crate::runtime::collab::Replied::Reply(row) => row.result_id,
                crate::runtime::collab::Replied::Message(id) => id,
            })
            .map_err(|e| e.to_string())
    }

    /// Spec section 10, "Storage": a grant or result is written when its
    /// state changes, never on a pass where nothing did. "Ending early": a
    /// sender that is gone cancels nothing: its task goes on and completes,
    /// its reply kept.
    #[test]
    fn grants_are_written_on_change_only_and_a_gone_sender_keeps_its_task() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let sender = start_session(&mut rig, &root.join("repo")).await;
            let mut origin = origin_of(&rig);
            origin.target.session_id = sender.to_string();
            origin.target.process_gen = rig.sessions[&sender].process_gen.clone();
            let sent = rig.task();
            rig.enqueue(&sent);
            grant_from(&rig, &sent, origin);
            count_writes(&rig);
            let task = sent.task_id.clone();
            rig.until(|r| r.work(&sent).turn_id.is_some()).await;
            // The sending process ends: the grant ends, once.
            rig.sessions[&sender].stop().unwrap();
            rig.until(|r| grant_state(r, &task) == "ended").await;
            idle(&mut rig, 500).await;
            assert_eq!(writes(&rig, "return_grants"), 1);
            assert_eq!(reply(&mut rig, &task, "done", &[]).map(|_| ()), Ok(()));
            std::fs::write(rig.fake.join("complete"), "").unwrap();
            rig.until(|r| r.work(&sent).state.status == Status::Completed)
                .await;
            idle(&mut rig, 300).await;
            let written =
                |r: &LocalRig| ["work", "results", "return_grants"].map(|table| writes(r, table));
            let before = written(&rig);
            assert_eq!(before[1], 2, "the reply, then until when it is kept");
            assert_eq!(before[2], 1);
            // Nothing changes: nothing is written, pass after pass.
            idle(&mut rig, 800).await;
            assert_eq!(written(&rig), before);
            assert_eq!(rig.work(&sent).state.to_string(), "completed");
        });
    }

    /// A task of this host's own (`local`) to the rig's session, written as
    /// it is in `status`, its prompt's receipt one no host has; its id.
    fn insert_task(rig: &LocalRig, status: Status, expires_at: u64) -> String {
        let mut record = rig.record(&WorkTask {
            expires_at,
            ..rig.task()
        });
        record.state.enter(status);
        insert_record(rig, &record);
        record.task.task_id
    }

    /// `record` as it is, in the rig's store.
    fn insert_record(rig: &LocalRig, record: &WorkRecord) {
        let store = rig.bridge.work.store.as_ref().unwrap();
        store
            .db
            .execute(
                "INSERT INTO work(id,record,kind,status,reason,n,at_ms)
                VALUES(?1,?2,?3,?4,?5,?6,?7)",
                rusqlite::params![
                    record.task.task_id,
                    serde_json::to_string(record).unwrap(),
                    record.state.kind.as_str(),
                    record.state.status.as_str(),
                    record.state.reason.as_ref().map(Reason::as_text),
                    record.state.n,
                    record.state.at,
                ],
            )
            .unwrap();
    }

    fn stored(rig: &LocalRig, id: &str) -> host_work::State {
        stored_record(rig, id).state
    }

    /// The task `id`'s status, with its reason in brackets.
    fn said(rig: &LocalRig, id: &str) -> String {
        stored(rig, id).to_string()
    }

    /// A remote controller (`service:holder`) attached with `control`; its
    /// attachment.
    fn controller(rig: &mut LocalRig) -> String {
        let att = uuid::Uuid::new_v4().to_string();
        rig.bridge
            .host
            .connect(Attach {
                client: "test-controller".into(),
                principal: "service:holder".into(),
                attachment_gen: att.clone(),
                permissions: vec![Permission::View, Permission::Control],
                authorization_ms: 60_000,
            })
            .unwrap();
        rig.bridge
            .host
            .welcome_r9(&att, rig.bridge.clock.now())
            .unwrap();
        att
    }

    /// Two local tasks of the rig's session: one completed at its turn's
    /// end under a return grant, one waiting behind a remote controller's
    /// lease.
    async fn completed_and_waiting(rig: &mut LocalRig) -> (WorkTask, WorkTask) {
        let done = rig.task();
        rig.enqueue(&done);
        grant(rig, &done);
        rig.until(|r| r.work(&done).turn_id.is_some()).await;
        std::fs::write(rig.fake.join("complete"), "").unwrap();
        rig.until(|r| r.work(&done).state.status == Status::Completed)
            .await;
        let att = controller(rig);
        let queued = rig.task();
        let target = rig.agent();
        let (binding, _) = rig.bridge.host.binding_for_work(&att, &target).unwrap();
        let acquire = json!({"type":"session","data":{"v":1,"op":"acquire","id":uuid::Uuid::new_v4().to_string(),"binding":binding,"takeover":false}});
        let effects =
            rig.bridge
                .host
                .receive(&att, acquire.to_string().as_bytes(), rig.bridge.clock.now());
        rig.bridge.exec(
            effects,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        rig.enqueue(&queued);
        rig.until(|r| r.work(&queued).state.to_string() == "delivered (agent not ready)")
            .await;
        (done, queued)
    }

    /// A device-list write fault (§R9.3) holds the list, fences every
    /// remote principal and `local` in memory, and halts the session
    /// journal: `local`'s waiting tasks wait on, `host not ready`, and a
    /// completed one is as it was.
    #[test]
    fn a_device_list_fault_pauses_local_tasks() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let (done, queued) = completed_and_waiting(&mut rig).await;
            let completed = rig.work(&done).state;
            device_list_fault(&mut rig);
            rig.until(|r| r.work(&queued).state.to_string() == "delivered (host not ready)")
                .await;
            // The completed one is as it was (local work is paused while
            // the list is held: its return grant is looked at no more).
            idle(&mut rig, 300).await;
            assert_eq!(rig.work(&done).state, completed);
        });
    }

    /// A device-list write fault (§R9.3) as the rig's bridge meets it: the
    /// rig's list pinned and left as a write fault leaves it (its fault
    /// record, so it opens held), then the session host's part (every
    /// remote principal and `local` fenced in memory, the journal halted).
    fn device_list_fault(rig: &mut LocalRig) {
        use crate::session_protocol::membership::{HostFences, HostPin, MembershipHost};
        let pairing = crate::paths::ProfilePaths::in_dir(&rig.root).pairing;
        let journal = rig.root.join("runtime/journal");
        let list = rig.bridge.membership.as_ref().unwrap().membership().clone();
        let pin = HostPin {
            host_id: "host".into(),
            host_trust_gen: 1,
        };
        MembershipHost::pin(&pairing, &journal, &pin, &list, &secret("rig host")).unwrap();
        std::fs::write(
            rig.root.join("pairing/membership.fault"),
            br#"{"v":1,"runtime_epoch":1,"file":"membership.json","at":1}"#,
        )
        .unwrap();
        let mut fences = HostFences::new(&mut rig.bridge.host);
        let (m, _) = MembershipHost::open(&pairing, &journal, 1, &host_now(), &mut fences)
            .unwrap()
            .unwrap();
        let mut effects = fences.effects;
        assert!(m.held().is_some() || m.faulted().is_some());
        rig.bridge.membership = Some(m);
        effects.extend(rig.bridge.host.membership_fault(None));
        rig.bridge.exec(
            effects,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
    }

    /// The restart that ends a device-list fault's halt, with the list
    /// reconciled (its fault record and the mirror gone, as
    /// `MembershipHost::reconcile` leaves them): the broker goes with no
    /// clean close and the next one opens over the same journal, store and
    /// `runtime.toml`, the rig's sessions adopted as their workers run, the
    /// pinned list opened as the runtime opens its pin. The order is the
    /// rig's: a real host restarts held and a managing device reconciles it
    /// then; here the records go before the next broker opens, so it never
    /// runs held.
    fn restart_reconciled(rig: &mut LocalRig) {
        let profile = rig.root.clone();
        restart(rig, &profile, |root| {
            std::fs::remove_file(root.join("pairing/membership.fault")).unwrap();
            let mirror = root.join("runtime/journal/membership_fault");
            if mirror.exists() {
                std::fs::remove_file(mirror).unwrap();
            }
        });
    }

    /// The broker goes with no clean close and the next one opens over the
    /// same journal, store and `runtime.toml`, the rig's sessions adopted as
    /// their workers run, the list pinned in `profile` opened; `between`
    /// changes the files before that.
    fn restart(rig: &mut LocalRig, profile: &Path, between: impl FnOnce(&Path)) {
        let root = rig.root.clone();
        let config = rig.bridge.work.config.clone();
        // The journal is the old broker's until it goes.
        let scratch = HostBridge::open(
            &root.join("scratch/runtime/journal"),
            None,
            Clock::default(),
        )
        .unwrap();
        drop(std::mem::replace(&mut rig.bridge, scratch));
        between(&root);
        // The last run's host again: a new identity would end what waits.
        let sources = crate::profile::Sources::in_dir(profile);
        let journal = root.join("runtime/journal");
        let mut bridge = HostBridge::open(&journal, Some(&sources), Clock::default()).unwrap();
        bridge.work.config = config;
        bridge.work.store = Some(Store::open(&root.join("runtime")).unwrap());
        rig.bridge = bridge;
        let mut cx = Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        };
        assert!(rig.bridge.adopt_identity(
            &Identity {
                account_id: "acct".into(),
                atem_device_id: "host".into(),
                host_trust_gen: 1
            },
            &mut cx
        ));
        rig.bridge.pairing = None;
        let list = rig.bridge.membership.as_ref().expect("the pinned list");
        assert!(list.held().is_none() && list.faulted().is_none() && !list.is_frozen());
    }

    /// A device-list write fault while a completed task's answer waits to
    /// be delivered: the task completed at its turn's end, the delivery of
    /// its answer queued behind the sender's own running turn. That turn over,
    /// the delivery waits as any `local` task does (`host not ready`): the
    /// answer isn't pasted into the sender while the list is held, and is,
    /// once, after the restart that ends the halt (the list reconciled). The
    /// return grant, `consumed` when the delivery was queued, stays
    /// `consumed` through both: the fault fenced `local` in memory only (the
    /// journal halted first), so the restart brings back the control
    /// generation the grant was made under, and a consumed grant permits no
    /// second delivery. The completed task is as it was, its answer kept as
    /// its reply.
    #[test]
    fn a_device_list_fault_holds_a_completed_tasks_delivery_until_the_restart() {
        const ANSWER: &str = "THE_ANSWER_OF_THE_TASK";
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            // The agent the task goes to.
            let other = start_session(&mut rig, &root.join("repo")).await;
            rig.until(|r| {
                r.sessions[&other].chat_v1
                    && r.sessions[&other].chat.status().state == ChatState::Ready
            })
            .await;
            rig.joins(&other).await;
            // The sender (the rig's session) in a turn of its own, typed at
            // its terminal, in which it sends.
            rig.bridge
                .local_input(
                    &rig.sid,
                    b"\x1b[200~THE_SENDERS_OWN_TURN\x1b[201~\r".to_vec(),
                    &rig.app.astation_client,
                    &mut rig.sessions,
                )
                .unwrap();
            rig.until(|r| r.sessions[&r.sid].chat.status().state == ChatState::Working)
                .await;
            let task = send(&mut rig, send_request("build/host")).unwrap();
            let granted_under = rig.bridge.host.control_gen("local");
            assert_eq!(grant_state(&rig, &task), "open");
            // The task's turn ends with its answer: completed, the answer
            // its reply.
            rig.until(|r| stored_record(r, &task).turn_id.is_some())
                .await;
            assert_eq!(stored_record(&rig, &task).session_id(), other.as_str());
            std::fs::write(
                root.join("fake-added/complete"),
                format!(r#"[{{"type":"text","text":"{ANSWER}"}}]"#),
            )
            .unwrap();
            rig.until(|r| said(r, &task) == "completed").await;
            let completed = stored(&rig, &task);
            // Its delivery is queued behind the sender's own turn, the
            // grant's one delivery used.
            let reply_row = |r: &LocalRig| {
                results::load(&r.bridge.work.store.as_ref().unwrap().db, &task)
                    .unwrap()
                    .unwrap()
            };
            rig.until(|r| reply_row(r).work_id.is_some()).await;
            let delivery = reply_row(&rig).work_id.unwrap();
            // How often the sender's agent was given the answer.
            let pasted = |r: &LocalRig| {
                let input = std::fs::read_to_string(r.fake.join("input")).unwrap_or_default();
                input.matches(ANSWER).count()
            };
            // The grants looked at now, every one of them (as when what
            // they depend on changed): whether they had their look.
            let grants_looked_at = |rig: &mut LocalRig| {
                rig.bridge
                    .collab_pass(
                        &mut Cx {
                            client: &rig.app.astation_client,
                            sessions: &mut rig.sessions,
                        },
                        true,
                    )
                    .unwrap()
            };
            rig.until(|r| said(r, &delivery) == "delivered (agent working)")
                .await;
            assert_eq!(grant_state(&rig, &task), "consumed");
            let kept = reply_row(&rig);
            assert_eq!(kept.reply.text, ANSWER);
            assert_eq!(kept.work_id.as_deref(), Some(delivery.as_str()));

            // The fault, then the end of the sender's own turn: it is ready,
            // and the delivery waits as any `local` task does; the grant is
            // as it was (no grant is looked at while the list is held), and
            // so are the task and its reply.
            device_list_fault(&mut rig);
            std::fs::write(rig.fake.join("complete"), "").unwrap();
            rig.until(|r| said(r, &delivery) == "delivered (host not ready)")
                .await;
            idle(&mut rig, 300).await;
            assert_ne!(
                rig.bridge.host.control_gen("local"),
                granted_under,
                "fenced in memory"
            );
            assert!(!grants_looked_at(&mut rig), "local work is paused");
            assert_eq!(grant_state(&rig, &task), "consumed");
            assert_eq!(stored(&rig, &task), completed);
            assert_eq!(pasted(&rig), 0);

            // The restart, the list reconciled: local work resumes under
            // the control generation the grant was made under.
            restart_reconciled(&mut rig);
            rig.until(|r| !r.bridge.local_attachment().is_empty()).await;
            assert_eq!(rig.bridge.host.control_gen("local"), granted_under);
            rig.until(|r| pasted(r) == 1).await;
            // The grants looked at again: this one stays consumed, its one
            // delivery used.
            assert!(grants_looked_at(&mut rig));
            assert_eq!(grant_state(&rig, &task), "consumed");
            let kept = reply_row(&rig);
            assert_eq!(kept.reply.text, ANSWER);
            assert_eq!(kept.work_id.as_deref(), Some(delivery.as_str()));
            assert_eq!(stored(&rig, &task), completed);
        });
    }

    /// A session journal halted by a failed write, the device list usable,
    /// is a pause, not a change of `local`'s authority: `local` is fenced in
    /// memory only, its tasks wait (none is failed) and its durable control
    /// generation, the one its return grants were made under, is what the
    /// restart brings back.
    #[test]
    fn a_halted_session_journal_pauses_local_tasks() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let (done, queued) = completed_and_waiting(&mut rig).await;
            let accepted = rig.bridge.host.control_gen("local");
            rig.bridge.host.journal_mut().fail_append_of(1, false);
            // The controller's own fence: its lease goes, so the journal is
            // all that holds the task.
            let effects = rig.bridge.host.fence_principal("service:holder", 0);
            rig.bridge.exec(
                effects,
                &mut Cx {
                    client: &rig.app.astation_client,
                    sessions: &mut rig.sessions,
                },
            );
            assert!(rig.bridge.host.journal_halted());
            idle(&mut rig, 500).await;
            assert_ne!(
                rig.bridge.host.control_gen("local"),
                accepted,
                "fenced in memory"
            );
            assert_eq!(rig.work(&done).state.to_string(), "completed");
            assert_eq!(
                rig.work(&queued).state.to_string(),
                "delivered (host not ready)"
            );
            // The durable control state, read as the restart reads it.
            let text = std::fs::read_to_string(root.join("runtime/journal/principals")).unwrap();
            let file: Value =
                serde_json::from_str(text.splitn(3, ' ').nth(2).unwrap().trim_end()).unwrap();
            assert_eq!(
                file["principals"]["local"]["control_gen"].as_u64(),
                Some(accepted)
            );
        });
    }

    /// A running task whose receipt the session host no longer has: how its
    /// turn ended isn't known, so it is Paused, `needs a decision`, and its
    /// agent is free at once: the next task runs. Its expiry ends it no more.
    #[test]
    fn a_running_task_whose_receipt_is_gone_needs_a_decision() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let deadline = host_now().wall_ms + 1_500;
            let lost = insert_task(&rig, Status::Consumed, deadline);
            rig.until(|r| said(r, &lost) == "paused (needs a decision)")
                .await;
            let next = rig.task();
            rig.enqueue(&next);
            rig.until(|r| r.work(&next).state.in_turn()).await;
            rig.until(|_| host_now().wall_ms > deadline).await;
            idle(&mut rig, 300).await;
            assert_eq!(said(&rig, &lost), "paused (needs a decision)");
            assert_eq!(rig.bridge.tasks_status().unwrap().undecided, 1);
        });
    }

    /// A send accepted while its context was still publishing goes on when
    /// its session ends meanwhile: its tasks are made and run, their return
    /// grants ended at their first look, and the task completes at its turn's
    /// end (its answer kept, never delivered).
    #[test]
    fn a_context_send_whose_session_ended_still_makes_its_tasks() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            encryption_on(root);
            let sid = rig.sid.clone();
            rig.joins(&sid).await;
            // The sending session is no longer there.
            let mut origin = origin_of(&rig);
            origin.target.session_id = SessionId::new().to_string();
            origin.target.process_gen = uuid::Uuid::new_v4().to_string();
            let id = publishing(&rig, origin);
            rig.until(|r| publication_tries(r, &id) > 0).await;
            let (tx, rx) = tokio::sync::oneshot::channel();
            tx.send(Ok(vec![snapshot("the published context")]))
                .unwrap();
            rig.bridge.work.context_jobs.insert(id.clone(), rx);
            rig.until(|r| {
                let store = r.bridge.work.store.as_ref().unwrap();
                store.work(&id).unwrap().is_some()
            })
            .await;
            rig.until(|r| grant_state(r, &id) == "ended").await;
            rig.until(|r| {
                std::fs::read_to_string(r.fake.join("input"))
                    .unwrap_or_default()
                    .contains("the published context")
            })
            .await;
            std::fs::write(rig.fake.join("complete"), "").unwrap();
            rig.until(|r| said(r, &id) == "completed").await;
            let store = rig.bridge.work.store.as_ref().unwrap();
            let answer = results::load(&store.db, &id)
                .unwrap()
                .expect("its turn's answer");
            assert_eq!(answer.state, results::ReplyState::Submitted);
            idle(&mut rig, 300).await;
            let store = rig.bridge.work.store.as_ref().unwrap();
            let answer = results::load(&store.db, &id).unwrap().unwrap();
            assert_eq!(answer.work_id, None, "kept, never delivered");
        });
    }

    /// A send whose context was still publishing when `local` lost the
    /// authority it was accepted under makes no task: it is Cancelled,
    /// `sender removed`.
    #[test]
    fn a_context_send_under_a_changed_authority_is_refused() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let mut origin = origin_of(&rig);
            origin.control_gen -= 1;
            let id = publishing(&rig, origin);
            rig.until(|r| sent_state(r, &id) == "cancelled (sender removed)")
                .await;
            assert_eq!(rows(&rig, "work"), 0);
        });
    }

    /// A task `origin` sends to `build` on this host, whose context (a vault
    /// entry) is still publishing; its id.
    fn publishing(rig: &LocalRig, origin: Origin) -> String {
        use crate::runtime::collab_context::{ContextSpec, VaultRef};
        let mut sent = addressed(Some(origin));
        sent.specs = vec![ContextSpec::Vault {
            reference: VaultRef::parse("v-context:1@1").unwrap(),
        }];
        let store = rig.bridge.work.store.as_ref().unwrap();
        let tx = store.db.unchecked_transaction().unwrap();
        crate::runtime::collab::record(&tx, &sent, &[here(rig)], true).unwrap();
        tx.commit().unwrap();
        sent.task_id
    }

    /// This host, as an item goes to it.
    fn here(rig: &LocalRig) -> atem_client::host_mail::HostRef {
        atem_client::host_mail::HostRef {
            host_id: rig.bridge.work_host().atem_device_id,
            host_trust_gen: 1,
        }
    }

    /// A task to `build` on this host, as `collab_send` makes it of `origin`.
    fn addressed(origin: Option<Origin>) -> crate::runtime::collab::Sent {
        let now = host_now().wall_ms;
        crate::runtime::collab::Sent {
            kind: Kind::Task,
            task_id: uuid::Uuid::new_v4().to_string(),
            workflow_id: uuid::Uuid::new_v4().to_string(),
            to: crate::runtime::collab::To::Agents {
                group_id: crate::session_protocol::membership::r9log::group_id(GROUP),
                repo: None,
                session: None,
            },
            origin,
            reply_to: None,
            created_at: now,
            expires_at: now + 60_000,
            text: "check".into(),
            specs: vec![],
            context: vec![],
        }
    }

    /// The work pass drops, about once a minute, the payloads of what
    /// finished a day past its deadline and keeps the record; a task that
    /// waits for a decision keeps its payload whatever its deadline.
    #[test]
    fn the_work_pass_drops_the_payloads_of_settled_records_past_the_retention() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let old = host_now().wall_ms - crate::runtime::host_work::PAYLOAD_RETENTION_MS - 1;
            // Both with a deadline a day past.
            let mut paused = rig.record(&WorkTask {
                expires_at: old,
                ..rig.task()
            });
            paused.state.set(Reason::Interrupted);
            insert_record(&rig, &paused);
            let ids = [
                insert_task(&rig, Status::Completed, old),
                paused.task.task_id,
            ];
            let prompt = |rig: &LocalRig, id: &str| {
                rig.bridge
                    .work
                    .store
                    .as_ref()
                    .unwrap()
                    .work(id)
                    .unwrap()
                    .unwrap()
                    .task
                    .prompt
            };
            idle(&mut rig, 300).await;
            assert!(
                !prompt(&rig, &ids[0]).is_empty(),
                "not before the next pass"
            );
            rig.bridge.work.cleanup = Instant::now();
            idle(&mut rig, 300).await;
            assert_eq!(prompt(&rig, &ids[0]), "", "finished, past the retention");
            assert!(!prompt(&rig, &ids[1]).is_empty(), "undecided");
        });
    }

    /// The bridge hands `work_interrupt` to its handler after the checks
    /// every request has (the host triple, the caller's authority): it
    /// answers a task's sender or owner only, so `local` is `forbidden` (its
    /// own tests are in `delegated/work_interrupt_tests.rs`).
    #[test]
    fn work_interrupt_comes_after_every_requests_checks() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let local = rig.bridge.local_attachment().to_string();
            let ask = |rig: &mut LocalRig, host: &HostTarget| {
                let id = || uuid::Uuid::new_v4().to_string();
                let request = hw::Request::Item(items::Request::WorkInterrupt {
                    v: 1,
                    id: id(),
                    host: host.clone(),
                    task_id: id(),
                    rollback: None,
                });
                rig.bridge.work_request(
                    &local,
                    &request,
                    &mut Cx {
                        client: &rig.app.astation_client,
                        sessions: &mut rig.sessions,
                    },
                )
            };
            let host = rig.bridge.work_host();
            assert_eq!(ask(&mut rig, &host), Err("forbidden".into()), "local");
            let mut other = host.clone();
            other.host_trust_gen += 1;
            assert_eq!(ask(&mut rig, &other), Err("stale_target".into()));
        });
    }

    /// The rig's host with a pinned device list (`acct`, this host at
    /// trust generation 1, a phone holding `control`), opened as the
    /// runtime opens a list pinned while it runs, and the phone's authority,
    /// as its channel resolves it.
    fn pin_phone(rig: &mut LocalRig, root: &Path) -> (u64, Authority) {
        let (log, phone) = pin_phone_log(rig, root);
        (log.log.head().seq, phone)
    }

    /// [`pin_phone`], with the list (and its keys) the phone's channel
    /// verifies.
    fn pin_phone_log(
        rig: &mut LocalRig,
        root: &Path,
    ) -> (
        crate::session_protocol::membership::r9log::TestLog,
        Authority,
    ) {
        use crate::session_protocol::membership::r9log::host_now as now;
        use atem_client::channel::Principal;
        let mut log = TestLog::genesis("acct", &secret("delegated astation"));
        log.add_host("host", 1, &secret("delegated host"));
        log.add_native("dev-phone", &["control", "view"]);
        rig.pin(&root.join("profile"), &log, "delegated host");
        let phone = Authority::resolve(
            &log.log,
            &Principal::Native {
                device_id: "dev-phone".into(),
            },
            None,
            "host",
            1,
            &now(),
            &|_| false,
        )
        .unwrap();
        (log, phone)
    }

    /// The phone's `work_enqueue` of `prompt` to the rig's session.
    fn phone_enqueue(rig: &LocalRig, prompt: &str) -> hw::Request {
        hw::Request::Enqueue {
            v: 1,
            id: uuid::Uuid::new_v4().to_string(),
            host: rig.bridge.work_host(),
            task: WorkTask {
                prompt: prompt.into(),
                ..rig.task()
            },
        }
    }

    /// The phone's request, as its channel hands it to the bridge.
    fn as_phone(
        rig: &mut LocalRig,
        phone: &Authority,
        req: &hw::Request,
    ) -> Result<ResultBody, HostWorkError> {
        rig.bridge.work_request_as(
            "att-phone",
            req,
            Sender::Remote(Box::new(phone.clone())),
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        )
    }

    /// The status of the item a request was answered with.
    fn item_state(reply: &ResultBody) -> host_work::State {
        let ResultBody::Item { item } = reply else {
            panic!("an item: {reply:?}");
        };
        host_work::State {
            status: item.status(),
            reason: item.reason().cloned(),
            n: item.n(),
            at: item.at(),
            kind: item.kind(),
        }
    }

    /// [`item_state`], its reason in brackets, and its `n`.
    fn answered(reply: &ResultBody) -> String {
        let state = item_state(reply);
        format!("{state} n {}", state.n)
    }

    /// A request about the task `task_id`.
    fn query(rig: &LocalRig, task_id: &str) -> hw::Request {
        hw::Request::Item(items::Request::WorkQuery {
            v: 1,
            id: uuid::Uuid::new_v4().to_string(),
            host: rig.bridge.work_host(),
            task_id: task_id.into(),
        })
    }

    /// The cancel of the task `task_id`.
    fn cancel(rig: &LocalRig, task_id: &str) -> hw::Request {
        hw::Request::Item(items::Request::WorkCancel {
            v: 1,
            id: uuid::Uuid::new_v4().to_string(),
            host: rig.bridge.work_host(),
            task_id: task_id.into(),
        })
    }

    fn enqueued(req: &hw::Request) -> String {
        match req {
            hw::Request::Enqueue { task, .. } => task.task_id.clone(),
            _ => unreachable!(),
        }
    }

    /// Design I.4.1, Decision 13: a native member's `work_enqueue` stores its
    /// admission record with the task, durable before the reply (another
    /// connection reads it then): the sender, its key, the target,
    /// the ops and scope it held, no grant expiry (a native's authority doesn't
    /// expire) and the device list's seq. The reply is the item, Delivered with
    /// `n` 1. With no gate open (no feeds, no channel of the phone's) the task
    /// waits, `host not ready`, and its admission doesn't change.
    #[test]
    fn admission_record_freezes_target_grant_and_list_seq() {
        use crate::runtime::delegated::DelegatedSender;
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let (seq, phone) = pin_phone(&mut rig, root);

            let req = phone_enqueue(&rig, "DELEGATED_TASK_PROMPT");
            let task_id = enqueued(&req);
            let reply = as_phone(&mut rig, &phone, &req).unwrap();
            let db = rusqlite::Connection::open(root.join("runtime/host-work.sqlite")).unwrap();
            let text: String = db
                .query_row("SELECT record FROM work WHERE id=?1", [&task_id], |r| {
                    r.get(0)
                })
                .unwrap();
            let record: WorkRecord = serde_json::from_str(&text).unwrap();
            let admission = Admission {
                principal: "member:dev-phone".into(),
                principal_key: atem_client::membership::service_key_fingerprint(&phone.key)
                    .unwrap(),
                sender: DelegatedSender::Native {
                    device_id: "dev-phone".into(),
                },
                ops_at_admission: atem_client::principal::op_names(&Op::ALL.into_iter().collect())
                    .into_iter()
                    .map(String::from)
                    .collect(),
                scope_at_admission: Value::Null,
                grant_expires_at: None,
                device_list_seq: seq,
                mailbox: None,
            };
            assert_eq!(record.delegated, admission);
            let hw::Request::Enqueue { task, .. } = &req else {
                unreachable!()
            };
            assert_eq!(record.task.target, task.target);
            assert_eq!(record.agent, Some(rig.agent()));
            assert_eq!(answered(&reply), "delivered n 1");

            // A retry is the recorded task, its admission as it was.
            let mut retry = req.clone();
            if let hw::Request::Enqueue { id, .. } = &mut retry {
                *id = uuid::Uuid::new_v4().to_string();
            }
            assert!(as_phone(&mut rig, &phone, &retry).is_ok());
            rig.until(|r| said(r, &task_id) == "delivered (host not ready)")
                .await;
            idle(&mut rig, 300).await;
            let after = stored_record(&rig, &task_id);
            assert_eq!(after.state.to_string(), "delivered (host not ready)");
            assert_eq!(after.state.n, 2, "one change, one step");
            assert_eq!(after.delegated, admission);
            assert!(
                !std::fs::read_to_string(rig.fake.join("input"))
                    .unwrap_or_default()
                    .contains("DELEGATED_TASK_PROMPT")
            );
        });
    }

    /// A retry of a request whose payload was dropped is answered from its
    /// record by its digest, as before the drop: the same `work_enqueue` gets
    /// the item as recorded, another content `request_id_reused`.
    #[test]
    fn a_retry_after_its_payload_was_dropped_is_deduplicated_by_its_digest() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let (_, phone) = pin_phone(&mut rig, root);
            let host = rig.bridge.work_host();
            let task = rig.task();
            let enqueue = |task: &WorkTask| hw::Request::Enqueue {
                v: 1,
                id: uuid::Uuid::new_v4().to_string(),
                host: host.clone(),
                task: task.clone(),
            };
            assert!(as_phone(&mut rig, &phone, &enqueue(&task)).is_ok());
            // It is finished before it is dispatched.
            let cancel = cancel(&rig, &task.task_id);
            assert!(as_phone(&mut rig, &phone, &cancel).is_ok());
            let recorded = as_phone(&mut rig, &phone, &enqueue(&task)).unwrap();
            assert_eq!(answered(&recorded), "cancelled (by sender) n 2");
            let store = rig.bridge.work.store.as_ref().unwrap();
            let dropped = store
                .drop_payloads(task.expires_at + crate::runtime::host_work::PAYLOAD_RETENTION_MS)
                .unwrap();
            assert_eq!(dropped.tasks, 1);
            assert_eq!(rig.work(&task).task.prompt, "");
            assert_eq!(as_phone(&mut rig, &phone, &enqueue(&task)), Ok(recorded));
            let mut other = task.clone();
            other.prompt.push('!');
            assert_eq!(
                as_phone(&mut rig, &phone, &enqueue(&other)),
                Err("request_id_reused".into())
            );
        });
    }

    /// A submitted reply that can't be carried to its sender (here its text
    /// was damaged after it was checked) uses up its one delivery; the reply
    /// stays readable (`atem message status`).
    #[test]
    fn an_undeliverable_result_uses_up_its_grant() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            // The rig's session sends to itself.
            let sent = rig.task();
            rig.enqueue(&sent);
            grant(&rig, &sent);
            let id = sent.task_id.clone();
            rig.until(|r| r.work(&sent).turn_id.is_some()).await;
            assert!(reply(&mut rig, &id, "a fine reply", &[]).is_ok());
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .db
                .execute(
                    "UPDATE results SET record=json_set(record,'$.text',?2) WHERE task_id=?1",
                    rusqlite::params![id, "bell \u{7}"],
                )
                .unwrap();
            std::fs::write(rig.fake.join("complete"), "").unwrap();
            rig.until(|r| grant_state(r, &id) != "open").await;
            assert_eq!(said(&rig, &id), "completed");
            let row = results::load(&rig.bridge.work.store.as_ref().unwrap().db, &id)
                .unwrap()
                .unwrap();
            assert_eq!(row.state, results::ReplyState::Submitted);
            assert!(row.work_id.is_none(), "nothing was queued");
            assert_eq!(grant_state(&rig, &id), "consumed");
        });
    }

    /// Malformed references and text out of bounds are refused before a
    /// result row exists (spec section 10; a reply's vault reference names
    /// its entry).
    #[test]
    fn a_malformed_reply_is_refused_before_a_row_exists() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let sent = rig.task();
            rig.enqueue(&sent);
            let task = rig.work(&sent).task.task_id;
            rig.until(|r| r.work(&sent).turn_id.is_some()).await;
            let stored = |rig: &LocalRig| {
                let store = rig.bridge.work.store.as_ref().unwrap();
                results::load(&store.db, &task).unwrap().is_some()
            };
            let long = "x".repeat(16 * 1024 + 1);
            for (text, vault, error) in [
                (
                    "a bare reference",
                    &["v-context@1"][..],
                    "ambiguous vault reference v-context@1: a reply names the entry, ID:ENTRY@VERSION",
                ),
                (long.as_str(), &[][..], "a reply's text is at most 16 KiB"),
                ("a bell \u{7}", &[][..], "the reply has control characters"),
                (
                    "clear \u{1b}[2J",
                    &[][..],
                    "the reply has control characters",
                ),
                ("over\rwritten", &[][..], "the reply has control characters"),
            ] {
                assert_eq!(
                    reply(&mut rig, &task, text, vault),
                    Err(error.to_string()),
                    "{text:.20}"
                );
                assert!(!stored(&rig), "{text:.20}");
            }
            // At the bound, with newlines and tabs: stored.
            let text = format!("{}\n\t", "x".repeat(16 * 1024 - 2));
            assert!(reply(&mut rig, &task, &text, &[]).is_ok());
            assert!(stored(&rig));
        });
    }

    fn send_request(to: &str) -> crate::runtime::collab::SendRequest {
        crate::runtime::collab::SendRequest {
            kind: Kind::Task,
            to: to.into(),
            text: "check".into(),
            memory: vec![],
            vault: vec![],
            expires_ms: 60_000,
        }
    }

    /// `atem message send --task` in the rig's session.
    fn send(
        rig: &mut LocalRig,
        request: crate::runtime::collab::SendRequest,
    ) -> Result<String, String> {
        let sid = rig.sid.clone();
        rig.bridge
            .collab_send(Some(&sid), request, &rig.sessions)
            .map(|(id, _)| id)
            .map_err(|e| e.to_string())
    }

    fn rows(rig: &LocalRig, table: &str) -> i64 {
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }

    fn counted(rig: &LocalRig, key: &str) -> i64 {
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .query_row(
                "SELECT coalesce(sum(count),0) FROM counters WHERE key=?1",
                [key],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn snapshot(text: &str) -> hw::ContextSnapshot {
        hw::ContextSnapshot {
            kind: hw::ContextKind::Vault,
            id: "v-context:1".into(),
            version: 1,
            digest: hw::digest(text.as_bytes()),
            text: text.into(),
        }
    }

    #[test]
    fn a_task_that_could_never_dispatch_is_refused_before_anything_is_counted() {
        local_test(async |root| {
            let rig = LocalRig::new(root).await;
            let mut sent = addressed(Some(origin_of(&rig)));
            let here = [here(&rig)];
            for (text, problem) in [
                (
                    "x".repeat(40_000),
                    "the prompt with its context is over 32 KiB",
                ),
                (
                    "escape \u{1b}[2J".to_string(),
                    "context has control characters",
                ),
            ] {
                sent.context = vec![snapshot(&text)];
                let error = rig.bridge.collab_accept(&sent, &here, false).unwrap_err();
                assert_eq!(error.to_string(), problem);
                assert_eq!(rows(&rig, "counters"), 0, "{problem}");
                assert_eq!(rows(&rig, "outbox"), 0, "{problem}");
            }
            // The same task without the problem is accepted, and counts once.
            sent.context = vec![snapshot("fits")];
            rig.bridge.collab_accept(&sent, &here, false).unwrap();
            assert_eq!(counted(&rig, &format!("send:{}", sent.workflow_id)), 1);
            assert_eq!(counted(&rig, &format!("hour:{}", rig.sid)), 1);
            assert_eq!(rows(&rig, "outbox"), 1);
        });
    }

    #[test]
    fn a_memory_that_could_never_dispatch_is_refused_at_send() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let memories = crate::memory::store::Store::open(&root.join("knowledge.db")).unwrap();
            memories
                .upsert_memory(&crate::memory::model::Memory {
                    id: "mem_f00dbabe".into(),
                    content: "x".repeat(40_000),
                    ..Default::default()
                })
                .unwrap();
            let mut request = send_request("build/host");
            request.memory = vec!["mem_f00dbabe".into()];
            assert_eq!(
                send(&mut rig, request),
                Err("the prompt with its context is over 32 KiB".into())
            );
            assert_eq!(rows(&rig, "outbox"), 0);
            assert_eq!(rows(&rig, "counters"), 0);
        });
    }

    /// A task has a request (designs/messages-and-tasks.md §1): a blank text
    /// is refused, whatever context goes with it.
    #[test]
    fn a_blank_text_is_refused_with_a_context_too() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let memories = crate::memory::store::Store::open(&root.join("knowledge.db")).unwrap();
            memories
                .upsert_memory(&crate::memory::model::Memory {
                    id: "mem_f00dbabe".into(),
                    content: "a short one".into(),
                    ..Default::default()
                })
                .unwrap();
            for memory in [vec![], vec!["mem_f00dbabe".to_string()]] {
                let request = crate::runtime::collab::SendRequest {
                    text: " \n".into(),
                    memory,
                    ..send_request("build/host")
                };
                assert_eq!(send(&mut rig, request), Err("a task needs text".into()));
            }
            assert_eq!(rows(&rig, "outbox"), 0);
            assert_eq!(rows(&rig, "counters"), 0);
        });
    }

    #[test]
    fn a_bad_address_or_expiry_is_refused_with_its_own_reason() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            for (to, why) in [
                ("bui ld", "invalid address bui ld: group"),
                ("astation", "a task goes to an agent, not to astation"),
                (
                    "nowhere",
                    "no group nowhere of this host; its groups: build",
                ),
            ] {
                assert_eq!(send(&mut rig, send_request(to)), Err(why.into()));
            }
            let mut request = send_request("build/host");
            request.expires_ms = 500;
            assert_eq!(
                send(&mut rig, request),
                Err("expiry must be between 1s and 24h".into())
            );
            assert_eq!(rows(&rig, "counters"), 0);
            assert_eq!(rows(&rig, "outbox"), 0);
        });
    }

    #[test]
    fn unavailable_collaboration_says_what_is_missing() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            rig.bridge.work.error = true;
            assert_eq!(
                send(&mut rig, send_request("build/host")).unwrap_err(),
                "collaboration unavailable: agent hosting records are unavailable; \
                 run `atem runtime restart`"
            );
        });
    }

    #[test]
    fn collaboration_needs_a_pairing() {
        local_test(async |root| {
            let mut bridge =
                HostBridge::open(&root.join("runtime/journal"), None, Clock::default()).unwrap();
            let error = bridge
                .collab_send(None, send_request("build/host"), &BTreeMap::new())
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "collaboration unavailable: pair and verify this device with Astation (`atem pair`)"
            );
        });
    }

    /// A device list pinned while the runtime runs (`atem pair`): the host
    /// hosts from that pass on, so its store opens at once, not at the next
    /// second's read of `runtime.toml` (the pass between would find hosting
    /// on with no store, which reads as a receipt-database fault).
    #[test]
    fn a_list_pinned_while_running_opens_the_store_at_once() {
        local_test(async |root| {
            let mut bridge =
                HostBridge::open(&root.join("runtime/journal"), None, Clock::default()).unwrap();
            bridge.work.available = true;
            bridge.work_config();
            assert!(bridge.work.store.is_none(), "no list: no store is made");
            assert!(!bridge.hosting_enabled());
            // Pinned within the same second as that read.
            bridge.list_pinned_in_test = true;
            bridge.work_config();
            assert!(bridge.work.store.is_some());
            assert!(!bridge.work.error);
            assert!(bridge.hosting_enabled());
        });
    }

    /// A host whose device list goes away runs no collaboration: a queued
    /// local task waits, to its deadline at most
    /// (`a_waiting_task_expires_at_its_deadline_without_a_list`), and is
    /// never dispatched, and a new send is refused with the fix.
    #[test]
    fn collaboration_needs_a_pinned_device_list() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let first = rig.task();
            rig.enqueue(&first);
            rig.until(|r| r.work(&first).state.in_turn()).await;
            let mut second = rig.task();
            second.prompt = "QUEUED_BEHIND_THE_FIRST".into();
            rig.enqueue(&second);
            rig.unpin();
            std::fs::write(rig.fake.join("complete"), "").unwrap();
            // The queued one waits: nothing is dispatched without a list.
            idle(&mut rig, 500).await;
            assert_eq!(rig.work(&second).state.status, Status::Delivered);
            assert_eq!(
                send(&mut rig, send_request("build/host")).unwrap_err(),
                "collaboration unavailable: collaboration needs a pinned device list: \
                 run `atem pair`"
            );
            assert!(
                !std::fs::read_to_string(rig.fake.join("input"))
                    .unwrap_or_default()
                    .contains("QUEUED_BEHIND_THE_FIRST")
            );
        });
    }

    /// `list_pinned` is true for a real pinned list and false once the
    /// list failed to open.
    #[test]
    fn list_pinned_reads_the_real_list_and_its_error() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            rig.unpin();
            rig.pin(&root.join("runtime/rig-profile"), &rig_log(), "rig host");
            assert!(rig.bridge.list_pinned());
            rig.bridge.membership_error = Some("damaged".into());
            assert!(!rig.bridge.list_pinned());
            // The seam never hides an error.
            rig.bridge.list_pinned_in_test = true;
            assert!(!rig.bridge.list_pinned());
        });
    }

    /// The rig's session as the sender of a task.
    fn origin_of(rig: &LocalRig) -> Origin {
        Origin {
            target: rig.agent(),
            control_gen: rig.bridge.host.control_gen("local"),
        }
    }

    /// How often the publication of the sent item `id`'s context failed.
    fn publication_tries(rig: &LocalRig, id: &str) -> u32 {
        let store = rig.bridge.work.store.as_ref().unwrap();
        store
            .db
            .query_row("SELECT attempts FROM outbox WHERE id=?1", [id], |r| {
                r.get(0)
            })
            .unwrap()
    }

    /// What this host recorded of the item `id` it sent.
    fn sent_state(rig: &LocalRig, id: &str) -> String {
        let store = rig.bridge.work.store.as_ref().unwrap();
        let row = crate::runtime::collab::sent(&store.db, id).unwrap();
        let row = row.unwrap();
        row.state().map_or("its task's".into(), ToString::to_string)
    }

    /// Another Claude session in `cwd`, added to the rig's sessions as the
    /// launcher would, its launch repo not read yet.
    async fn start_session(rig: &mut LocalRig, cwd: &Path) -> SessionId {
        start_agent(rig, cwd, &fake_agent(), "fake-added").await
    }

    /// The rig's Claude Code stand-in.
    fn fake_agent() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/approvals/fake-agent.py")
    }

    /// [`start_session`] with `bin` as the agent, its `FAKE_DIR` `fake` under
    /// the rig's root.
    async fn start_agent(rig: &mut LocalRig, cwd: &Path, bin: &Path, fake: &str) -> SessionId {
        let root = rig.root.clone();
        let launcher = Launcher::InProcess(InProcess {
            state: root.join("runtime"),
            socket_dir: root.join("ws"),
            chat_root: root.join("chat"),
        });
        let request = rig.request_in(cwd);
        let fake = root.join(fake);
        std::fs::create_dir_all(&fake).unwrap();
        let (handle, created) = launcher
            .spawn(
                request.clone(),
                LaunchEnv(vec![
                    ("PATH".into(), "/usr/bin:/bin".into()),
                    ("HOME".into(), root.display().to_string()),
                    ("CLAUDE_CLI_BIN".into(), bin.display().to_string()),
                    ("FAKE_DIR".into(), fake.display().to_string()),
                ]),
            )
            .await
            .unwrap();
        let sid = request.session_id.clone();
        rig.sessions.insert(
            sid.clone(),
            BrokerSession::launched(handle, &request, created),
        );
        sid
    }

    /// A session the runtime adds (`Server::insert_session` calls
    /// `session_added`) has its launch's repo and group at once, not at
    /// the next pass: a task handled in between finds it.
    #[test]
    fn a_session_added_since_the_last_pass_has_its_repo_at_once() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let sid = start_session(&mut rig, &root.join("repo")).await;
            assert_eq!(rig.bridge.repos.key_of(sid.as_str()), None);
            rig.bridge.session_added(&sid);
            assert_eq!(rig.bridge.repos.key_of(sid.as_str()), Some("local:repo"));
            rig.bridge.session_removed(&sid, None);
            assert!(rig.bridge.repos.key_of(sid.as_str()).is_none());
        });
    }

    /// Every statement traced (`plans_scan_no_kept_table`).
    static TRACED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

    fn traced(sql: &str) {
        TRACED.lock().unwrap().push(sql.to_string());
    }

    /// Every statement a start (its recovery), the 100 ms passes, the payload
    /// pass, a send (one no agent matches yet, one that finds its agent) and a
    /// reply run on the work store reads the tables that keep closed records only through an index
    /// that leaves them out: no plan scans one, and beside 3000 closed
    /// records no statement takes more VM steps than beside 1000.
    #[test]
    fn a_start_a_pass_a_send_and_a_reply_scan_no_kept_table() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            TRACED.lock().unwrap().clear();
            rig.bridge
                .work
                .store
                .as_mut()
                .unwrap()
                .db
                .trace(Some(traced));
            rig.bridge.work.recovered = false;
            rig.bridge.work.cleanup = Instant::now();
            idle(&mut rig, 300).await;
            // A second session, so a send has an agent to reach: one before
            // it belongs to the group, one after.
            let cwd = root.join("repo");
            let other = start_session(&mut rig, &cwd).await;
            send(&mut rig, send_request("build/host")).unwrap();
            idle(&mut rig, 300).await;
            rig.joins(&other).await;
            let item = send(&mut rig, send_request("build/host")).unwrap();
            let sent = rig.task();
            rig.enqueue(&sent);
            rig.until(|r| r.work(&sent).turn_id.is_some()).await;
            let task = sent.task_id.clone();
            let first = reply(&mut rig, &task, "the answer", &[]).unwrap();
            let again = reply(&mut rig, &task[..8], "the answer", &[]).unwrap();
            assert_eq!(again, first);
            // `atem message status`: inside the session and from outside
            // any.
            let sid = rig.sid.clone();
            for caller in [Some(&sid), None] {
                let shown = rig.bridge.collab_status(caller, &item[..8]).unwrap();
                assert_eq!(shown.id, item);
            }
            idle(&mut rig, 300).await;
            rig.bridge.work.store.as_mut().unwrap().db.trace(None);
            let statements: std::collections::BTreeSet<String> = TRACED
                .lock()
                .unwrap()
                .iter()
                .filter(|sql| {
                    let head = sql.trim_start().to_ascii_uppercase();
                    ["SELECT", "INSERT", "UPDATE", "DELETE", "WITH"]
                        .iter()
                        .any(|verb| head.starts_with(verb))
                })
                .cloned()
                .collect();
            // What each of those runs is among them.
            for seen in [
                "CROSS JOIN launches l",
                "FROM return_grants WHERE state='open'",
                "FROM return_grants WHERE task_id=",
                "FROM grant_dues WHERE due_ms",
                "SELECT id FROM outbox WHERE id>=",
                "FROM outbox WHERE id=",
                "FROM outbox\n        WHERE publishing=1 AND next_try_ms<=",
                "WHERE r.state='publishing' AND r.next_try_ms<=",
                "CROSS JOIN work w ON w.id=o.id WHERE o.kind='work' ORDER BY",
            ] {
                assert!(
                    statements.iter().any(|sql| sql.contains(seen)),
                    "never ran: {seen}"
                );
            }
            let db = &rig.bridge.work.store.as_ref().unwrap().db;
            let scans: Vec<(String, Vec<String>)> = statements
                .iter()
                .map(|sql| {
                    (
                        sql.clone(),
                        crate::runtime::host_work::kept_table_scans(db, sql),
                    )
                })
                .filter(|(_, (_, scans))| !scans.is_empty())
                .map(|(sql, (steps, _))| (sql, steps))
                .collect();
            assert!(scans.is_empty(), "{scans:#?}");
            // Nor does any step through an index over closed records: run
            // again (and rolled back) beside 1200, then 3600 of them (their
            // resolutions spread over the rig's session and two others),
            // each statement takes as many VM steps.
            let steps = |db: &rusqlite::Connection| -> Vec<i32> {
                statements
                    .iter()
                    .map(|sql| {
                        db.execute_batch("SAVEPOINT measure").unwrap();
                        let steps = db.prepare(sql).map_or(0, |mut q| {
                            let n = q.parameter_count();
                            if let Ok(mut rows) =
                                q.query(rusqlite::params_from_iter(std::iter::repeat_n("x", n)))
                            {
                                while let Ok(Some(_)) = rows.next() {}
                            }
                            q.get_status(rusqlite::StatementStatus::VmStep)
                        });
                        db.execute_batch("ROLLBACK TO measure; RELEASE measure")
                            .unwrap();
                        steps
                    })
                    .collect()
            };
            let sessions = ["ses-closedaaaaaa", sid.as_str(), "ses-closedbbbbbb"];
            add_closed_records(db, 0..1200, &sessions);
            let fewer = steps(db);
            add_closed_records(db, 1200..3600, &sessions);
            let more = steps(db);
            let grown: Vec<_> = statements
                .iter()
                .zip(fewer.iter().zip(&more))
                .filter(|(_, (a, b))| a != b)
                .collect();
            assert!(grown.is_empty(), "{grown:#?}");
        });
    }

    thread_local! {
        /// VM steps of every statement the work store ran since the counter
        /// was read (`count_steps`, through `sqlite3_trace_v2`). Per thread:
        /// the callback runs on the thread that runs the statement (the
        /// test's), so tests that count in parallel don't add to each
        /// other's counts.
        static STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    unsafe extern "C" fn count_steps(
        kind: std::os::raw::c_uint,
        _context: *mut std::os::raw::c_void,
        statement: *mut std::os::raw::c_void,
        _elapsed: *mut std::os::raw::c_void,
    ) -> std::os::raw::c_int {
        if kind == rusqlite::ffi::SQLITE_TRACE_PROFILE as std::os::raw::c_uint {
            // SAFETY: a profile event's `statement` is the statement that
            // just ran, valid for the call.
            let steps = unsafe {
                rusqlite::ffi::sqlite3_stmt_status(
                    statement.cast(),
                    rusqlite::ffi::SQLITE_STMTSTATUS_VM_STEP,
                    1,
                )
            };
            STEPS.with(|n| n.set(n.get() + steps.max(0) as u64));
        }
        0
    }

    /// Counts the VM steps of every statement the rig's work store runs.
    fn count_store_steps(rig: &LocalRig) {
        let db = &rig.bridge.work.store.as_ref().unwrap().db;
        // SAFETY: the callback reads only the statement it is given; the
        // connection outlives the rig's passes.
        unsafe {
            rusqlite::ffi::sqlite3_trace_v2(
                db.handle(),
                rusqlite::ffi::SQLITE_TRACE_PROFILE as std::os::raw::c_uint,
                Some(count_steps),
                std::ptr::null_mut(),
            );
        }
    }

    /// `n` tasks of the rig's session Paused with their turn over, each with
    /// a prompt of `prompt` bytes and an open return grant from that session
    /// (as `collab_accept` records them), an hour before their deadline.
    fn add_paused(rig: &LocalRig, n: usize, prompt: usize) {
        let origin = origin_of(rig);
        let store = rig.bridge.work.store.as_ref().unwrap();
        let tx = store.db.unchecked_transaction().unwrap();
        for _ in 0..n {
            let mut record = rig.record(&WorkTask {
                expires_at: host_now().wall_ms + 3_600_000,
                prompt: "x".repeat(prompt),
                ..rig.task()
            });
            record.state.set(Reason::Interrupted);
            record.turn_id = Some("turn-0".into());
            insert_record(rig, &record);
            results::save_grant(
                &tx,
                &ReturnGrant {
                    task_id: record.task.task_id,
                    workflow_id: record.task.workflow_id,
                    origin: origin.clone(),
                },
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }

    /// One scheduling pass of the rig, now: the VM steps the work store ran
    /// in it and how long it took.
    fn one_pass(rig: &mut LocalRig) -> (u64, Duration) {
        for s in rig.sessions.values_mut() {
            s.pump();
        }
        rig.bridge.work.scheduled = Instant::now();
        STEPS.with(|n| n.set(0));
        let started = Instant::now();
        rig.bridge.tick(&mut rig.app, &mut rig.sessions, false);
        (STEPS.with(std::cell::Cell::get), started.elapsed())
    }

    fn paused(rig: &LocalRig) -> i64 {
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .query_row("SELECT count(*) FROM work WHERE status='paused'", [], |r| {
                r.get(0)
            })
            .unwrap()
    }

    /// Passes until no return grant is due (after a change, at most
    /// `GRANTS_PER_PASS` are looked at a pass); how many it took.
    fn drain(rig: &mut LocalRig) -> usize {
        for n in 1..=64 {
            one_pass(rig);
            let due: i64 = rig
                .bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .db
                .query_row(
                    "SELECT count(*) FROM grant_dues WHERE due_ms<=?1",
                    [host_now().wall_ms],
                    |r| r.get(0),
                )
                .unwrap();
            if due == 0 {
                return n;
            }
        }
        panic!("grants still due after 64 passes");
    }

    /// Spec section 17, "Scaling": a 100 ms pass where nothing relevant
    /// changed reads no task that waits for a decision and no return grant: beside
    /// 4,000 of them (4 KiB prompts) it runs exactly the VM steps it runs
    /// beside 500. A changed input (here: none recorded yet) makes every
    /// grant due, looked at 256 a pass.
    #[test]
    fn a_pass_where_nothing_changed_does_the_same_work_beside_thousands_of_paused_tasks() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            // The payload pass (once a minute) is not this pass.
            rig.bridge.work.cleanup = Instant::now() + Duration::from_secs(3600);
            // No clock record written within the measured passes.
            let os = delegated_tests::ManualOs::at(host_now().wall_ms);
            delegated_tests::fresh_manual_clock(&mut rig, &os);
            rig.bridge.work.clock_due = Instant::now() + Duration::from_secs(3600);
            count_store_steps(&rig);
            add_paused(&rig, 500, 4096);
            drain(&mut rig);
            let fewer: Vec<u64> = (0..3).map(|_| one_pass(&mut rig).0).collect();
            add_paused(&rig, 3500, 4096);
            assert!(drain(&mut rig) >= 3500 / 256, "new grants, 256 a pass");
            let more: Vec<u64> = (0..3).map(|_| one_pass(&mut rig).0).collect();
            assert_eq!(fewer, more);
            assert_eq!(paused(&rig), 4000);
            rig.bridge.work.inputs = None;
            let (recheck, _) = one_pass(&mut rig);
            assert!(
                recheck > more[0] + 4000 * 10,
                "{recheck} steps make 4000 grants due"
            );
            assert!(drain(&mut rig) >= 4000 / 256 - 1);
            assert_eq!(one_pass(&mut rig).0, more[0]);
            assert_eq!(paused(&rig), 4000);
        });
    }

    /// Timings of a pass beside 4,096 tasks waiting for a decision, with 4 KiB
    /// and 30 KiB prompts (each with an open return grant). Run in release:
    /// `cargo test --release --bin atem -- --ignored --nocapture pass_timings`.
    #[test]
    #[ignore = "a timing report, not a check"]
    fn pass_timings_beside_paused_tasks() {
        for prompt in [4 * 1024, 30 * 1024] {
            local_test(async |root| {
                let mut rig = LocalRig::new(root).await;
                rig.bridge.work.cleanup = Instant::now() + Duration::from_secs(3600);
                count_store_steps(&rig);
                add_paused(&rig, 4096, prompt);
                drain(&mut rig);
                let mut times: Vec<Duration> = (0..21).map(|_| one_pass(&mut rig).1).collect();
                times.sort();
                rig.bridge.work.inputs = None;
                let (_, recheck) = one_pass(&mut rig);
                let mut draining = Vec::new();
                for _ in 0..64 {
                    let (steps, took) = one_pass(&mut rig);
                    if steps <= 1_000 {
                        break;
                    }
                    draining.push(took);
                }
                eprintln!(
                    "4096 paused tasks, {} KiB prompts: pass median {:?}, max {:?}; after an input change {:?}, then {} passes of at most {:?}",
                    prompt / 1024,
                    times[10],
                    times[20],
                    recheck,
                    draining.len(),
                    draining.iter().max().copied().unwrap_or_default()
                );
            });
        }
    }

    /// Records closed long ago, numbered `n` (`closed-<n>`), in every table
    /// that keeps them: settled tasks (of `sessions` in turn), ended grants,
    /// replies, sends to other hosts, and launches. None is open
    /// (`open_records`).
    fn add_closed_records(db: &rusqlite::Connection, n: std::ops::Range<usize>, sessions: &[&str]) {
        let tx = db.unchecked_transaction().unwrap();
        for i in n {
            let id = format!("closed-{i}");
            let finished = ["completed", "cancelled"][i % 2];
            let replied = ["submitted", "refused"][i % 2];
            let session = sessions[i % sessions.len()];
            for (sql, state) in [
                (
                    "INSERT INTO work(id,record,kind,status,n,at_ms)
                    VALUES(?1,json_object('agent',json_object('session_id',?3)),'task',?2,1,0)",
                    finished,
                ),
                (
                    "INSERT INTO return_grants(task_id,record,state) VALUES(?1,'{}',?2)",
                    "ended",
                ),
                (
                    "INSERT INTO results(task_id,result_id,state,detail,digest,created_ms,record,
                    next_try_ms,attempts) VALUES(?1,?1,?2,'',?1,0,'{}',0,0)",
                    replied,
                ),
                (
                    "INSERT INTO outbox(id,record,publishing,created_ms) VALUES(?1,?2,0,0)",
                    "{}",
                ),
                (
                    "INSERT INTO outbox_hosts(id,host,host_gen,kind,status,n,at_ms)
                    VALUES(?1,'host-b',1,'task',?2,1,0)",
                    finished,
                ),
                ("INSERT INTO launches(id,record) VALUES(?1,?2)", "{}"),
            ] {
                let params: &[&dyn rusqlite::ToSql] = if sql.contains("?3") {
                    &[&id, &state, &session]
                } else {
                    &[&id, &state]
                };
                tx.execute(sql, params).unwrap();
            }
        }
        tx.execute("DELETE FROM open_records WHERE id LIKE 'closed-%'", [])
            .unwrap();
        tx.commit().unwrap();
    }

    /// The task `id` as one sent from here, by the rig's session.
    fn sent_from_here(rig: &LocalRig, id: &str) {
        let mut sent = addressed(Some(origin_of(rig)));
        sent.task_id = id.into();
        let store = rig.bridge.work.store.as_ref().unwrap();
        let tx = store.db.unchecked_transaction().unwrap();
        crate::runtime::collab::record(&tx, &sent, &[here(rig)], false).unwrap();
        crate::runtime::collab::accepted(&tx, &sent, true).unwrap();
        tx.commit().unwrap();
    }

    /// An identical reply after its task closed (a day past its deadline)
    /// answers as before the close: the recorded reply; another one is
    /// refused.
    #[test]
    fn an_identical_reply_after_its_task_closed_answers_as_before() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let sent = rig.task();
            rig.enqueue(&sent);
            rig.until(|r| r.work(&sent).turn_id.is_some()).await;
            let task = sent.task_id.clone();
            let first = reply(&mut rig, &task, "the answer", &[]).unwrap();
            std::fs::write(rig.fake.join("complete"), "").unwrap();
            rig.until(|r| r.work(&sent).state.status == Status::Completed)
                .await;
            let retries = |rig: &mut LocalRig| {
                ["the answer", "another answer"].map(|text| reply(rig, &task, text, &[]))
            };
            let before = retries(&mut rig);
            assert_eq!(before[0], Ok(first.clone()));
            assert!(before[1].is_err());
            let store = rig.bridge.work.store.as_ref().unwrap();
            store
                .drop_payloads(sent.expires_at + crate::runtime::host_work::PAYLOAD_RETENTION_MS)
                .unwrap();
            assert!(
                !store
                    .open_tasks()
                    .unwrap()
                    .iter()
                    .any(|t| t.task.task_id == task)
            );
            assert_eq!(retries(&mut rig), before);
        });
    }

    /// A queued local task under an open return grant, sent from here, as
    /// `collab_accept` records it; its id.
    fn queued_with_grant(rig: &LocalRig) -> String {
        let task = rig.task();
        rig.enqueue(&task);
        grant(rig, &task);
        sent_from_here(rig, &task.task_id);
        task.task_id
    }

    fn stored_record(rig: &LocalRig, id: &str) -> WorkRecord {
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .work(id)
            .unwrap()
            .unwrap()
    }

    /// `atem message cancel id`, from the session `caller` or the owner's
    /// terminal.
    fn collab_cancel(
        rig: &mut LocalRig,
        caller: Option<&SessionId>,
        id: &str,
    ) -> Result<crate::runtime::collab::ItemView, String> {
        rig.bridge
            .collab_decide(caller, id, Decision::Cancel)
            .map_err(|e| e.to_string())
    }

    fn grant_state(rig: &LocalRig, id: &str) -> String {
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .query_row(
                "SELECT state FROM return_grants WHERE task_id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap()
    }

    /// `atem message cancel` ends the task, and its return grant at its next
    /// look; it needs the store as a reply does
    /// (`collab_store_ready`: refused during a receipt-database fault), and
    /// a write that fails stops hosting until a restart (`work_fail`).
    #[test]
    fn a_cancel_ends_its_grant_with_the_task_and_needs_a_working_store() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let id = queued_with_grant(&rig);
            collab_cancel(&mut rig, None, &id).unwrap();
            let task = stored_record(&rig, &id);
            // The terminal didn't send it.
            assert_eq!(task.state.to_string(), "cancelled (by owner)");
            rig.until(|r| grant_state(r, &id) == "ended").await;

            let id = queued_with_grant(&rig);
            rig.bridge.work.error = true;
            let refused = collab_cancel(&mut rig, None, &id).unwrap_err();
            assert!(
                refused.contains("agent hosting records are unavailable"),
                "{refused}"
            );
            assert_eq!(said(&rig, &id), "delivered");
            assert_eq!(grant_state(&rig, &id), "open");
            rig.bridge.work.error = false;

            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .db
                .execute_batch(
                    "CREATE TEMP TRIGGER no_write BEFORE UPDATE ON main.work
                    BEGIN SELECT RAISE(FAIL,'injected write failure'); END;",
                )
                .unwrap();
            assert!(collab_cancel(&mut rig, None, &id).is_err());
            assert!(rig.bridge.work.error, "hosting stopped");
            assert_eq!(grant_state(&rig, &id), "open", "nothing half-written");
        });
    }

    /// A task whose record can't be read stops no pass and no hosting: one
    /// that isn't JSON and one with no admission record are Cancelled once,
    /// `not accepted`, their return grants ended, and the queue goes on: a
    /// local task behind them is dispatched.
    #[test]
    fn a_task_whose_record_cant_be_read_stops_no_pass() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let waiting = queued_with_grant(&rig);
            let queued = queued_with_grant(&rig);
            let db = &rig.bridge.work.store.as_ref().unwrap().db;
            db.execute(
                "UPDATE work SET status='working',record='{not json' WHERE id=?1",
                [&waiting],
            )
            .unwrap();
            db.execute(
                "UPDATE work SET record=json_remove(record,'$.delegated') WHERE id=?1",
                [&queued],
            )
            .unwrap();
            let behind = insert_task(&rig, Status::Delivered, host_now().wall_ms + 60_000);
            rig.until(|r| stored(r, &behind).in_turn()).await;
            assert!(!rig.bridge.work.error, "hosting goes on");
            for id in [&waiting, &queued] {
                let state = rig.bridge.work.store.as_ref().unwrap().db.query_row(
                    "SELECT kind,status,reason,n,at_ms FROM work WHERE id=?1",
                    [id],
                    |r| host_work::State::read(r, 0),
                );
                assert_eq!(state.unwrap().to_string(), "cancelled (not accepted)");
                assert_eq!(grant_state(&rig, id), "ended");
            }
        });
    }

    /// An interrupted turn is read from its prompt receipt's journaled
    /// outcome (its detail), whether or not the receipt names its turn.
    #[test]
    fn an_interrupted_turn_is_its_completed_prompt_receipts_outcome() {
        let receipt = |kind, state, detail: &str| wire::Receipt {
            request_id: uuid::Uuid::new_v4().to_string(),
            target: wire::Target {
                account_id: "acct".into(),
                atem_device_id: "host".into(),
                host_trust_gen: 1,
                session_id: SessionId::new().to_string(),
                process_gen: uuid::Uuid::new_v4().to_string(),
            },
            kind,
            state,
            detail: Some(detail.into()),
            updated_at: 1,
            lease: None,
            result: None,
            task_id: None,
            sender: None,
        };
        use wire::{ReceiptKind, ReceiptState};
        assert!(turn_interrupted(&receipt(
            ReceiptKind::Prompt,
            ReceiptState::Completed,
            "interrupted"
        )));
        assert!(!turn_interrupted(&receipt(
            ReceiptKind::Prompt,
            ReceiptState::Completed,
            "done"
        )));
        assert!(!turn_interrupted(&receipt(
            ReceiptKind::Interrupt,
            ReceiptState::Completed,
            "interrupted"
        )));
        assert!(!turn_interrupted(&receipt(
            ReceiptKind::Prompt,
            ReceiptState::Rejected,
            "interrupted"
        )));
    }

    #[test]
    fn the_local_attachment_survives_a_link_drop_and_returns_after_a_rebind() {
        let dir = tempfile::tempdir().unwrap();
        let _profile = crate::test_profile::use_dir(dir.path());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let app = App::new();
            let mut sessions = BTreeMap::new();
            let mut cx = Cx {
                client: &app.astation_client,
                sessions: &mut sessions,
            };
            let mut bridge =
                HostBridge::open(&dir.path().join("runtime/journal"), None, Clock::default())
                    .unwrap();
            // A host with a pinned device list.
            bridge.list_pinned_in_test = true;
            let identity = Identity {
                account_id: "acct-local".into(),
                atem_device_id: "host-local".into(),
                host_trust_gen: 1,
            };
            assert!(bridge.adopt_identity(&identity, &mut cx));
            bridge.sync_local(&mut cx);
            let attachment = bridge.local_attachment().to_string();
            assert!(!attachment.is_empty());
            assert_eq!(bridge.host.attachment_principal(&attachment), Some("local"));
            bridge.sync_identity(None, &mut cx);
            assert_eq!(bridge.local_attachment(), attachment);
            let mut other = identity;
            other.host_trust_gen += 1;
            assert!(bridge.adopt_identity(&other, &mut cx));
            bridge.sync_local(&mut cx);
            assert_ne!(bridge.local_attachment(), attachment);
            assert_eq!(bridge.host.attachment_principal(&attachment), None);
            let effects = bridge.host.membership_fault(None);
            bridge.exec(effects, &mut cx);
            bridge.sync_local(&mut cx);
            assert!(bridge.local_attachment().is_empty());
        });
    }

    /// A host with no pinned device list hosts nothing and sets up nothing
    /// of delegated host work at its first pass: no internal `host-work`
    /// attachment, no `principals` entry and no host-work store. The pin
    /// made later sets it all up in the very next pass (the store with its
    /// control tables), services `busy` until the control feed is read.
    #[test]
    fn an_unpinned_host_sets_up_nothing_of_delegated_host_work() {
        let dir = tempfile::tempdir().unwrap();
        let _profile = crate::test_profile::use_dir(dir.path());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let toml = dir.path().join("runtime.toml");
            let root = dir.path().canonicalize().unwrap().join("work");
            std::fs::create_dir(&root).unwrap();
            std::fs::write(&toml, rig_toml_head(&root)).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&toml, std::fs::Permissions::from_mode(0o600)).unwrap();
            let journal = dir.path().join("runtime/journal");
            let mut app = App::new();
            app.hosted = Some(Default::default());
            app.astation_reconnect = false;
            let mut sessions = BTreeMap::new();
            let mut bridge = HostBridge::open(&journal, None, Clock::default()).unwrap();
            bridge.work.available = true;
            let named = || {
                std::fs::read_to_string(journal.join("principals"))
                    .is_ok_and(|text| text.contains("\"host-work\""))
            };
            let count = |bridge: &HostBridge, sql: &str| -> i64 {
                let store = bridge.work.store.as_ref().expect("hosting on: open");
                store.db.query_row(sql, [], |r| r.get(0)).unwrap()
            };
            const CONTROL: &str =
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name LIKE 'control%'";

            bridge.tick(&mut app, &mut sessions, false);
            assert!(!bridge.list_pinned());
            assert!(!bridge.hosting_enabled(), "no pinned list: no hosting");
            // The file is read all the same: its folder is in use.
            assert_eq!(
                bridge.host_config_status().unwrap().folders,
                [root.to_str().unwrap()]
            );
            assert_eq!(bridge.host_work_attachment(), None);
            assert!(!named(), "no principals entry");
            assert!(bridge.work.store.is_none(), "no store made");
            assert!(!journal.parent().unwrap().join("host-work.sqlite").exists());
            assert!(!bridge.controls_unchecked());

            // The pin comes while the runtime runs.
            bridge.list_pinned_in_test = true;
            bridge.work.refresh = Instant::now();
            bridge.tick(&mut app, &mut sessions, false);
            assert!(bridge.hosting_enabled(), "a pinned list: hosting is on");
            assert!(bridge.host_work_attachment().is_some());
            assert!(named());
            assert!(count(&bridge, CONTROL) > 0, "the control tables");
            assert!(bridge.r9.services_unchecked(), "services wait for the feed");
        });
    }

    /// A failed receipt database pauses local work; it never fences it.
    /// Only a real change of authority does.
    #[test]
    fn a_pause_keeps_the_local_attachment_and_its_control_generation() {
        let dir = tempfile::tempdir().unwrap();
        let _profile = crate::test_profile::use_dir(dir.path());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let app = App::new();
            let mut sessions = BTreeMap::new();
            let mut cx = Cx {
                client: &app.astation_client,
                sessions: &mut sessions,
            };
            let mut bridge =
                HostBridge::open(&dir.path().join("runtime/journal"), None, Clock::default())
                    .unwrap();
            // A host with a pinned device list.
            bridge.list_pinned_in_test = true;
            let identity = Identity {
                account_id: "acct-local".into(),
                atem_device_id: "host-local".into(),
                host_trust_gen: 1,
            };
            assert!(bridge.adopt_identity(&identity, &mut cx));
            bridge.sync_local(&mut cx);
            let attachment = bridge.local_attachment().to_string();
            assert!(!attachment.is_empty());
            assert!(bridge.local_healthy());
            assert!(bridge.collab_paused().is_empty());
            let generation = bridge.host.control_gen("local");

            // The pause, then the recovery: the same attachment, the same
            // generation, nothing fenced.
            bridge.work.error = true;
            bridge.sync_local(&mut cx);
            assert!(!bridge.local_healthy());
            assert!(!bridge.collab_paused().is_empty());
            assert_eq!(bridge.local_attachment(), attachment);
            assert_eq!(bridge.host.control_gen("local"), generation);
            assert_eq!(bridge.host.attachment_principal(&attachment), Some("local"));
            bridge.work.error = false;
            bridge.sync_local(&mut cx);
            assert!(bridge.local_healthy());
            assert!(bridge.collab_paused().is_empty());
            assert_eq!(bridge.local_attachment(), attachment);
            assert_eq!(bridge.host.control_gen("local"), generation);

            // A file with problems is no pause: local work goes on as it was.
            bridge.work.config_problems = vec!["`enabled` skipped: unknown key".into()];
            bridge.sync_local(&mut cx);
            assert!(bridge.local_healthy());
            assert!(bridge.collab_paused().is_empty());
            assert_eq!(bridge.local_attachment(), attachment);
            assert_eq!(bridge.host.control_gen("local"), generation);

            // A pause that began before any attachment: it comes with the
            // recovery, and still nothing was fenced.
            bridge.work.error = true;
            let mut other = identity;
            other.host_trust_gen += 1;
            assert!(bridge.adopt_identity(&other, &mut cx));
            bridge.sync_local(&mut cx);
            assert!(bridge.local_attachment().is_empty());
            let fenced = bridge.host.control_gen("local");
            assert!(fenced > generation, "a new host identity fences `local`");
            bridge.sync_local(&mut cx);
            assert_eq!(bridge.host.control_gen("local"), fenced);
            // Back: the attachment the queued local work needs comes back
            // too.
            bridge.work.error = false;
            bridge.sync_local(&mut cx);
            assert!(!bridge.local_attachment().is_empty());
            assert_eq!(bridge.host.control_gen("local"), fenced);
        });
    }
}
