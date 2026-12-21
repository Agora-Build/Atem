//! Opt-in host operations. Work reaches agents only through session-v1 receipts.
use super::*;
use crate::runtime::delegated::authority::Caller;
use crate::runtime::delegated::feeds::{FeedStore, Feeds, StandingsPublisher};
use crate::runtime::delegated::start::StartView;
use crate::runtime::delegated::{Admission, NoFeeds, SenderClass, classify, details};
use crate::runtime::host_clock::HostClock;
use crate::runtime::host_work::{
    AUTHORIZATION_EXPIRED, Accepted, Config, KEPT_REPLY_BUDGET, LaunchAuth, LaunchRecord,
    MessageFrame, Profile, Store, TaskRoute, WorkRecord,
};
use crate::runtime::workspace_launch::ResolvedWorkspace;
use crate::session_protocol::r9::{HostWorkError, ProjectScope};
use atem_client::principal::{Authority, Need, Op};
use atem_client::session::framing;
use atem_client::session::host_work::{
    self as hw, HostTarget, LaunchState, LaunchStatus, ResultBody, WorkState, WorkStatus,
};
use atem_client::session::workspace::WorkspaceSpec;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

/// The longest `paused: <reason>` detail a waiting local task carries.
const MAX_PAUSE_DETAIL: usize = 240;

/// How often the delegated clock takes a reading (host-work-v1 §11.6).
const CLOCK_EVERY: Duration = Duration::from_secs(1);

/// How often `D` and the journal's halt reach the start view outside the
/// scheduling pass (`take_reading`).
const READ_EVERY: Duration = Duration::from_millis(100);

/// How long a custody-only host (#234: agent hosting off) waits before it
/// tries again to open a host-work store that couldn't be opened
/// (`work_config`; row 7's review, M3).
pub(super) const CUSTODY_STORE_RETRY: Duration = Duration::from_secs(60);

/// How often the payloads of host-work records settled a day past their
/// deadline are dropped, and collaboration counters whose windows passed
/// are pruned (counters also at each counted send).
const CLEANUP_EVERY: Duration = Duration::from_secs(60);

// A task whose sender's authority changed since it was accepted: its
// principal's control generation moved on (a fence: a removal, any change
// of a service's grant, a renewal too, a revoked grant, a device-list
// freeze or fault, `local` losing the host's authority). Nothing of it
// goes on under the new authority, and no later grant revives it.
// (host-work-v1's text; §11.6 names it too, so it has one definition.)
use crate::runtime::delegated::details::AUTHORITY_CHANGED;

/// A submitted task whose session receipt the session host no longer has
/// (evicted or lost): its outcome can't be known any more.
const RECEIPT_GONE: &str = "receipt no longer available";

// A turn that ended interrupted (its prompt receipt completed with the
// outcome `interrupted`): a message's task awaits its result like any
// other; a task fails with it (designs/task-results.md §1.4).
use crate::runtime::turn_results::{self as turn_end, TURN_INTERRUPTED};

/// A task completed at its turn's end (designs/task-results.md §1.4,
/// [`HostBridge::reconcile_at`]): its record goes with its answer, the
/// reply to store (none: the turn had none, or it couldn't be read), in
/// one transaction ([`HostBridge::save_turn_end`]).
#[must_use]
pub(super) struct TurnEnd {
    pub(super) reply: Option<crate::runtime::collab::results::ResultRow>,
}

/// A task held back while the agent asks something an Enter would answer
/// as it may read ready (Codex's plan and rate-limit prompts): its prompt
/// would be refused (`prompt_block`), so it waits.
const QUESTION_WAIT: &str = "waiting for the question in the terminal to be answered";

#[path = "agent_auth_bridge.rs"]
mod agent_auth_bridge;
pub use agent_auth_bridge::{Prepared, Ready, SignInWait};
#[path = "collab_bridge.rs"]
mod collab_bridge;
#[path = "collab_launch_bridge.rs"]
mod collab_launch_bridge;
#[path = "custody/pass.rs"]
mod custody_pass;
#[path = "custody/unlock_pass.rs"]
mod custody_unlock_pass;
#[path = "delegated/admit_native.rs"]
mod delegated_admit_native;
#[path = "delegated/admit_pass.rs"]
mod delegated_admit_pass;
#[path = "delegated/dispatch.rs"]
mod delegated_dispatch;
#[path = "delegated/feed_pass.rs"]
mod delegated_feed_pass;
pub(super) use delegated_feed_pass::sync_clocks;
#[path = "delegated/hints.rs"]
mod delegated_hints;
#[path = "delegated/host_key_pass.rs"]
mod delegated_host_key_pass;
pub(super) use delegated_host_key_pass::{commit_watch, start_watch};
#[path = "delegated/host_pass.rs"]
mod delegated_host_pass;
#[path = "delegated/mail_pass.rs"]
mod delegated_mail_pass;
#[path = "delegated/owner.rs"]
mod delegated_owner;
pub use delegated_owner::OwnerDone;
#[path = "delegated/interrupts.rs"]
mod delegated_interrupts;
#[path = "delegated/launches.rs"]
mod delegated_launches;
#[path = "delegated/recovery.rs"]
mod delegated_recovery;
#[path = "delegated/remote_stops.rs"]
mod delegated_remote_stops;
#[path = "delegated/requests.rs"]
mod delegated_requests;
#[path = "delegated/results_pass.rs"]
mod delegated_results_pass;
#[path = "delegated/send_pass.rs"]
mod delegated_send_pass;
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
    fn in_scope(&self, host: &str, session: &str, projects: &dyn Fn(&str) -> Option<bool>) -> bool {
        self.remote()
            .is_none_or(|a| a.session_in_scope(host, session, projects))
    }
}

#[derive(Clone)]
pub struct RemoteLaunch {
    pub request_id: String,
    pub profile: Profile,
    /// Where it runs (designs/agent-workspaces.md §5): checked again by its
    /// guard and by its worker at the spawn boundary.
    pub workspace: ResolvedWorkspace,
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
    /// What resolves a `credentials` launch's credential before its spawn
    /// (`cred_launch`).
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
            report: Some(LaunchAuth::pending(self.auth, self.model.clone())),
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
    local_route: Option<crate::runtime::host_work::Route>,
    /// A delegated sender's launch: checked at the spawn boundary, never
    /// fenced by its sender's authority (`delegated_launches`).
    delegated: Option<delegated_launches::DelegatedLaunch>,
    /// Waiting on a sign-in, or let through by one (designs/agent-auth.md
    /// §4): fenced on its principal, never the channel it came on, which
    /// it outlives (`agent_auth_bridge`, `fence_sign_in_launch`).
    signing_in: bool,
}

/// What the authority, route and grant checks of tasks awaiting their
/// result (or of unknown outcome) and of return grants depend on, besides
/// time (`work_inputs`): they are re-run only when one of these changed;
/// deadlines and authorization expiries are found by their due times.
#[derive(Clone, PartialEq)]
struct WorkInputs {
    control: (usize, u64),
    local: (bool, bool, bool, String),
    config: Config,
    config_problem: Option<String>,
    host: HostTarget,
    sessions: Vec<SessionInput>,
}

/// One session as `WorkInputs` sees it.
#[derive(Clone, PartialEq)]
struct SessionInput {
    id: String,
    process_gen: String,
    live: bool,
    cwd: PathBuf,
    /// Its workspace and where that is (`session_in_route`).
    workspace: Option<SessionWorkspace>,
    provider: String,
    /// Its launch project as recorded (`Some(None)`: none), once known.
    project: Option<Option<String>>,
    project_unread: bool,
}

/// A session's workspace as `WorkInputs` sees it: its id, and where it is
/// as last read (`spots`).
#[derive(Clone, PartialEq)]
struct SessionWorkspace {
    id: String,
    spot: Option<workspace_bridge::Spot>,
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
    /// Why `runtime.toml` didn't load: hosting is off until it does.
    config_problem: Option<String>,
    /// The workspace records (`runtime/workspaces.sqlite`), opened when
    /// first needed (`workspace_db`).
    workspaces: Option<crate::runtime::workspaces::WorkspaceDb>,
    /// Why they last couldn't be opened, as `runtime.log` said.
    workspaces_error: Option<String>,
    /// On a custody-only host (#234, agent hosting off): why the host-work
    /// store, which keeps the delegated clock, last couldn't be opened, as
    /// `runtime.log` said (once per reason), and when it is tried again
    /// ([`CUSTODY_STORE_RETRY`]). For the rotation driver's status (row 9).
    custody_store: Option<(String, Instant)>,
    /// Each session's workspace as recorded (by id): its root as
    /// configured and its path under it, what routes match on
    /// (`session_in_route`). A record moves (its root re-spelled, a created
    /// workspace moved and found again by its content): its spot is taken
    /// again from the row each lookup returns (`refresh_spot`), and all are
    /// read again when the configured roots change.
    spots: HashMap<String, workspace_bridge::Spot>,
    /// What the directories launches and lists name contain (their
    /// project, the clones on their way down, their Git work), read off the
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
    /// The task and launch projects kept hashed, and the launches' and
    /// lists' probes, bounded (`KeptProjects`).
    kept_projects: KeptProjects,
    refresh: Instant,
    scheduled: Instant,
    recovered: bool,
    pending: HashMap<String, PendingLaunch>,
    launches: VecDeque<RemoteLaunch>,
    context_jobs:
        HashMap<String, tokio::sync::oneshot::Receiver<anyhow::Result<Vec<hw::ContextSnapshot>>>>,
    /// When the next cleanup (`work_cleanup`) runs.
    cleanup: Instant,
    /// What the checks of waiting tasks and grants last ran under.
    inputs: Option<WorkInputs>,
    /// Those inputs changed: every waiting task (`settle_lost`) and every
    /// return grant (`collab_result_pass`) is to be checked again.
    recheck_tasks: bool,
    recheck_grants: bool,
    /// The principals of tasks not settled (awaiting ones as of the last
    /// full check, and every task active since): their control states are
    /// kept (`SessionHost::keep_principals`).
    named: HashSet<String>,
    /// Why the runtime refused to start a launch it was handed (the
    /// live-session limit, a restart): the detail of its local tasks.
    refused: HashMap<String, String>,
    /// The sign-ins launches wait on (designs/agent-auth.md §4).
    sign_ins: agent_auth_bridge::SignIns,
    /// What resolves a `credentials` launch's credential and its
    /// session's refreshes (`cred_launch`; tests set their own).
    pub(super) creds: crate::runtime::cred_launch::Resolver,
    /// The delegated clock (host-work-v1 §11.6), beside the store whose
    /// `clock` table holds its record: built with the control feeds on
    /// (`HostFeatures::controls`: opted in, or controls only), or while the
    /// store holds a delegated task (step 4's Decision 10, ruling T18a).
    /// `None` otherwise, as on main; then, as with a damaged record,
    /// delegated work waits.
    clock: Option<HostClock>,
    /// When the clock next takes a reading (`clock_pass`).
    clock_due: Instant,
    /// The store was asked whether it holds a delegated task
    /// (`ensure_clock`).
    clock_checked: bool,
    /// When the next reading of `D` is due outside the scheduling pass
    /// (`take_reading`).
    read_due: Instant,
    /// The host's control feeds (design I.5.5): loaded from the store for
    /// the pinned device list before the start's recovery and any
    /// dispatch.
    pub(super) feeds: crate::runtime::delegated::feeds::Feeds,
    /// The device list's head (`seq`, hash) and host-work's applied
    /// device-list `seq` the pending control records were last applied
    /// again at (`feeds_reverify`): none since the feeds loaded, so once at
    /// start.
    reverified: Option<(u64, atem_client::encoding::Hash32, u64)>,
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
    /// Host-work's applied device-list `seq` as last written or read, with
    /// the identity and the list's genesis it counts for
    /// (`host_senders_pass`; `host_applied_seq` reads it, the store only
    /// while it is unknown).
    applied_seq: Option<(HostTarget, atem_client::encoding::Hash32, u64)>,
    /// Host senders' mailbox's pass state (with `host.senders` on), and
    /// the native mailbox's (with `host.native_mail` on;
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
    /// The owed results (by task) whose sealing failed: their tries in a
    /// row so far and when the first failed (review N4). This store's.
    result_failures: HashMap<String, (u32, u64)>,
    /// The mailbox committed objects since admission last ran: it runs on
    /// the next pass (review L1; else on the scheduling pass's cadence).
    admit_due: bool,
    /// The mailbox kept an object since the sending host's results were
    /// last judged (or a status they wait for was recorded): judged on the
    /// next pass (else once a minute, `results_pass`).
    results_due: bool,
    /// When the kept results were last judged.
    results_drained_at: Option<Instant>,
    /// Acknowledgments whose `sent` mark failed to write, and those the
    /// shared builder refused, in this run (their log lines: the first,
    /// then at powers of two).
    ack_failures: u64,
    ack_unbuilt: u64,
    /// The sessions `host_routes`' workspace form left out for running in
    /// no workspace, each logged once (`session_unplaced`).
    unplaced_logged: HashSet<String>,
    /// Why a result a reader would refuse wasn't sent (`host_routes`,
    /// `workspace_list` or `workspace_browse` answered `busy`), by op and
    /// reason, and when runtime.log last said so (`answer_unsent`).
    routes_unlisted: HashMap<String, Instant>,
    /// Whether this host keeps a control state (ruling T35d, A), read once
    /// when the store opens (`read_kept`; none: not read yet).
    kept: Option<KeptControls>,
    /// The run's control-alert tally the feed stores count into (it
    /// outlives a store loaded again: ruling T33c, N3).
    alert_tally: crate::runtime::delegated::feeds::AlertTally,
    /// What this run delivered of the interrupt intents (memory only: a
    /// restart delivers once more to a turn still current; design I.5.7).
    intents: crate::runtime::delegated::intents::Runs,
    /// Debug builds: host-work's scheduling passes (and paused stops) so
    /// far, for the state dump (a test waits for passes, not ticks).
    #[cfg(debug_assertions)]
    pub(super) passes: u64,
    /// Tests: the control view senders are classified on in place of the
    /// feeds (a feed covering a service, standings the test sets).
    #[cfg(test)]
    controls: Option<Box<dyn crate::runtime::delegated::ControlView + Send + Sync>>,
    /// Tests: the steps the start's recovery of delegated tasks took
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

/// Whether the host keeps a control state, and whose (ruling T35d, A): the
/// service refusals for the control state (a `hello`'s `busy`, host work's)
/// apply only where it does, for this host's identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum KeptControls {
    /// No store, or one without control tables: services as on main.
    None,
    /// A store with control tables, bound to this identity.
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
            config_problem: None,
            workspaces: None,
            workspaces_error: None,
            custody_store: None,
            spots: HashMap::new(),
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
            kept_projects: KeptProjects::default(),
            refresh: Instant::now(),
            scheduled: Instant::now(),
            recovered: false,
            pending: HashMap::new(),
            launches: VecDeque::new(),
            context_jobs: HashMap::new(),
            cleanup: Instant::now(),
            inputs: None,
            recheck_tasks: true,
            recheck_grants: true,
            named: HashSet::new(),
            refused: HashMap::new(),
            sign_ins: Default::default(),
            creds: crate::runtime::cred_launch::host_resolver(),
            // Constructed once the store is open (`ensure_clock`): with the
            // control feeds on, or while the store holds a delegated task.
            clock: None,
            clock_due: Instant::now(),
            clock_checked: false,
            read_due: Instant::now(),
            feeds: crate::runtime::delegated::feeds::Feeds::Unloaded,
            reverified: None,
            reapplied: Vec::new(),
            followups: Vec::new(),
            host_applied: None,
            applied_seq: None,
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
            result_failures: HashMap::new(),
            admit_due: true,
            results_due: true,
            results_drained_at: None,
            ack_failures: 0,
            ack_unbuilt: 0,
            unplaced_logged: HashSet::new(),
            routes_unlisted: HashMap::new(),
            kept: None,
            alert_tally: Default::default(),
            intents: Default::default(),
            #[cfg(debug_assertions)]
            passes: 0,
            #[cfg(test)]
            controls: None,
            #[cfg(test)]
            recovery: Vec::new(),
            #[cfg(test)]
            failed_before_spawn: HashMap::new(),
            #[cfg(test)]
            channels: Vec::new(),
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
    /// Local input uses the same durable receiver as an authenticated remote
    /// message, with an attachment that never crosses a transport link.
    #[cfg(test)]
    fn local_publish(
        &mut self,
        message: &atem_client::session::messages::Message,
        cx: &mut Cx,
    ) -> Result<atem_client::session::messages::MessageReceipt, &'static str> {
        if !self.local_healthy() || !message.valid_local() {
            return Err("forbidden");
        }
        let host = self.work_host();
        if !self.work_store_ready(&host) {
            return Err("busy");
        }
        let request = hw::Request::Publish {
            v: 1,
            id: uuid::Uuid::new_v4().to_string(),
            host,
            message: message.clone(),
        };
        match self
            .message_request(&request, &Sender::Local, cx)
            .map_err(|e| e.code)?
        {
            ResultBody::Message { message } => Ok(message),
            _ => Err("invalid_request"),
        }
    }

    pub fn hosting_enabled(&self) -> bool {
        self.work.config.enabled && !self.work.error
    }

    /// The launches to start now. A launch that has not started, local or
    /// remote, waits out a `runtime.toml` that doesn't load and starts when
    /// it loads again (spec section 9); hosting switched off (`enabled =
    /// false`, a deliberate stop) and a receipt database fault, which lasts
    /// until a restart (`work_fail`), fence it instead. Fences are evaluated
    /// first, so what changed while it waited is not started on the old
    /// approval (a fenced one is handed out to fail at its guard).
    pub fn take_remote_launches(&mut self) -> Vec<RemoteLaunch> {
        if self.work.launches.is_empty() {
            return Vec::new();
        }
        #[cfg(debug_assertions)]
        if crate::runtime::test_hooks::launches_held() {
            return Vec::new();
        }
        self.work_fence_launches();
        let paused = self.work.config_problem.is_some();
        // A delegated sender's launch that isn't fenced: the check at the
        // spawn boundary (design I.4.3, "Launches").
        let delegated = self.delegated_handouts(paused);
        let pending = &self.work.pending;
        let waits = |id: &str| {
            paused
                && pending
                    .get(id)
                    .is_some_and(|p| p.permit.load(Ordering::SeqCst))
        };
        let (mut ready, mut waiting, mut failed) = (Vec::new(), VecDeque::new(), Vec::new());
        for launch in self.work.launches.drain(..) {
            match delegated.get(&launch.request_id) {
                Some(delegated_launches::Handout::Now) => ready.push(launch),
                Some(delegated_launches::Handout::Wait(_)) => waiting.push_back(launch),
                Some(delegated_launches::Handout::Fail(detail)) => {
                    failed.push((launch.request_id, *detail))
                }
                None if waits(&launch.request_id) => waiting.push_back(launch),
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
    /// workspace `ws` (its permit `permit`; `delegated`, a delegated
    /// sender's record, guard and check: [`HostBridge::delegated_launch`]):
    /// a scoped caller's keeps its workspace's project hashed (its check at
    /// the spawn boundary compares it); every other launch gets the guard
    /// that checks, at the spawn, the profile as approved and its workspace
    /// still the same directory at the same place, of the same project and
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
        // (A scoped caller's launch whose project couldn't be read never
        // gets here: `resolve_workspace`, and a created workspace's
        // `hand_create`, refused or held it.)
        if let (true, Some(project)) = (projects_scoped(&order.sender), &ws.project) {
            keep_project(&mut self.projects, &mut self.work.kept_projects, project);
        }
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
                        && crate::runtime::workspace_launch::still_approved(
                            &dir, &approved, None, &at,
                        )
                });
                (guard, None, None)
            }
        };
        let launch = RemoteLaunch {
            request_id: order.request_id.clone(),
            profile: order.profile.clone(),
            workspace: ws.clone(),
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
                local_route: None,
                delegated: delegated.map(|d| Self::delegated_pending(d, &launch)),
                signing_in: false,
            },
        );
        self.work.launches.push_back(launch);
    }

    /// The runtime refused to start launch `request_id` (`why`: the
    /// live-session limit, a restart): it failed, nothing was started, and
    /// its local tasks say why.
    pub fn launch_refused(&mut self, request_id: &str, why: String) {
        if self.work.refused.len() >= 256 {
            self.work.refused.clear();
        }
        self.work
            .refused
            .insert(request_id.to_string(), why.clone());
        self.start_view().forget_launch(request_id);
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
        if Instant::now() < self.work.refresh {
            return;
        }
        self.work.refresh = Instant::now() + Duration::from_secs(1);
        // An invalid file turns hosting off only while it lasts: launches
        // not started wait, requests are `busy` and queued local tasks wait
        // as `paused` (`work_pass`); nothing is fenced.
        let config = match Config::load_checked(&self.work.dir) {
            Ok((config, roots)) => {
                // The roots this load checked on disk (hosting on), for
                // this pass's lookups (`work_roots`).
                *self
                    .work
                    .roots
                    .get_mut()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    roots.map(|roots| (config.workspaces.roots.clone(), roots));
                if self.work.config_problem.take().is_some() {
                    eprintln!(
                        "atem runtime: runtime.toml is valid again; agent hosting follows it"
                    );
                }
                // What the start check reads, as it loaded (Decision 16).
                if self.features.controls {
                    self.start_view().config = config.clone();
                }
                config
            }
            Err(error) => {
                let problem = format!("{error:#}");
                if self.work.config_problem.as_deref() != Some(problem.as_str()) {
                    eprintln!(
                        "atem runtime: {}",
                        crate::runtime::host_work::refused_text(&error)
                    );
                }
                self.work.config_problem = Some(problem);
                Config::default()
            }
        };
        // The sessions' spots are read again under other roots (a record
        // follows a re-spelled root when it is checked again).
        if self.work.config.workspaces.roots != config.workspaces.roots {
            self.work.spots.clear();
        }
        self.work.config = config;
        // With the control feeds on, a store that exists opens whatever
        // hosting's state, so a control state it keeps loads with hosting
        // off too (ruling T35d, A); with unlock custody's plumbing running
        // (#234), the store opens (made if need be) whatever hosting's
        // state, for the delegated clock `D` it keeps (`ensure_clock`);
        // otherwise only with hosting on, as on main.
        let state = self.dir.parent().unwrap_or(&self.dir).to_path_buf();
        let exists = state.join("host-work.sqlite").exists();
        let wanted =
            self.work.config.enabled || (self.features.controls && exists) || self.custody_runs();
        // Wanted for custody alone: a store that couldn't be opened is
        // tried again only after a minute (row 7's review, M3).
        let custody_only = !self.work.config.enabled && (!self.features.controls || !exists);
        let held_back = custody_only
            && self
                .work
                .custody_store
                .as_ref()
                .is_some_and(|(_, retry)| Instant::now() < *retry);
        if wanted && !held_back && self.work.store.is_none() && !self.work.error {
            match Store::open(&state) {
                Ok(store) => {
                    if self.work.custody_store.take().is_some() {
                        eprintln!(
                            "atem runtime: unlock custody: the host-work store opened; the delegated clock runs"
                        );
                    }
                    // An opted-in host's store keeps a control state from
                    // its open, never read if fresh (ruling T35d, B): this
                    // pass's `hello`s come before its first load. Only an
                    // opted-in host (`host.delegated`) makes control tables
                    // here: without it a store keeps only what it has.
                    let prepared = !(self.features.delegated && self.work.config.enabled)
                        || FeedStore::prepare(&store).is_ok();
                    self.work.store = Some(store);
                    // Admission's failure counts are a store's (its rows'
                    // numbers; review N2).
                    self.work.admit_failures.clear();
                    self.work.native_admit_failures.clear();
                    self.work.result_failures.clear();
                    // Load retained control state before admitting services.
                    self.work.kept = (!prepared).then_some(KeptControls::Unreadable);
                    if self.features.controls {
                        self.read_kept();
                    }
                }
                Err(error) => {
                    if self.features.controls && exists {
                        self.work.kept = Some(KeptControls::Unreadable);
                    }
                    if self.work.config.enabled {
                        self.work_fail();
                    } else if custody_only {
                        // Said once per reason, then tried again after a
                        // minute: the delegated clock custody dates its
                        // copies on waits for it.
                        let why = format!("{error:#}");
                        if self
                            .work
                            .custody_store
                            .as_ref()
                            .is_none_or(|(said, _)| *said != why)
                        {
                            eprintln!(
                                "atem runtime: unlock custody: the host-work store ({}) can't be opened ({why}); the delegated clock waits for it, tried again every minute",
                                state.join("host-work.sqlite").display()
                            );
                        }
                        self.work.custody_store = Some((why, Instant::now() + CUSTODY_STORE_RETRY));
                    }
                }
            }
        }
        self.r9
            .set_delegated_features(self.features.delegated, self.features.alerts);
        self.r9.set_senders_feature(self.features.senders);
        self.r9.set_native_mail_feature(self.features.native_mail);
        self.r9.set_station_feature(self.features.controls);
        self.r9
            .enable_host_work(self.hosting_enabled() && self.work.store.is_some());
    }

    /// The host's device list while it is open and serving (pinned, opened,
    /// with its channel key; not held, frozen or faulted): the only list a
    /// sender is classified on (design I.1.3).
    fn open_list(&self) -> Option<&atem_client::membership::Membership> {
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

    /// Who `principal` is to this host's tasks (Decision 13): delegated
    /// only on an open list ([`HostBridge::open_list`]) with
    /// `host.delegated` on; a service only while the control feeds cover
    /// it (their committed state). While the feeds aren't loaded or don't
    /// read, a service in effect on the list is `Unchecked` (its requests
    /// `busy`, never v1: ruling T32b); natives, browser grants and `local`
    /// don't depend on control records.
    pub(super) fn sender_class(&self, principal: &str) -> SenderClass {
        let Some(list) = self.open_list() else {
            // A host sender is never v1 (design II.2.1): with no list to
            // classify it on, it is refused (fail closed).
            if principal.starts_with("host:") {
                return SenderClass::Refused;
            }
            return SenderClass::V1;
        };
        // Tests: a control view covering a service, in place of the feeds.
        #[cfg(test)]
        if let Some(controls) = &self.work.controls {
            return classify(principal, list, controls.as_ref(), self.features);
        }
        if self.features.controls
            && self.controls_unchecked()
            && crate::runtime::delegated::active_service(principal, list).is_some()
        {
            return SenderClass::Unchecked;
        }
        if let Feeds::Loaded(feeds) = &self.work.feeds {
            return classify(principal, list, feeds.as_ref(), self.features);
        }
        classify(principal, list, &NoFeeds, self.features)
    }

    /// The host's control state can't be checked for services (ruling
    /// T32b; T35d): where this host keeps one (`keeps_controls`, A), the
    /// feeds aren't loaded, don't read, or were never read in full (B), or
    /// the receipt database faulted (no page applies until a restart, so
    /// the committed standings may be stale: damage loosens nothing)
    /// (tests: and no control view stands in for them). A service's
    /// revocation, hold and coverage are unknown then. A host that keeps
    /// none refuses nothing for it: services as on main.
    pub(super) fn controls_unchecked(&self) -> bool {
        if self.controls_stood_in() || !self.keeps_controls() {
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

    /// Whether this host keeps a control state (ruling T35d, A): a store
    /// with control tables, or a store that can't be read (fail closed). As
    /// read when the store opened (`read_kept`), a load and a new identity's
    /// store. A store bound to another identity counts at every hosting
    /// state (ruling T35e, revoke is final): this identity never read its
    /// feed, so its services wait for this identity's store and its first
    /// complete read ([`HostBridge::kept_elsewhere`]).
    pub(super) fn keeps_controls(&self) -> bool {
        match &self.work.kept {
            Some(KeptControls::Of(_)) | Some(KeptControls::Unreadable) => true,
            Some(KeptControls::None) | None => false,
        }
    }

    /// The control state kept is this identity's own (only that one loads).
    pub(super) fn kept_here(&self) -> bool {
        matches!(&self.work.kept, Some(KeptControls::Of(identity)) if *identity == self.work_host())
    }

    /// The control state kept is another identity's (a re-verify or a
    /// re-pair since, its store not replaced yet: hosting does that when on).
    pub(super) fn kept_elsewhere(&self) -> bool {
        matches!(&self.work.kept, Some(KeptControls::Of(identity)) if *identity != self.work_host())
    }

    /// Whether the open store keeps a control state, and whose, read once
    /// (ruling T35d, A): nothing while it's read already or there is no
    /// store.
    pub(super) fn read_kept(&mut self) {
        if self.work.kept.is_some() {
            return;
        }
        let Some(store) = self.work.store.as_ref() else {
            return;
        };
        let kept = match (FeedStore::kept_in(store), store.bound()) {
            (Ok(true), Ok(Some(identity))) => KeptControls::Of(identity),
            // Not bound yet: bound to this identity at its first use.
            (Ok(true), Ok(None)) => KeptControls::Of(self.work_host()),
            (Ok(false), Ok(_)) => KeptControls::None,
            _ => KeptControls::Unreadable,
        };
        self.work.kept = Some(kept);
    }

    /// Tests: a control view drives the start view's standings in place of
    /// the control feeds (`State::controls`). The feeds still load then,
    /// but don't publish their load or tell the view they don't read.
    /// Never in a build: the debug stand-in for the feeds is gone (Task 33).
    fn controls_stood_in(&self) -> bool {
        #[cfg(test)]
        if self.work.controls.is_some() {
            return true;
        }
        false
    }

    /// The host's control feeds (design I.5.5; Task 21 review m8), where
    /// the store may hold delegated tasks ([`HostBridge::may_hold_delegated`]):
    /// loaded from the bound store for the pinned device list before the
    /// start's recovery and any dispatch, their standings published into
    /// the start view then and at each commit (Decision 16); their own
    /// Station's origin kept current (the link's: positions name it only).
    /// A stored control state that doesn't read leaves them damaged: no
    /// delegated task starts (fail closed) until a start reads it. A new
    /// host identity moves the store aside, and the next store loads empty.
    fn ensure_feeds(&mut self) {
        if !self.may_hold_delegated() {
            return;
        }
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
        // A load makes the control tables if missing; only an opted-in host
        // (`host.delegated`), or a new identity's store replacing one that
        // kept a control state (`work_store_ready`), makes them. Without
        // the opt-in a store loads only once it has them: one without a
        // control state never gets one here.
        if !self.features.delegated {
            self.read_kept();
            if !matches!(self.work.kept, Some(KeptControls::Of(_))) {
                return;
            }
        }
        let (Some(store), Some(m)) = (self.work.store.as_ref(), self.membership.as_ref()) else {
            return;
        };
        // With the control feeds on, the results owed the Station too (Task
        // 36): its table only then (off = main).
        let acks = self.features.controls;
        let loaded = FeedStore::load(store, m.membership()).and_then(|feeds| {
            if acks {
                feeds.with_acks(store)
            } else {
                Ok(feeds)
            }
        });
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
                    "atem runtime: the stored control state doesn't read ({error:#}); no delegated task starts until it is repaired"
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

    /// The launch projects of open delegated tasks admitted under a
    /// `projects` scope, hashed under every kid in use whatever becomes of
    /// their sessions (ruling T20c): registered at the start's recovery and
    /// at each admission, and again whenever one is asked about. Kept
    /// bounded, the least recently used forgotten first ([`KeptProjects`]):
    /// one forgotten is hashed again when its task is named (`busy` until
    /// then).
    fn keep_task_projects(&mut self, projects: impl IntoIterator<Item = String>) {
        for project in projects {
            // "" is a project that couldn't be read: never hashed.
            if project.is_empty() {
                continue;
            }
            keep_project(&mut self.projects, &mut self.work.kept_projects, &project);
        }
    }

    /// `record`'s launch project, kept hashed when its admission has a
    /// `projects` scope ([`HostBridge::keep_task_projects`]).
    fn keep_task_project(&mut self, record: &WorkRecord) {
        let scoped = record
            .delegated
            .as_ref()
            .is_some_and(|a| a.scope_at_admission.get("projects").is_some());
        if scoped {
            self.keep_task_projects([record.project.clone()]);
        }
    }

    /// The admission record of a task `a` enqueues through `route_id` at
    /// `route_revision` to `session` (design I.4.1): only a delegated
    /// sender's ([`HostBridge::sender_class`]); none for `local` and every
    /// v1 sender; `busy` for a service while the control state can't be
    /// checked (ruling T32b), before anything is stored. With a `projects`
    /// scope, the entries the session's launch project matched (what
    /// `work_allowed` compared) are frozen with it (Task 20 review I1).
    fn admission(
        &self,
        a: &Sender,
        route_id: &str,
        route_revision: u64,
        session: &str,
    ) -> Result<Option<Admission>, &'static str> {
        let Some(authority) = a.remote() else {
            return Ok(None);
        };
        let sender = match self.sender_class(&authority.name()) {
            SenderClass::Delegated(sender) => sender,
            SenderClass::V1 => return Ok(None),
            // Its class can't be decided now (ruling T32b): nothing stored.
            SenderClass::Unchecked => return Err("busy"),
            // A host sender that may not send (none reaches a channel: no
            // channel principal is a `host:` one).
            SenderClass::Refused => return Err("forbidden"),
        };
        let Some(list) = self.open_list() else {
            return Ok(None);
        };
        let seq = list.head().seq;
        let matched = authority
            .scope
            .as_ref()
            .and_then(|scope| scope.projects.as_ref())
            .map(|entries| {
                entries
                    .iter()
                    .filter(|entry| self.projects.matches(session, entry) == Some(true))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        Ok(Some(
            Admission::freeze(authority, sender, route_id, route_revision, seq)
                .with_projects(matched),
        ))
    }

    /// A new task of `a` through `route` (`route_id` at `route_revision`,
    /// as asked), before its checks: queued, a fresh `receipt_id`, the
    /// sender's control generation and grant expiry now, its project its
    /// session's workspace's (fixed at launch; `""`: none, or unknown and
    /// the session matches no route yet). `work_enqueue`'s, and a rollback
    /// task's (`work_interrupt` with `rollback`).
    fn new_work_record(
        &self,
        a: &Sender,
        route_id: &str,
        route_revision: u64,
        route: TaskRoute<'_>,
        digest: String,
        task: &hw::WorkTask,
    ) -> WorkRecord {
        WorkRecord {
            delegated: None,
            deadline_passed: false,
            cancel_id: None,
            list_stop: None,
            rollback_of: None,
            attachment_owner: attachment_owner(a),
            principal: a.name(),
            control_gen: self.host.control_gen(&a.name()),
            authorization_expires_at: a.remote().and_then(|a| a.expires_at),
            message: None,
            route_id: route_id.into(),
            route_revision,
            profile_id: route.profile_id().into(),
            profile_revision: route.profile_revision(),
            project: self.session_task_project(&task.target.session_id),
            digest,
            task: task.clone(),
            status: WorkStatus {
                task_id: task.task_id.clone(),
                receipt_id: uuid::Uuid::new_v4().to_string(),
                state: WorkState::Queued,
                detail: "waiting for a ready agent".into(),
                result: None,
                resolved: None,
            },
            turn_id: None,
            user_message_id: None,
        }
    }

    /// The checks a new task of `a` faces before it is stored, as
    /// `work_enqueue` makes them (host-work-v1 §4 "Enqueue"): the route's
    /// consent at its revision, the live session at its process generation
    /// and its match to the route, the sender's scope (`work_allowed`,
    /// `forbidden`); the deadline within the task lifetime from `wall`
    /// (`invalid_request`); too many unresolved outcomes (design I.4.6,
    /// `busy`); and, for a delegated sender, its admission record frozen
    /// into `record` (design I.4.1; `busy` for a service whose class can't
    /// be decided now). Nothing is stored.
    fn admit_new_task(
        &self,
        record: &mut WorkRecord,
        a: &Sender,
        sessions: &BTreeMap<SessionId, BrokerSession>,
        wall: u64,
    ) -> Result<(), HostWorkError> {
        if !self.work_allowed(record, a, sessions) {
            return Err("forbidden".into());
        }
        let expires_at = record.task.expires_at;
        if expires_at <= wall || expires_at > wall.saturating_add(hw::MAX_LIFETIME_MS) {
            return Err("invalid_request".into());
        }
        self.unresolved_capacity(a)?;
        record.delegated = self.admission(
            a,
            &record.route_id,
            record.route_revision,
            &record.task.target.session_id,
        )?;
        Ok(())
    }

    /// Stores `record`, a new task of `a` that passed [`HostBridge::admit_new_task`],
    /// durable before the reply, with its admission record
    /// ([`HostBridge::new_task_kept`] then).
    fn store_new_task(&mut self, record: &WorkRecord, a: &Sender) -> Result<(), HostWorkError> {
        self.work
            .store
            .as_ref()
            .ok_or("busy")?
            .enqueue(record)
            .map_err(crate::runtime::store_busy::store_busy("enqueue"))?;
        self.new_task_kept(record, a);
        Ok(())
    }

    /// A new task of `a` was stored (`record`): its sender's control
    /// generation kept from now on, its launch project registered, and a
    /// scoped sender's task kept in its scope by its project once its
    /// session is gone (`route_target_in_scope`).
    fn new_task_kept(&mut self, record: &WorkRecord, a: &Sender) {
        self.host.keep_principal(&record.principal);
        self.keep_task_project(record);
        if projects_scoped(a) {
            keep_project(
                &mut self.projects,
                &mut self.work.kept_projects,
                &record.project,
            );
        }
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
    /// the profile's principals and `launch` op, and a scope covering this
    /// host (a `sessions` scope covers no profile, nor an empty `projects`
    /// one). A profile names no project: a `projects` scope bounds the
    /// workspaces a launch may use (`resolve_workspace`), not the profiles.
    fn profile_allowed(&self, profile: &Profile, authority: &Sender, launch: bool) -> bool {
        let host = &self.host.context().atem_device_id;
        (!launch || authority.remote().is_none_or(|a| profile.permits(a)))
            && authority
                .remote()
                .and_then(|a| a.scope.as_ref())
                .is_none_or(|scope| {
                    scope.sessions.is_none()
                        && scope.projects.as_ref().is_none_or(|p| !p.is_empty())
                        && scope
                            .hosts
                            .as_ref()
                            .is_none_or(|hosts| hosts.contains(host))
                })
    }

    fn work_allowed(
        &self,
        record: &WorkRecord,
        a: &Sender,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> bool {
        let Some(route) = self.work.config.task_route(&record.route_id) else {
            return false;
        };
        let Some(session) =
            SessionId::parse(&record.task.target.session_id).and_then(|id| sessions.get(&id))
        else {
            return false;
        };
        self.work_route_allowed(record, a)
            && session.process_gen == record.task.target.process_gen
            && self.task_session_matches(session, route)
            && authority_session(
                a,
                &record.task.target.atem_device_id,
                &record.task.target.session_id,
                &self.projects,
            )
            && self.collab_result_delivery(record).is_ok_and(|result| {
                result.is_none_or(|(grant, _)| {
                    grant.origin.route.as_ref().is_some_and(|r| r.results)
                        && self.collab_origin_live(&grant.origin, sessions)
                })
            })
            && self.remote_delivery_allowed(record)
    }

    /// Another host's reply is delivered only with host senders on, where
    /// its sender's standing and return grant are checked each pass
    /// (`remote_deliveries`); with the hook turned off it waits (review
    /// L4). Any other task: allowed.
    fn remote_delivery_allowed(&self, record: &WorkRecord) -> bool {
        if self.senders_on() || record.principal != "local" {
            return true;
        }
        let Some(store) = self.work.store.as_ref() else {
            return true;
        };
        crate::runtime::delegated::results_back::delivery_of(&store.db, &record.task.task_id)
            .is_ok_and(|delivers| delivers.is_none())
    }

    fn work_route_allowed(&self, record: &WorkRecord, a: &Sender) -> bool {
        self.work_route_allowed_as(record, a, false)
    }

    /// [`HostBridge::work_route_allowed`], a comparison with a `projects`
    /// scope still pending taken as a match: true when only that pending
    /// comparison stands between `a` and the task (`busy`, not
    /// `forbidden`).
    fn work_route_pending(&self, record: &WorkRecord, a: &Sender) -> bool {
        self.work_route_allowed_as(record, a, true)
    }

    fn work_route_allowed_as(&self, record: &WorkRecord, a: &Sender, pending: bool) -> bool {
        let Some(route) = self.work.config.task_route(&record.route_id) else {
            return false;
        };
        let session = record.task.target.session_id.as_str();
        route.revision() == record.route_revision
            && (record.attachment_owner.is_empty()
                || record.attachment_owner == attachment_owner(a))
            && task_route_admits(route, a)
            && route.profile_id() == record.profile_id
            && route.profile_revision() == record.profile_revision
            // The task's project is its session's workspace's, fixed at
            // launch (`""` for one recorded with none; unknown once the
            // session is gone: nothing to compare).
            && self
                .projects
                .project_of(session)
                .is_none_or(|project| project.unwrap_or_default() == record.project)
            && self.host.control_gen(&a.name()) == record.control_gen
            && self.work_host().contains(&record.task.target)
            && self.route_target_scope(
                a,
                &record.task.target.atem_device_id,
                session,
                &record.project,
                pending,
            )
    }

    /// Whether `session` is one `route` (of `profile`) targets
    /// (designs/agent-workspaces.md §6): the profile's provider, in a
    /// workspace the route covers (under a configured root and, with its
    /// `paths`, under one of them; `session_in_route`), its launch project
    /// known from its record (host-work-v1 §4, "Enqueue"): a key, or none
    /// when its workspace's project couldn't be read (ruling R10). A
    /// session with none matches as any other (Atem's reading, for
    /// Astation): it is in no `projects` scope, so a scoped caller's own
    /// scope check never takes it (`route_target_scope`). The matching
    /// shared by `work_enqueue` and its later checks, `host_routes`, local
    /// collaboration's candidates, directory and origins, and host senders'
    /// admission (`host_target_ok`). The delegated start check keeps its
    /// own (`delegated_session_blocker`: the task's recorded project, a
    /// profile that may be gone).
    fn session_matches(
        &self,
        session: &BrokerSession,
        route: &crate::runtime::host_work::Route,
        profile: &Profile,
    ) -> bool {
        session.provider == profile.provider
            && self.projects.project_of(session.id.as_str()).is_some()
            && self.session_in_route(session, route)
    }

    /// Whether `session` is one a task's `route` targets: a configured
    /// route's match ([`HostBridge::session_matches`]); for `direct`
    /// (designs/task-results.md §2.3), any session whose launch record the
    /// host has read (its project known, so a task records it), with no
    /// provider, workspace or `paths` match. `work_enqueue`, its later
    /// checks and `host_routes` share it.
    fn task_session_matches(&self, session: &BrokerSession, route: TaskRoute) -> bool {
        match route {
            TaskRoute::Configured(route, profile) => self.session_matches(session, route, profile),
            TaskRoute::Direct => self.projects.project_of(session.id.as_str()).is_some(),
        }
    }

    /// The launch project a task to `sid` is recorded with: its session's
    /// (`""` when it has none, ruling R10, or isn't known: such a session
    /// matches no route yet).
    fn session_task_project(&self, sid: &str) -> String {
        self.projects.key_of(sid).unwrap_or_default().to_string()
    }

    /// Whether `project`, a task's recorded launch project, is still its
    /// session's `sid`: the same key, or `""` for a session recorded with
    /// none; false while the session's project isn't known.
    fn session_project_is(&self, sid: &str, project: &str) -> bool {
        self.projects
            .project_of(sid)
            .is_some_and(|key| key.unwrap_or_default() == project)
    }

    /// Whether `a`'s scope covers `session_id` on `host_id` as the target
    /// of a task of `project` (its session's workspace's): the host, the
    /// session, and the project (host-work-v1 §2, "Work"): the session's
    /// own hash, else, once the session is gone, the project's (kept
    /// hashed for a scoped sender's `work_enqueue` and delegated tasks,
    /// `keep_project`).
    fn route_target_in_scope(
        &self,
        a: &Sender,
        host_id: &str,
        session_id: &str,
        project: &str,
    ) -> bool {
        self.route_target_scope(a, host_id, session_id, project, false)
    }

    /// [`HostBridge::route_target_in_scope`]; with `pending`, a comparison
    /// whose hashes aren't made yet taken as a match. A task recorded with
    /// `""` (its project couldn't be read) has no hash to wait for: with
    /// its session's hash not made (or the session gone), it is out of
    /// scope, never pending (review m2: else a scoped sender's task
    /// narrowed out of its scope would be `busy` for good).
    fn route_target_scope(
        &self,
        a: &Sender,
        host_id: &str,
        session_id: &str,
        project: &str,
        pending: bool,
    ) -> bool {
        // `""`, a project that couldn't be read, is never hashed: in no
        // `projects` scope.
        let task =
            (!project.is_empty()).then(|| crate::runtime::project_scope::task_project_key(project));
        a.in_scope(host_id, session_id, &|e| {
            let matched = self
                .projects
                .matches(session_id, e)
                .or_else(|| self.projects.matches(task.as_deref()?, e));
            match (pending, &task) {
                (true, Some(_)) => matched.or(Some(true)),
                (true, None) => matched.or(Some(false)),
                (false, _) => matched,
            }
        })
    }

    /// `host_routes` (`host.routes`, agreed with Astation, #120 comment
    /// 7370905131): the routes `a` may name in a `work_enqueue` now, each
    /// with its current revision and the live sessions it matches in `a`'s
    /// scope, by `work_enqueue`'s own checks (`task_route_admits`,
    /// `task_session_matches`, `authority_session`,
    /// `route_target_in_scope`). To a native holding `control`, `direct`
    /// alone, listed even with no session, whatever configured routes name
    /// it; to anyone else never `direct` (designs/task-results.md §2.2,
    /// agreed with Astation, #120 7689758065).
    /// Only live sessions are listed or accepted: with `named` (a session
    /// and its process generation), only the routes that session matches,
    /// and one that is unknown, ended, of another process generation or
    /// outside `a`'s scope is `forbidden` (`work_enqueue` refuses the
    /// others too, but queues for a registered session that isn't live:
    /// Atem's reading, host-work-v1 §4). A route whose profile `a`'s scope
    /// doesn't cover (a `sessions` scope) is listed only with a session `a`
    /// may target, and so is every route to a caller scoped to `projects`
    /// (a profile names no project, its workspaces do: Atem's reading,
    /// ruling R8, for Astation's agreement). A read: it
    /// reserves, grants and stores nothing (it keeps only when runtime.log
    /// last said why a result was refused), and never names a route's
    /// `principals`.
    ///
    /// `with_workspace` (`include_workspace: true`, Astation's choice,
    /// #120 comment 7476817767): the same routes as a `workspace_routes`
    /// result, each with only those of its sessions that run in a
    /// workspace, each with its `workspace_id` (the session's own, one per
    /// session: `BrokerSession::workspace_id`). A session with none (a
    /// worker adopted from a build before workspaces) is left out, one
    /// runtime.log line per session (none for `direct`'s, which reaches
    /// sessions launched outside every root by design); a named one leaves
    /// `"routes": []`.
    /// Without it, the ordinary `routes` result, byte for byte as before.
    fn host_routes(
        &mut self,
        a: &Sender,
        named: Option<(&str, &str)>,
        with_workspace: bool,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<ResultBody, HostWorkError> {
        let host_id = self.host.context().atem_device_id.clone();
        let target = |s: &BrokerSession| {
            s.is_live() && authority_session(a, &host_id, s.id.as_str(), &self.projects)
        };
        let targets: Vec<&BrokerSession> = match named {
            Some((session_id, process_gen)) => vec![
                SessionId::parse(session_id)
                    .and_then(|id| sessions.get(&id))
                    .filter(|s| s.process_gen == process_gen && target(s))
                    .ok_or("forbidden")?,
            ],
            None => sessions.values().filter(|s| target(s)).collect(),
        };
        // The routes `a` may name: to a native holding `control`, `direct`
        // alone (designs/task-results.md §2.2, agreed with Astation, #120
        // 7689758065: its client takes the first route listed, so it never
        // picks a configured one; `work_enqueue` still takes those that
        // name it); to anyone else, never `direct`, the configured routes
        // its consent admits.
        let candidates: Vec<TaskRoute> = if direct_admits(a) {
            vec![TaskRoute::Direct]
        } else {
            self.work
                .config
                .routes
                .iter()
                .filter(|route| route_admits(route, a))
                .filter_map(|route| {
                    let profile = self.work.config.profile(&route.profile_id)?;
                    Some(TaskRoute::Configured(route, profile))
                })
                .collect()
        };
        // Each route listed, with the sessions it matches (each session's
        // workspace is at hand for a form that names it: `workspace_id`).
        let listed: Vec<(TaskRoute, Vec<&BrokerSession>)> = candidates
            .into_iter()
            .filter_map(|route| {
                let matched =
                    self.route_listed_sessions(a, &host_id, route, targets.iter().copied());
                let shown = match route {
                    // Always listed, so the native has one route to select;
                    // with a session named, only with it.
                    TaskRoute::Direct => named.is_none() || !matched.is_empty(),
                    // Atem's reading (ruling R8): a caller scoped to
                    // `projects` sees a route only with a live session of
                    // its projects (a profile names no project to show it
                    // by).
                    TaskRoute::Configured(_, profile) => {
                        if named.is_some() || projects_scoped(a) {
                            !matched.is_empty()
                        } else {
                            !matched.is_empty() || self.profile_allowed(profile, a, false)
                        }
                    }
                };
                shown.then_some((route, matched))
            })
            .collect();
        if with_workspace {
            let mut unplaced = Vec::new();
            let mut routes: Vec<hw::WorkspaceRouteInfo> = listed
                .into_iter()
                .map(|(route, matched)| hw::WorkspaceRouteInfo {
                    id: route.id().into(),
                    revision: route.revision(),
                    profile_id: route.profile_id().into(),
                    label: route.label().into(),
                    sessions: matched
                        .into_iter()
                        .filter_map(|s| match &s.workspace_id {
                            Some(workspace_id) => Some(hw::WorkspaceRouteSession {
                                session_id: s.id.to_string(),
                                process_gen: s.process_gen.clone(),
                                workspace_id: workspace_id.clone(),
                            }),
                            // `direct` reaches a session in no workspace (a
                            // launch outside every root): left out of this
                            // form as agreed (designs/task-results.md §2.2),
                            // no line. A configured route's: the backstop.
                            None => {
                                if matches!(route, TaskRoute::Configured(..)) {
                                    unplaced.push(s.id.to_string());
                                }
                                None
                            }
                        })
                        .collect(),
                })
                .collect();
            // Never a route without the session named: none at all then.
            if named.is_some() {
                routes.retain(|route| !route.sessions.is_empty());
            }
            for sid in unplaced {
                self.session_unplaced(&sid);
            }
            let reason = workspace_routes_unlisted_reason(&routes);
            return hw::workspace_routes_result(routes).map_err(|_| {
                self.answer_unsent("host_routes", reason);
                "busy".into()
            });
        }
        let routes: Vec<hw::RouteInfo> = listed
            .into_iter()
            .map(|(route, matched)| hw::RouteInfo {
                id: route.id().into(),
                revision: route.revision(),
                profile_id: route.profile_id().into(),
                label: route.label().into(),
                sessions: matched
                    .into_iter()
                    .map(|s| hw::RouteSession {
                        session_id: s.id.to_string(),
                        process_gen: s.process_gen.clone(),
                    })
                    .collect(),
            })
            .collect();
        // `runtime.toml` holds only what a reader takes (`Config::validate`:
        // ids, revisions up to 2^53 − 1, labels by the readers' own rule, at
        // most 64 routes) and the registry at most 16 live sessions; a
        // result a reader would refuse is never sent: `busy`, and why in
        // runtime.log.
        let listed = routes.clone();
        hw::routes_result(routes).map_err(|_| {
            self.routes_unlisted(&listed);
            "busy".into()
        })
    }

    /// The sessions among `candidates` that `host_routes` lists under
    /// `route` to `a`: none when the route's consent doesn't admit `a`
    /// (`task_route_admits`); else each live one `a` may target
    /// (`authority_session`) that the route matches
    /// (`task_session_matches`) and whose project `a`'s scope covers
    /// (`route_target_in_scope`).
    fn route_listed_sessions<'s>(
        &self,
        a: &Sender,
        host_id: &str,
        route: TaskRoute,
        candidates: impl IntoIterator<Item = &'s BrokerSession>,
    ) -> Vec<&'s BrokerSession> {
        if !task_route_admits(route, a) {
            return Vec::new();
        }
        candidates
            .into_iter()
            .filter(|s| {
                let sid = s.id.as_str();
                s.is_live()
                    && authority_session(a, host_id, sid, &self.projects)
                    && self.task_session_matches(s, route)
                    && self.route_target_in_scope(a, host_id, sid, &self.session_task_project(sid))
            })
            .collect()
    }

    /// A `routes` result a reader would refuse (`host_routes` answered
    /// `busy`): why, in runtime.log once per distinct reason an hour, at
    /// most 32 reasons at a time (no route's principals, no session's).
    fn routes_unlisted(&mut self, routes: &[hw::RouteInfo]) {
        self.answer_unsent("host_routes", routes_unlisted_reason(routes));
    }

    /// A session `host_routes`' workspace form left out for running in no
    /// workspace (a worker adopted from a build before workspaces): one
    /// runtime.log line per session, at most [`MAX_UNPLACED_LOGGED`]
    /// remembered. A backstop: a configured route matches only a session
    /// in a workspace (`session_in_route`), so none lists such a session
    /// today; kept in case matching ever admits one. `direct` reaches such
    /// sessions by design (designs/task-results.md §2.2): no line for them.
    fn session_unplaced(&mut self, sid: &str) {
        let logged = &mut self.work.unplaced_logged;
        if logged.contains(sid) || logged.len() >= MAX_UNPLACED_LOGGED {
            return;
        }
        eprintln!(
            "atem runtime: host_routes: session {sid} runs in no workspace (a worker from a build before workspaces); left out of workspace_routes until it is launched again"
        );
        logged.insert(sid.to_string());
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
    /// §11.6): with the control feeds on (`host.delegated`, or an
    /// opted-out host's controls-only mode: their acknowledgments and the
    /// Station's time run on it), whenever unlock custody's plumbing runs
    /// (#234: a copy's `created_at` and the 24 h keep-alive are readings of
    /// `D`; e2e-encryption.md "A rotation", "Build change", the custody
    /// plan's row 7(b)), or while the store holds a delegated task whatever
    /// the opt-in says now (step 4's Decision 10, ruling T18a: such a task
    /// still expires at its deadline on it). The store is asked once (an
    /// open-record index read); a store that can't answer gets one. Once
    /// built, it stays for the run.
    fn ensure_clock(&mut self) {
        if self.work.clock.is_some() || self.work.error {
            return;
        }
        let custody = self.custody_runs();
        let Some(store) = self.work.store.as_ref() else {
            return;
        };
        let wanted = if self.features.controls || custody {
            true
        } else if self.work.clock_checked {
            false
        } else {
            self.work.clock_checked = true;
            store.has_delegated().unwrap_or(true)
        };
        if wanted {
            self.work.clock = Some(HostClock::load(store));
            self.work.clock_due = Instant::now();
        }
    }

    /// The delegated clock's `D` now: none without a clock, with a damaged
    /// record, or with no reading at all (delegated work waits then). Taken
    /// once a scheduling pass, and every 100 ms whatever the pass does,
    /// hosting on or off (Task 19 review M3), into the start view with the
    /// journal's halt while the control feeds are on.
    fn take_reading(&mut self) -> Option<u64> {
        self.work.read_due = Instant::now() + READ_EVERY;
        let reading = self
            .work
            .clock
            .as_ref()
            .filter(|c| !c.damaged())
            .and_then(|c| c.reading_with_boot());
        let now_d = reading.map(|(n, _)| n.d_ms);
        if self.features.controls {
            let halted = self.host.journal_halted();
            let clock = self.work.clock.as_ref().and_then(HostClock::snapshot);
            let mut view = self.start_view();
            view.now_d_ms = now_d;
            view.now_boot = reading.and_then(|(_, boot)| boot);
            view.clock = clock;
            view.halted = halted;
        }
        now_d
    }

    /// The parts of the start view that follow the scheduling pass, while
    /// the control feeds are on (with them off nothing reads the view, so
    /// nothing is copied: Task 19 review M1): the device list and
    /// `runtime.toml` (which also tell it at commit), the host's id and the
    /// project-scope hashes.
    fn refresh_start_view(&mut self) {
        if !self.features.controls {
            return;
        }
        self.sync_list_view();
        let host_id = self.host.context().atem_device_id.clone();
        let mut kids = self.r9.scope_project_kids();
        if let Some(m) = &self.membership {
            kids.extend(crate::runtime::project_scope::project_kids_of(
                m.membership(),
                0,
            ));
        }
        let scopes = crate::runtime::delegated::start::ScopeHashes {
            hashes: self.projects.known_hashes(),
            pending: kids
                .into_iter()
                .filter(|kid| self.projects.pending_for(kid))
                .collect(),
        };
        let config = self.work.config.clone();
        let senders = self.features.senders;
        let native_mail =
            self.mailbox_runs(crate::runtime::delegated::mailbox::MailboxKind::Native);
        let mut view = self.start_view();
        view.host_id = host_id;
        view.senders = senders;
        // Natives' native mailbox part closed by default while it runs
        // (designs/offline-tasks.md §3.7), never "as before".
        view.gates.native_runs(native_mail);
        view.scopes = scopes;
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

    /// Whether the store holds `task_id` as a delegated task (a read that
    /// fails: no).
    fn delegated_task(&self, task_id: &str) -> bool {
        self.work
            .store
            .as_ref()
            .and_then(|store| store.work(task_id).ok().flatten())
            .is_some_and(|r| r.delegated.is_some())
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
        // The host encryption key (`host.senders` or `host.native_mail`)
        // brought to the committed list (a rotation's promotion, a
        // retirement at its deadline), hosting on or off, before anything
        // of the pass opens mail.
        self.host_key_pass();
        let identity = self.work_host();
        // A stop always wins (ruling T27a): while hosting is paused the r9
        // engine still takes `work_interrupt`, and `work_cancel` (a stop
        // that starts nothing: the ruling of 2026-12-18, Atem's reading for
        // Astation's agreement), when they can be served; `work_complete`
        // and the rest stay `busy`. A `work_cancel` only of a delegated
        // task (review I1): a v1 task's reads its route, which a
        // `runtime.toml` that doesn't load can't give, so it keeps the
        // paused `busy`, a retry, never a `forbidden` that would fence it.
        let stops = self.stops_while_paused(&identity);
        self.r9.enable_host_work_stops(stops);
        // An unverified host has no identity to keep records under yet.
        if !self.hosting_enabled() || identity.account_id == UNPAIRED {
            for request in self.r9.take_host_work() {
                let served = stops
                    && match &request.request {
                        hw::Request::WorkInterrupt { .. } => true,
                        hw::Request::Cancel { task_id, .. } => self.delegated_task(task_id),
                        _ => false,
                    };
                let reply = if served {
                    let reply = self.work_request(&request.attachment, &request.request, cx);
                    // A `work_cancel` it doesn't serve after its existence and
                    // authority checks (a task the caller may not cancel) is
                    // `busy`, as an unknown or a v1 task's is while paused:
                    // nothing tells them apart (§11.2's no-disclosure rule;
                    // re-review m2).
                    match (&request.request, reply) {
                        (hw::Request::Cancel { .. }, Err(e)) if e.code == "forbidden" => {
                            Err("busy".into())
                        }
                        (_, reply) => reply,
                    }
                } else {
                    Err("busy".into())
                };
                self.r9.host_work_reply(
                    &request.attachment,
                    &request.request,
                    reply,
                    self.clock.now(),
                );
            }
            self.work_fence_launches();
            // Fenced launches stop waiting on their sign-ins.
            self.sign_in_pass();
            // A control state this host keeps for its identity loads
            // whatever hosting's state (ruling T35d, A): a revoked service
            // stays refused while hosting is off. Never a store moved aside
            // by this pass: another identity's store is replaced by hosting,
            // or by an owner's command that opens the store (ruling T35f,
            // m4), after which this identity's own loads here.
            if self.features.controls {
                self.read_kept();
                if self.kept_here() {
                    self.ensure_feeds();
                    // Host senders' device-list effects first, so a record
                    // waiting for them sees them.
                    self.host_senders_pass();
                    self.feeds_reverify();
                }
                // Host senders' later interrupts carried on channels: stops,
                // served while paused (answered `busy` when they can't be).
                self.control_records_pass();
            }
            // A stop always wins: what control records' effects asked once
            // they committed is carried out while paused too.
            self.effects_pass(cx);
            if Instant::now() >= self.work.scheduled {
                self.work.scheduled = Instant::now() + Duration::from_millis(100);
                self.pause_local_tasks();
                // A stop always wins: the deadline's interrupt and every
                // pending intent still run (ruling T26a); host-work
                // dispatches nothing.
                if identity.account_id != UNPAIRED {
                    // The native mailbox's stops that start nothing (the
                    // owner's decision of 2026-12-18), before the intents
                    // are carried out: a plain interrupt's stop intent goes
                    // in this pass.
                    self.admit_native_stops(cx);
                    self.paused_stops(cx);
                }
                // Host senders' statuses owed (the device list's effects
                // change their tasks while paused too).
                if self.features.delegated && self.kept_here() {
                    self.mail_statuses();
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
        // `seq` (design II.3.1): at a start, replayed before the recovery
        // below; before the pending records, so one waiting for a host
        // sender's revoke sees its effects.
        self.host_senders_pass();
        self.feeds_reverify();
        // Host senders' later interrupts carried on channels, after their
        // revokes' effects (their intents wait for the recovery as the
        // feed's do).
        self.control_records_pass();
        // A load that found the control state damaged (or a new identity's
        // store not loaded yet) closes the services' r9 access at once
        // (ruling T35c).
        self.sync_services(cx);
        if !self.work.recovered {
            // Delegated tasks are recovered after the session journal (design
            // I.6.2 step 2: `SessionHost::recover`, run in this pass before
            // this one), which withdrew host-work's `accepted` attempts.
            if self.may_hold_delegated() && !self.recovered {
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
            let reconciled = (|| -> anyhow::Result<()> {
                let store = self.work.store.as_ref().unwrap();
                for mut record in store.tasks_in(WorkState::OutcomeUnknown)? {
                    // Kept unresolved (design I.6.3); `recover_delegated`
                    // reconciles the rest of the delegated tasks.
                    if record.delegated.is_some() {
                        continue;
                    }
                    self.reconcile_work(&mut record)?;
                    store.save_work(&record)?;
                }
                Ok(())
            })();
            if reconciled.is_err() {
                self.work_fail();
                return;
            }
            // Delegated tasks, in design I.6.2's order (only where there may
            // be any: with the hook off and none stored, as on main).
            if self.may_hold_delegated() {
                match self.work.store.as_ref().unwrap().delegated_projects() {
                    Ok(projects) => self.keep_task_projects(projects),
                    Err(_) => {
                        self.work_fail();
                        return;
                    }
                }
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
        // Host senders' mail the mailbox committed (with `host.senders`):
        // every inbox row decided, gate open or not, before anything of
        // this pass is dispatched; on the pass a page committed, else on
        // the scheduling pass's cadence (review L1).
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
                self.work.recheck_tasks = true;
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
                    self.collab_reply_pass(cx.sessions)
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
            // The statuses owed to host senders for their tasks' changes.
            self.mail_statuses();
        }
    }

    /// The inputs of the checks of waiting tasks and return grants
    /// (`WorkInputs`): the session host's control generations, `local`'s
    /// standing, the configuration that loaded, the host identity and the
    /// sessions (process generation, liveness, directory, workspace,
    /// provider, launch project). Its cost doesn't depend on how many tasks
    /// wait.
    fn work_inputs(&self, sessions: &BTreeMap<SessionId, BrokerSession>) -> WorkInputs {
        WorkInputs {
            control: self.host.control_gens(),
            local: (
                self.local_authorized(),
                self.local_halted(),
                self.hosting_enabled(),
                self.local_attachment().to_string(),
            ),
            config: self.work.config.clone(),
            config_problem: self.work.config_problem.clone(),
            host: self.work_host(),
            sessions: sessions
                .values()
                .map(|s| {
                    let sid = s.id.as_str();
                    SessionInput {
                        id: sid.to_string(),
                        process_gen: s.process_gen.clone(),
                        live: s.is_live(),
                        cwd: s.cwd.clone(),
                        workspace: s.workspace_id.clone().map(|id| SessionWorkspace {
                            spot: self.work.spots.get(&id).cloned(),
                            id,
                        }),
                        provider: s.provider.clone(),
                        project: self
                            .projects
                            .project_of(sid)
                            .map(|key| key.map(str::to_string)),
                        project_unread: self.project_unread.contains_key(sid),
                    }
                })
                .collect(),
        }
    }

    /// The store, bound to `identity`. One bound to another identity (this
    /// host was verified or paired again since) is moved aside and a new one
    /// started; launches not yet started under the old one are fenced.
    fn work_store_ready(&mut self, identity: &HostTarget) -> bool {
        let Some(store) = self.work.store.as_ref() else {
            return false;
        };
        match store.bound() {
            Ok(Some(bound)) if bound != *identity => {}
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
        }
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
        let state = self.dir.parent().unwrap_or(&self.dir).to_path_buf();
        // An opted-in host's new store keeps a control state; so does an
        // opted-out one's whose old store kept one (revoke is final, ruling
        // T35e: the old identity's revokes are read again from its
        // Station's feed). A host that kept none makes none.
        let keeps = self.features.delegated
            || (self.features.controls && matches!(self.work.kept, Some(KeptControls::Of(_))));
        let store = self.work.store.take().expect("checked above");
        let next = if keeps {
            // A new identity's store keeps a control state from its start,
            // unread until its first complete read (ruling T35d, B), and
            // replaces the old one in one step (ruling T35f, m1): a failure
            // or a crash never leaves the host with no control state while
            // the old identity's revokes matter.
            store.replace(host_now().wall_ms, |next| {
                crate::runtime::host_work::replace_step("bind")?;
                next.bind(identity)?;
                crate::runtime::host_work::replace_step("prepare")?;
                FeedStore::prepare(next)
            })
        } else {
            // No control state to keep: as main.
            store.retire(host_now().wall_ms).and_then(|aside| {
                let store = Store::open(&state)?;
                store.bind(identity)?;
                Ok((store, aside))
            })
        };
        self.work.kept = Some(if keeps {
            KeptControls::Of(identity.clone())
        } else {
            KeptControls::None
        });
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
                self.work.result_failures.clear();
                true
            }
            Err(_) => false,
        }
    }

    fn work_fence_launches(&mut self) {
        // Only a file that doesn't load is waited out; `enabled = false`
        // fences (a receipt database fault already did, `work_fail`).
        let paused = self.work.config_problem.is_some();
        let ids: Vec<String> = self.work.pending.keys().cloned().collect();
        for id in ids {
            // A delegated sender's launch: hosting §5's fences only; what
            // its sender's authority, its profile and its expiry say is the
            // check's at the spawn boundary, which waits or fails it, never
            // a fence (design I.4.3, "Launches"; `delegated_launches`).
            if self.work.pending[&id].delegated.is_some() {
                if self.delegated_launch_fenced(paused) {
                    self.work.pending[&id].permit.store(false, Ordering::SeqCst);
                }
                continue;
            }
            // Waiting on its sign-in, or let through by one: fenced on its
            // principal, never the channel it came on (designs/agent-auth.md
            // §4).
            if self.work.pending[&id].signing_in {
                self.fence_sign_in_launch(&id, paused);
                continue;
            }
            let attachment = self.work.pending[&id].attachment.clone();
            let remote = self.work.pending[&id].local_route.is_none();
            let authority = if remote {
                self.work_authority(&attachment)
            } else {
                None
            };
            let p = &self.work.pending[&id];
            let allowed = host_now().wall_ms < p.expires_at
                && self.host.control_gen(&p.principal) == p.control_gen
                && match &p.local_route {
                    // A change of authority fences a local launch: a new host
                    // identity, a lost device list, a changed approval. So
                    // does a plain session-journal halt (`local` is fenced in
                    // memory): only a restart ends it, and the restart drops
                    // a launch not started anyway. So does hosting switched
                    // off. A file that doesn't load is waited out
                    // (`take_remote_launches`); while it doesn't the
                    // approval can't be compared, which is no change: it is
                    // compared again once it loads. `[collab] send` never
                    // matters.
                    Some(route) => {
                        !p.attachment.is_empty()
                            && p.attachment == self.local_attachment()
                            && self.local_authorized()
                            && (paused
                                || self.work.config.enabled
                                    && self.work.config.profile(&p.profile.id) == Some(&p.profile)
                                    && self.work.config.route(&route.id) == Some(route)
                                    && route.principals.iter().any(|p| p == "local")
                                    && route.launch
                                        == crate::runtime::host_work::RouteLaunch::OnMessage)
                    }
                    // A remote launch waits out a file that doesn't load the
                    // same way while its sender's authority holds (the same
                    // attachment and principal, the control generation
                    // checked above); its approval is compared again once it
                    // loads. Hosting switched off fences it, as v0.8.2 did.
                    None => authority.as_ref().is_some_and(|a| {
                        a.name() == p.principal
                            && (paused
                                || self.hosting_enabled()
                                    && self.work.config.profile(&p.profile.id) == Some(&p.profile)
                                    && self.profile_allowed(&p.profile, a, true))
                    }),
                };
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
    /// request's `attachment`, once the request names this host. A task's
    /// `resolved` reaches the wire only behind `host.delegated`
    /// (host-work-v1 §11.2, "Compatibility"; ruling T17b): a reader released
    /// before it refuses a status that carries it and drops the channel, so
    /// with the feature off (the hook gone after a task was resolved) a
    /// `work` result leaves it out. The store keeps it.
    fn work_request_as(
        &mut self,
        attachment: &str,
        req: &hw::Request,
        a: Sender,
        cx: &mut Cx,
    ) -> Result<ResultBody, HostWorkError> {
        let mut body = self.work_request_body(attachment, req, a, cx)?;
        if !self.features.delegated
            && let ResultBody::Work { work } = &mut body
        {
            work.resolved = None;
        }
        Ok(body)
    }

    /// [`HostBridge::work_request_as`]'s answer, as the store has it.
    fn work_request_body(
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
                &attachment_owner(&a),
                attachment,
                *offset,
                &bytes,
            )?;
            return Ok(ResultBody::Attachment { upload });
        }
        if matches!(req, Request::Publish { .. } | Request::MessageQuery { .. }) {
            // Its tasks compare their sender's control generation with this
            // one: it is kept from now on (`schedule_work` renews the set).
            self.host.keep_principal(&principal);
            return self.message_request(req, &a, cx);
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
            // A read under `notify` (agreed with Astation, #120 comment
            // 7370905131): nothing reserved, granted or stored.
            Request::HostRoutes {
                session_id,
                process_gen,
                include_workspace,
                ..
            } => self.host_routes(
                &a,
                session_id.as_deref().zip(process_gen.as_deref()),
                *include_workspace == Some(true),
                cx.sessions,
            ),
            Request::Launch {
                request_id,
                profile_id,
                profile_revision,
                expires_at,
                workspace,
                auth,
                model,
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
                // A settings file in its args, which no settings check
                // reads, could set a key: no `oauth` or `credentials` for
                // it (§2), refused `settings_args` below.
                let settings_args = p
                    .passes_settings()
                    .then(|| crate::runtime::agent_auth::settings_arg_refusal(mode))
                    .flatten();
                // A launch naming neither digests as before them.
                let digest = match (auth, model) {
                    (None, None) => serde_json::to_vec(&(
                        req.host(),
                        profile_id,
                        profile_revision,
                        expires_at,
                        workspace,
                    )),
                    _ => serde_json::to_vec(&(
                        req.host(),
                        profile_id,
                        profile_revision,
                        expires_at,
                        workspace,
                        auth,
                        model,
                    )),
                }
                .map(|bytes| hw::digest(&bytes))
                .map_err(|_| "invalid_request")?;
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
                // Its `--settings` (§2, §3): recorded `failed` at once, its
                // report `refused` `settings_args` with its mode and model,
                // nothing resolved, reserved or started; the answer its
                // status, its `detail` naming the mode.
                if let Some(why) = settings_args {
                    let mut report = LaunchAuth::pending(mode, launch_model);
                    report.refused(atem_client::session::agent_options::Refusal::SettingsArgs);
                    let record = LaunchRecord {
                        principal: principal.clone(),
                        profile_id: p.id.clone(),
                        profile_revision: p.revision,
                        expires_at: *expires_at,
                        digest,
                        status: LaunchStatus {
                            request_id: request_id.clone(),
                            session_id: SessionId::new().to_string(),
                            process_gen: uuid::Uuid::new_v4().to_string(),
                            state: LaunchState::Failed,
                            detail: Some(why.into()),
                        },
                        workspace: None,
                        report: Some(report),
                    };
                    store
                        .reserve_launch(&record)
                        .map_err(crate::runtime::store_busy::store_busy("launched"))?;
                    eprintln!(
                        "atem runtime: launch {request_id} refused before its spawn: {}",
                        atem_client::session::agent_options::Refusal::SettingsArgs.as_str()
                    );
                    return Ok(ResultBody::Launch {
                        launch: record.status,
                    });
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
                };
                // A workspace to create: its launch reserved now, handed to
                // the launcher once the workspace is ready
                // (designs/agent-workspaces.md §4; `workspace_bridge.rs`).
                if let WorkspaceSpec::Create { create } = workspace {
                    return self.launch_create(order, create);
                }
                // Where it runs (designs/agent-workspaces.md §4, §5):
                // checked on disk, its project (read off the pass) in the
                // caller's scope. An existing directory's record may be
                // written here, before the launch is reserved or refused:
                // bookkeeping only.
                let ws = self.resolve_workspace(&a, workspace)?;
                // Codex in a clone whose repo's configuration is off (owner
                // decision 2026-12-12): refused.
                if crate::runtime::workspace_launch::codex_refused(&p.provider, ws.no_repo_config) {
                    return Err(workspace_bridge::forbidden(
                        crate::runtime::workspace_launch::CODEX_REPO_CONFIG_OFF,
                    ));
                }
                let store = self.work.store.as_ref().ok_or("busy")?;
                let permit = Arc::new(AtomicBool::new(true));
                // A delegated sender's: checked at the spawn boundary
                // (design I.4.3, "Launches"); `busy` for a service whose
                // class can't be decided now (ruling T32b), before the
                // launch is stored.
                let delegated = self.delegated_launch(&a, &p, &ws, *expires_at, &permit)?;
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
            Request::Enqueue {
                route_id,
                route_revision,
                task,
                ..
            } => {
                // A route of `runtime.toml`, or `direct` (designs/task-results.md
                // §2.2): whose consent admits `a` and at which revision,
                // `work_allowed` checks below.
                let route = self.work.config.task_route(route_id).ok_or("forbidden")?;
                let digest = hw::digest(
                    &serde_json::to_vec(&(req.host(), route_id, route_revision, task))
                        .map_err(|_| "invalid_request")?,
                );
                let mut record =
                    self.new_work_record(&a, route_id, *route_revision, route, digest, task);
                if let Some(old) = store
                    .work(&task.task_id)
                    .map_err(crate::runtime::store_busy::store_busy("work"))?
                {
                    if old.principal != record.principal || old.digest != record.digest {
                        return Err("request_id_reused".into());
                    }
                    // A delegated task's sender with current authority
                    // (design I.4.5), else v1's rule. Its launch project
                    // registered first, as `work_query` registers it
                    // (ruling T20c; T35a): the retry of a record that closed
                    // before this run is `busy` only until it is hashed.
                    let allowed = match &old.delegated {
                        Some(adm) => {
                            if adm.scope_at_admission.get("projects").is_some() {
                                keep_project(
                                    &mut self.projects,
                                    &mut self.work.kept_projects,
                                    &old.project,
                                );
                            }
                            match self.delegated_caller(&a, &old, adm) {
                                Ok(caller) => caller == Caller::Sender,
                                Err(refused) if refused.code() == "busy" => {
                                    return Err("busy".into());
                                }
                                Err(_) => false,
                            }
                        }
                        // v1's rule; a projects-scoped sender's task keeps
                        // its project hashed as the delegated one does
                        // (review I3: after a restart its session may be
                        // gone), `busy` only until it is hashed.
                        None => {
                            let scoped = projects_scoped(&a);
                            if scoped {
                                keep_project(
                                    &mut self.projects,
                                    &mut self.work.kept_projects,
                                    &old.project,
                                );
                            }
                            let allowed = self.work_route_allowed(&old, &a);
                            if !allowed && scoped && self.work_route_pending(&old, &a) {
                                return Err("busy".into());
                            }
                            allowed
                        }
                    };
                    if !allowed {
                        return Err("forbidden".into());
                    }
                    return Ok(ResultBody::Work { work: old.status });
                }
                self.admit_new_task(&mut record, &a, cx.sessions, wall)?;
                // A native's early stops its native mailbox kept for this
                // task taken with it (designs/offline-tasks.md §3.5).
                self.store_enqueued_task(&mut record, &a)?;
                Ok(ResultBody::Work {
                    work: record.status,
                })
            }
            Request::WorkQuery { task_id, .. }
            | Request::ReplyQuery { task_id, .. }
            | Request::Cancel { task_id, .. }
            | Request::Complete { task_id, .. } => {
                // A UUID v5 names a host sender's selector task, the
                // owner's alone (its status and, a read, its reply), or is
                // a missing task (§11.2, §11.5).
                self.selector_task_named(&a, task_id)?;
                let mut r = store
                    .work(task_id)
                    .map_err(crate::runtime::store_busy::store_busy("work"))?
                    .ok_or("forbidden")?;
                match &r.delegated {
                    // A delegated task (design I.4.5): its sender with
                    // current authority, no control generation compared and
                    // no route hiding it; the owner (Decision 15) only reads
                    // it.
                    Some(adm) => {
                        // Its launch project kept hashed (T20c): a record
                        // that closed before this run wasn't registered at
                        // the start (Task 32 review m1); until its hash is
                        // made the sender is `busy`.
                        if adm.scope_at_admission.get("projects").is_some() {
                            keep_project(
                                &mut self.projects,
                                &mut self.work.kept_projects,
                                &r.project,
                            );
                        }
                        let caller = self
                            .delegated_caller(&a, &r, adm)
                            .map_err(|refused| refused.code())?;
                        if caller == Caller::Owner
                            && matches!(req, Request::Cancel { .. } | Request::Complete { .. })
                        {
                            return Err("forbidden".into());
                        }
                    }
                    // v1's rule; a projects-scoped sender's own task keeps
                    // its project hashed as the delegated one does (review
                    // I3: after a restart its session may be gone), `busy`
                    // only until it is hashed.
                    None => {
                        let scoped = projects_scoped(&a);
                        if scoped && r.principal == principal {
                            keep_project(
                                &mut self.projects,
                                &mut self.work.kept_projects,
                                &r.project,
                            );
                        }
                        if r.principal != principal || !self.work_route_allowed(&r, &a) {
                            if r.principal == principal && scoped && self.work_route_pending(&r, &a)
                            {
                                return Err("busy".into());
                            }
                            return Err("forbidden".into());
                        }
                    }
                }
                // Reconciled from its receipt first, and written only when
                // that changed it: a query (`work_query`, `reply_query`, a
                // read) of a task whose record already says what its
                // receipt decided writes nothing (as `follow_receipt`).
                if r.status.state == WorkState::OutcomeUnknown {
                    let before = r.status.clone();
                    self.reconcile_work(&mut r)
                        .map_err(crate::runtime::store_busy::store_busy(
                            "store reconcile work",
                        ))?;
                    if r.status != before {
                        store
                            .save_work(&r)
                            .map_err(crate::runtime::store_busy::store_busy("save work"))?;
                    }
                }
                // A delegated task's cancel withdraws a live attempt first.
                if r.delegated.is_some() && matches!(req, Request::Cancel { .. }) {
                    return Ok(ResultBody::Work {
                        work: self.delegated_cancel(r, cx)?,
                    });
                }
                match req {
                    // The reply its agent submitted, to the sender that asked
                    // for the task: the check above is `work_query`'s.
                    Request::ReplyQuery { .. } => {
                        let reply = crate::runtime::collab::results::load(&store.db, task_id)
                            .map_err(crate::runtime::store_busy::store_busy("query"))?;
                        return Ok(ResultBody::Reply {
                            reply: reply.map(|row| row.wire()),
                        });
                    }
                    Request::Cancel { .. } => {
                        if !matches!(
                            r.status.state,
                            WorkState::Queued | WorkState::Blocked | WorkState::Cancelled
                        ) {
                            return Err("busy".into());
                        }
                        r.status.state = WorkState::Cancelled;
                        r.status.detail = "cancelled before submission".into();
                    }
                    Request::Complete { result, .. } => {
                        if r.status.state == WorkState::Completed {
                            if r.status.result.as_ref() != Some(result) {
                                return Err("request_id_reused".into());
                            }
                        } else {
                            if r.status.state != WorkState::AwaitingResult {
                                return Err("busy".into());
                            }
                            r.status.state = WorkState::Completed;
                            r.status.result = Some(result.clone());
                            r.status.detail = crate::runtime::host_work::RESULT_PUBLISHED.into();
                        }
                    }
                    _ => return Ok(ResultBody::Work { work: r.status }),
                }
                store
                    .save_work(&r)
                    .map_err(crate::runtime::store_busy::store_busy("save work"))?;
                Ok(ResultBody::Work { work: r.status })
            }
            // `host.alerts`' op (design I.4.6, §11.3): the unresolved
            // alerts, for native members holding `control`.
            Request::AlertList { after, .. } => self.alert_list(&a, req, after.as_deref()),
            // `host.delegated`'s ops: the channel takes them only while the
            // host advertises the feature (opted in, or the debug-only hook;
            // step 4's Decision 10); one that got here otherwise is refused as
            // before, never half-served. `work_resolve` (design I.4.6) and
            // `work_interrupt` (I.4.5) are served.
            Request::WorkResolve {
                task_id,
                resolution,
                ..
            } => self.work_resolve(&a, req, task_id, resolution),
            Request::WorkInterrupt {
                task_id, rollback, ..
            } => self.work_interrupt(&a, req, task_id, rollback.as_ref(), wall, cx),
            // Agent workspaces (designs/agent-workspaces.md §4, `host.workspaces`):
            // reads under the `launch` op, nothing reserved or granted.
            Request::WorkspaceList { root, project, .. } => {
                self.workspace_list(&a, root.as_deref(), project.as_deref(), cx.sessions)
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
            Request::Publish { .. }
            | Request::MessageQuery { .. }
            | Request::AttachmentPut { .. } => unreachable!(),
        }
    }

    /// Whether `a` may reach `recipient` (host-work-v1 §5, "Publish"),
    /// among `sessions`:
    ///
    /// - a host notice: an unscoped sender, or one scoped to hosts only that
    ///   lists the recipient's host;
    /// - a project notice: the route at that revision, and a sender with no
    ///   `sessions` restriction whose `hosts` cover the recipient's host; one
    ///   scoped to `projects` only when `host_routes` would list that route
    ///   to it (ruling R8: a profile names no project, its workspaces do, so
    ///   the route has a live session of its projects; Atem's reading, for
    ///   Astation);
    /// - an agent: the route at that revision, and the target session in
    ///   scope by its own launch project (as `work_enqueue` compares it);
    ///   for a recipient accepted earlier (`kept`: its task's recorded
    ///   project, kept hashed), the task's project once the session is
    ///   gone (`route_target_scope`, as `work_query` reads a scoped
    ///   sender's task); with `pending`, a comparison not made yet taken as
    ///   a match.
    fn message_scope(
        &self,
        recipient: &atem_client::session::messages::Recipient,
        a: &Sender,
        sessions: &BTreeMap<SessionId, BrokerSession>,
        kept: Option<&str>,
        pending: bool,
    ) -> bool {
        use atem_client::session::messages::Destination;
        let host_id = recipient.host.atem_device_id.as_str();
        match &recipient.destination {
            // A channel Message with a `select` recipient doesn't decode
            // (`Message::valid`, host-work-v1 §11.5: `select` is the `local`
            // sender's and a host sender's); this arm stays as the last line.
            Destination::Select { .. } => false,
            Destination::Host => a
                .remote()
                .and_then(|a| a.scope.as_ref())
                .is_none_or(|scope| {
                    scope.projects.is_none()
                        && scope.sessions.is_none()
                        && scope
                            .hosts
                            .as_ref()
                            .is_none_or(|hosts| hosts.iter().any(|h| h == host_id))
                }),
            Destination::Project {
                route_id,
                route_revision,
            }
            | Destination::Agent {
                route_id,
                route_revision,
                ..
            } => {
                let Some(route) = self
                    .work
                    .config
                    .route(route_id)
                    .filter(|route| route.revision == *route_revision)
                else {
                    return false;
                };
                let Some(profile) = self.work.config.profile(&route.profile_id) else {
                    return false;
                };
                match &recipient.destination {
                    Destination::Agent { target, .. } => {
                        let sid = target.session_id.as_str();
                        match kept {
                            Some(project) => {
                                self.route_target_scope(a, host_id, sid, project, pending)
                            }
                            None => a.in_scope(host_id, sid, &|e| self.projects.matches(sid, e)),
                        }
                    }
                    _ if a
                        .remote()
                        .and_then(|a| a.scope.as_ref())
                        .is_some_and(|s| s.sessions.is_some()) =>
                    {
                        false
                    }
                    _ if projects_scoped(a) => !self
                        .route_listed_sessions(
                            a,
                            host_id,
                            TaskRoute::Configured(route, profile),
                            sessions.values(),
                        )
                        .is_empty(),
                    // The host alone (no `projects` to compare).
                    _ => a.in_scope(host_id, "", &|_| None),
                }
            }
        }
    }

    fn message_request(
        &mut self,
        req: &hw::Request,
        a: &Sender,
        cx: &Cx,
    ) -> Result<ResultBody, HostWorkError> {
        use crate::runtime::host_work::MessageRecord;
        use atem_client::session::messages::{
            Delivery, Destination, MessageReceipt, RecipientReceipt,
        };
        if !a.allows(Need::Op(Op::Message)) || a.is_browser() {
            return Err("forbidden".into());
        }
        let store = self.work.store.as_ref().ok_or("busy")?;
        let message_id = match req {
            hw::Request::Publish { message, .. } => {
                // The sending session and the reply link are local-only. A
                // remote envelope with one doesn't decode (`Message::valid`);
                // this check stays as the last line.
                if message.kind != atem_client::session::messages::MessageKind::Request
                    || a.remote().is_some()
                        && (message.from_session.is_some() || message.reply_to.is_some())
                {
                    return Err("unsupported_version".into());
                }
                if message.sender != a.name() {
                    return Err("forbidden".into());
                }
                &message.message_id
            }
            hw::Request::MessageQuery { message_id, .. } => message_id,
            _ => return Err("invalid_request".into()),
        };
        if let Some(old) = store
            .message(message_id)
            .map_err(crate::runtime::store_busy::store_busy("message"))?
        {
            // Its delegated tasks (a delegated sender's agent recipients):
            // their caller rule decides (design I.4.5, Decision 15), and the
            // owner reads it but never publishes it again. None to look for
            // on a host that can hold none (`may_hold_delegated`).
            let delegated: Vec<WorkRecord> = if self.may_hold_delegated() {
                old.receipt
                    .recipients
                    .iter()
                    .filter(|p| matches!(p.delivery, Delivery::Work { .. }))
                    .map(|p| {
                        store
                            .work(&p.recipient_id)
                            .map_err(crate::runtime::store_busy::store_busy("work"))
                    })
                    .collect::<Result<Vec<_>, _>>()?
                    .into_iter()
                    .flatten()
                    .filter(|t| t.delegated.is_some())
                    .collect()
            } else {
                Vec::new()
            };
            // Their launch projects, kept hashed (ruling T20c), so a
            // comparison that is pending now (`busy`) can be made: a task
            // that closed before this run isn't registered by the start's
            // recovery (Task 32 re-review N1).
            for t in &delegated {
                self.keep_task_project(t);
            }
            let store = self.work.store.as_ref().ok_or("busy")?;
            if delegated.is_empty() {
                if old.message.sender != a.name() || old.sender_key != a.key_json() {
                    return Err("forbidden".into());
                }
            } else {
                match self.delegated_message_caller(a, &delegated) {
                    Ok(Caller::Owner) if matches!(req, hw::Request::Publish { .. }) => {
                        return Err("forbidden".into());
                    }
                    Ok(_) => {}
                    Err(refused) => return Err(refused.code().into()),
                }
            }
            // By the digest recorded at acceptance, which stays when the
            // message's text is dropped (`Store::drop_payloads`).
            if let hw::Request::Publish { message, .. } = req
                && old.receipt.digest != message.digest()
            {
                return Err("request_id_reused".into());
            }
            // A delegated sender's message is judged wholly by its tasks'
            // rule (above), its notices too: a route change hides nothing
            // from its sender (design I.4.5). A v1 message: v1's scope rule,
            // each accepted agent recipient by its task's recorded project
            // too (its session may be gone), kept hashed for a sender
            // scoped to `projects` and `busy` only until it is hashed (as
            // `work_query` reads a scoped sender's task).
            let mut accepted = Vec::new();
            for r in old
                .message
                .recipients
                .iter()
                .filter(|r| delegated.is_empty() && &r.host == req.host())
            {
                let Some(delivery) = old
                    .receipt
                    .recipients
                    .iter()
                    .find(|p| p.recipient_id == r.recipient_id)
                    .map(|p| &p.delivery)
                    .filter(|d| !matches!(d, Delivery::Refused { .. }))
                else {
                    continue;
                };
                let kept = match delivery {
                    Delivery::Work { .. } => store
                        .work(&r.recipient_id)
                        .map_err(crate::runtime::store_busy::store_busy("work"))?
                        .map(|task| task.project),
                    _ => None,
                };
                accepted.push((r, kept));
            }
            let scoped = projects_scoped(a);
            for project in accepted.iter().filter_map(|(_, kept)| kept.as_deref()) {
                if scoped && !project.is_empty() {
                    keep_project(&mut self.projects, &mut self.work.kept_projects, project);
                }
            }
            for (r, kept) in &accepted {
                if !self.message_scope(r, a, cx.sessions, kept.as_deref(), false) {
                    let waits = scoped
                        && kept.is_some()
                        && self.message_scope(r, a, cx.sessions, kept.as_deref(), true);
                    return Err(if waits { "busy" } else { "forbidden" }.into());
                }
            }
            let store = self.work.store.as_ref().ok_or("busy")?;
            return Ok(ResultBody::Message {
                message: store.message_receipt(&old).map_err(
                    crate::runtime::store_busy::store_busy("message receipt"),
                )?,
            });
        }
        let hw::Request::Publish { message, .. } = req else {
            return Err("forbidden".into());
        };
        let now = host_now().wall_ms;
        if message.created_at > now.saturating_add(60_000) || message.expires_at <= now {
            return Err("invalid_request".into());
        }
        let digest = message.digest();
        let mut tasks = Vec::new();
        let mut recipients = Vec::new();
        for r in message.recipients.iter().filter(|r| &r.host == req.host()) {
            let delivery = if !self.message_scope(r, a, cx.sessions, None, false) {
                Delivery::Refused {
                    code: "forbidden".into(),
                }
            } else if let Destination::Agent {
                route_id,
                route_revision,
                ..
            } = &r.destination
            {
                let route = self.work.config.route(route_id).ok_or("forbidden")?;
                let profile = self
                    .work
                    .config
                    .profile(&route.profile_id)
                    .ok_or("forbidden")?;
                let task = message.task(r).ok_or("invalid_request")?;
                let mut record = WorkRecord {
                    delegated: None,
                    deadline_passed: false,
                    cancel_id: None,
                    list_stop: None,
                    rollback_of: None,
                    attachment_owner: attachment_owner(a),
                    principal: a.name(),
                    control_gen: self.host.control_gen(&a.name()),
                    authorization_expires_at: a.remote().and_then(|a| a.expires_at),
                    message: Some(MessageFrame {
                        message_id: message.message_id.clone(),
                        mark: message.mark.clone(),
                    }),
                    route_id: route_id.clone(),
                    route_revision: *route_revision,
                    profile_id: profile.id.clone(),
                    profile_revision: profile.revision,
                    // Its session's workspace's project (`""`: none, or
                    // unknown and the session matches no route yet).
                    project: self.session_task_project(&task.target.session_id),
                    digest: hw::digest(
                        &serde_json::to_vec(&(&digest, &r.recipient_id))
                            .map_err(|_| "invalid_request")?,
                    ),
                    task,
                    status: WorkStatus {
                        task_id: r.recipient_id.clone(),
                        receipt_id: uuid::Uuid::new_v4().to_string(),
                        state: WorkState::Queued,
                        detail: "waiting for a ready agent".into(),
                        result: None,
                        resolved: None,
                    },
                    turn_id: None,
                    user_message_id: None,
                };
                if self.work_allowed(&record, a, cx.sessions) {
                    let delivery = Delivery::Work {
                        work: (&record.status).into(),
                    };
                    // A delegated sender's task (Decision 13), mark tasks
                    // included: its admission record, stored with it in the
                    // message's transaction (`accept_message`), so it joins
                    // its sender's order.
                    record.delegated = self.admission(
                        a,
                        route_id,
                        *route_revision,
                        &record.task.target.session_id,
                    )?;
                    tasks.push(record);
                    delivery
                } else {
                    Delivery::Refused {
                        code: "forbidden".into(),
                    }
                }
            } else {
                Delivery::Stored {}
            };
            recipients.push(RecipientReceipt {
                recipient_id: r.recipient_id.clone(),
                delivery,
            });
        }
        // Too many unresolved outcomes (design I.4.6): a message that would
        // make a new task is refused whole, nothing recorded; one with none
        // (notices only) never is.
        if !tasks.is_empty() {
            self.unresolved_capacity(a)?;
        }
        let record = MessageRecord {
            sender_key: a.key_json(),
            message: message.clone(),
            receipt: MessageReceipt {
                message_id: message.message_id.clone(),
                digest,
                sender: a.name(),
                recipients,
            },
        };
        store
            .accept_message(&record, &tasks)
            .map_err(crate::runtime::store_busy::store_busy(
                "store accept message",
            ))?;
        // Its delegated tasks' launch projects, kept hashed (T20c).
        for task in &tasks {
            self.keep_task_project(task);
        }
        Ok(ResultBody::Message {
            message: record.receipt,
        })
    }

    /// While local collaboration is paused (`collab_paused`) queued and
    /// blocked local tasks wait with the reason as their detail. They keep
    /// their place and their return grants, and nothing is fenced: they go on
    /// as soon as the pause is over (spec section 9). Remote tasks are not
    /// touched (their senders' authority is rechecked as before). Run on the
    /// scheduling pass's cadence, as `work_pass` calls it.
    fn pause_local_tasks(&mut self) {
        if self.work.error || !self.local_authorized() {
            return;
        }
        let Some(detail) = self.local_pause_detail() else {
            return;
        };
        let Some(store) = self.work.store.as_ref() else {
            return;
        };
        let saved = store.active_tasks().and_then(|tasks| {
            for mut r in tasks {
                if r.principal == "local"
                    && matches!(r.status.state, WorkState::Queued | WorkState::Blocked)
                    && r.status.detail != detail
                {
                    r.status.detail = detail.clone();
                    store.save_work(&r)?;
                }
            }
            Ok(())
        });
        if saved.is_err() {
            self.work_fail();
        }
    }

    /// `paused: <reason>` for a local task while `runtime.toml` or a failed
    /// receipt database pauses local collaboration; one line, bounded.
    fn local_pause_detail(&self) -> Option<String> {
        let paused = self.collab_paused();
        if paused.is_empty() {
            return None;
        }
        let reason = paused
            .join("; ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let detail = format!("paused: {reason}");
        Some(match detail.char_indices().nth(MAX_PAUSE_DETAIL) {
            Some((end, _)) => format!("{}…", &detail[..end]),
            None => detail,
        })
    }

    /// About once a minute, after a scheduling pass: the payloads of
    /// host-work records settled a day past their deadline go, remote and
    /// local alike (`Store::drop_payloads`; every record stays, one
    /// runtime.log line says how many), a delegated task's reply, kept 30
    /// days after its task settled, then goes (`Store::drop_kept_replies`;
    /// over the kept replies' budget the oldest go early, and one
    /// runtime.log line says how many), and collaboration counters whose
    /// windows passed.
    fn work_cleanup(&mut self) -> anyhow::Result<()> {
        if Instant::now() < self.work.cleanup {
            return Ok(());
        }
        self.work.cleanup = Instant::now() + CLEANUP_EVERY;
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
                count(dropped.messages, "message"),
                count(dropped.uploads, "upload")
            );
        }
        let kept = store.drop_kept_replies(now, KEPT_REPLY_BUDGET)?;
        if kept.early > 0 {
            eprintln!("atem runtime: host work: {}", kept_early_line(kept.early));
        }
        crate::runtime::collab::prune_counters(&store.db, now)
    }

    /// One scheduling pass. It runs only while hosting runs, so no pause
    /// applies here (`pause_local_tasks` marks local tasks during one).
    fn schedule_work(&mut self, cx: &mut Cx) -> anyhow::Result<()> {
        let now = host_now().wall_ms;
        #[cfg(debug_assertions)]
        {
            self.work.passes += 1;
        }
        // `D`, read once a pass (each read is a full OS reading).
        let now_d = self.take_reading();
        self.refresh_start_view();
        // What became of the interrupt intents' writes, before any receipt
        // is reconciled below (design I.4.4's detail; Task 26 review M1).
        self.take_interrupt_reports()?;
        // Awaiting a result, or of unknown outcome: past the deadline,
        // expired (a delegated sender's of unknown outcome stays so,
        // unresolved, and only stops holding its session: design I.4.6),
        // and past the sender's authorization, failed (their due times,
        // through an index); under a sender's authority, a route or a
        // profile approval that is gone, failed (every one of them read, but
        // only when what that depends on changed: `work_inputs`). Either
        // frees an unknown outcome's session queue.
        let store = self.work.store.as_ref().unwrap();
        store.settle_due(now, now_d)?;
        if self.work.recheck_tasks {
            let mut named = HashSet::new();
            store.settle_lost(now, |accepted| {
                let lost = self.work_lost(accepted, now);
                if lost.is_none() {
                    named.insert(accepted.principal.clone());
                }
                lost
            })?;
            self.work.named = named;
            self.work.recheck_tasks = false;
        }
        let mut tasks = self.work.store.as_ref().unwrap().active_tasks()?;
        // FIFO per session, with one exception (owner decision 2026-12-15,
        // for Astation's agreement): a rollback task runs next on its
        // session, after the turn it follows and ahead of the tasks
        // queued there. A stable sort: the tasks in flight first (their
        // sessions held before anything waiting is looked at), then the
        // waiting rollback tasks, then the rest, each in rowid order.
        tasks.sort_by_key(dispatch_rank);
        self.work
            .named
            .extend(tasks.iter().map(|r| r.principal.clone()));
        // And while a launch waits for the workspace it creates (its
        // generation is compared at its hand-off).
        let creating = self.create_principals();
        self.work.named.extend(creating);
        // And while a launch is bound to its sign-in (its generation is
        // compared until it is handed on).
        let signing_in = self.sign_in_principals();
        self.work.named.extend(signing_in);
        // Their control states stay known while a task names them.
        self.host.keep_principals(self.work.named.clone());
        // A task of unknown outcome holds its session's queue.
        let mut occupied = HashSet::new();
        for session in tasks
            .iter()
            .map(|r| r.task.target.session_id.as_str())
            .collect::<HashSet<_>>()
        {
            if self
                .work
                .store
                .as_ref()
                .unwrap()
                .holds_unknown_outcome(session)?
            {
                occupied.insert(session.to_string());
            }
        }
        let mut waits = delegated_dispatch::Waits::default();
        for mut r in tasks {
            if r.status.state.terminal() && r.status.state != WorkState::OutcomeUnknown {
                continue;
            }
            // A delegated sender's task (design I.4) runs under the
            // `host-work` principal after the start check, on the delegated
            // clock, never on the sender's channel and never under v1's
            // rules: nothing below this applies to it.
            if r.delegated.is_some() {
                self.schedule_delegated(&mut r, &mut occupied, &mut waits, now_d, cx)?;
                continue;
            }
            if matches!(
                r.status.state,
                WorkState::Submitting | WorkState::Submitted | WorkState::OutcomeUnknown
            ) {
                let before = (
                    r.status.clone(),
                    r.turn_id.clone(),
                    r.user_message_id.clone(),
                );
                // The turn its prompt became, stored once known: a reply is
                // bound to it, after a restart too (spec section 10); a
                // task's answer is read from it (designs/task-results.md
                // §1.3), and its user message is where its turn is marked
                // again (§3.2).
                if r.turn_id.is_none() {
                    r.turn_id = self.collab_task_turn(&r, cx.sessions);
                }
                if r.user_message_id.is_none() {
                    r.user_message_id = self.collab_task_user_message(&r, cx.sessions);
                }
                let receipt = self.task_receipt(&r);
                // A turn that ended (or an outcome no longer known) under a
                // sender's authority, a route or a profile approval that is
                // gone: the task fails, whatever its turn's answer or its
                // explicit reply (a task completes at its turn's end, or by
                // its reply after an unknown outcome). A turn that runs is
                // left to its end, never interrupted.
                let turn_ended = receipt
                    .as_ref()
                    .is_some_and(|rc| rc.state == wire::ReceiptState::Completed);
                let ended = self.reconcile_receipt(&mut r, receipt, Some(&*cx.sessions))?;
                let task_ended =
                    r.is_task() && (turn_ended || r.status.state == WorkState::Completed);
                if (task_ended
                    || matches!(
                        r.status.state,
                        WorkState::AwaitingResult | WorkState::OutcomeUnknown
                    ))
                    && let Some(lost) = self.work_lost(&r.accepted(), now)
                {
                    // Nothing of it goes on: its answer isn't kept.
                    drop(ended);
                    self.work_fail_lost(&mut r, lost)?;
                    continue;
                }
                self.save_turn_end(&r, ended, &before)?;
                self.note_task_turn(&r, cx);
                if matches!(
                    r.status.state,
                    WorkState::Submitting | WorkState::Submitted | WorkState::OutcomeUnknown
                ) {
                    occupied.insert(r.task.target.session_id.clone());
                }
                continue;
            }
            if r.status.state == WorkState::AwaitingResult {
                continue;
            }
            if now >= r.task.expires_at {
                r.status.state = WorkState::Expired;
                r.status.detail = "expired before submission".into();
                self.work.store.as_ref().unwrap().save_work(&r)?;
                continue;
            }
            // A task can never be dispatched under a sender's authority that
            // is gone, nor under a route or profile approval that changed:
            // it fails at once, before it takes its session's place, rather
            // than hold the session's queue until it expires.
            if let Some(lost) = self.work_lost(&r.accepted(), now) {
                self.work_fail_lost(&mut r, lost)?;
                continue;
            }
            // Another host's reply left queued with host senders off (a
            // debug runtime started again without the hook): it waits,
            // holding no session, until the hook is back or its deadline
            // (review N5), as a delegated task does with the hook off.
            if !self.remote_delivery_allowed(&r) {
                let detail = delegated_send_pass::SENDERS_OFF;
                if r.status.state != WorkState::Blocked || r.status.detail != detail {
                    r.status.state = WorkState::Blocked;
                    r.status.detail = detail.into();
                    self.work.store.as_ref().unwrap().save_work(&r)?;
                }
                continue;
            }
            if self.collab_wait_for_launch(&mut r)? {
                continue;
            }
            let local = (r.principal == "local" && !self.local_attachment().is_empty())
                .then(|| self.local_attachment().to_string());
            let attachment = local
                .into_iter()
                .chain(
                    self.r9
                        .attachments()
                        .into_iter()
                        .map(|(attachment, _)| attachment),
                )
                .find(|att| {
                    self.work_authority(att).is_some_and(|a| {
                        a.name() == r.principal && self.work_allowed(&r, &a, cx.sessions)
                    })
                });
            let first = occupied.insert(r.task.target.session_id.clone());
            let reason = if !first {
                Some("waiting for an earlier task on this session")
            } else {
                match attachment.as_ref() {
                    None => Some("waiting for the sender's authorized channel and current route"),
                    Some(_) => {
                        let session = SessionId::parse(&r.task.target.session_id)
                            .and_then(|sid| cx.sessions.get(&sid));
                        match session {
                            None => Some("target session unavailable"),
                            Some(s)
                                if !s.is_live()
                                    || !s.chat_v1
                                    || s.chat.status().state != ChatState::Ready =>
                            {
                                Some("agent is busy, unavailable or readiness is unknown")
                            }
                            Some(s) if s.chat.has_unsent_input(s.draft_count()) => {
                                Some("terminal has unsent input")
                            }
                            Some(s)
                                if super::prompt_block(s).is_some()
                                    || self
                                        .host
                                        .prompt_block(&r.task.target.session_id)
                                        .is_some() =>
                            {
                                Some(QUESTION_WAIT)
                            }
                            Some(_)
                                if self.host.lease_holder(&r.task.target.session_id).is_some() =>
                            {
                                Some("waiting for controller to release the lease")
                            }
                            Some(_)
                                if self
                                    .approvals
                                    .values()
                                    .any(|p| p.sid == r.task.target.session_id) =>
                            {
                                Some("waiting for approval resolution")
                            }
                            _ => None,
                        }
                    }
                }
            };
            if let Some(reason) = reason {
                if r.status.state != WorkState::Blocked || r.status.detail != reason {
                    r.status.state = WorkState::Blocked;
                    r.status.detail = reason.into();
                    self.work.store.as_ref().unwrap().save_work(&r)?;
                }
                continue;
            }
            let attachment = attachment.unwrap();
            let paths = self
                .work
                .store
                .as_ref()
                .unwrap()
                .attachment_paths(&r.attachment_owner, &r.task.attachments);
            let Ok(paths) = paths else {
                let detail = "waiting for verified screenshot attachments";
                if r.status.state != WorkState::Blocked || r.status.detail != detail {
                    r.status.state = WorkState::Blocked;
                    r.status.detail = detail.into();
                    self.work.store.as_ref().unwrap().save_work(&r)?;
                }
                continue;
            };
            let (prompt, tag) = match self.render_task_prompt(&r, &paths)? {
                Ok(rendered) => rendered,
                Err(detail) => {
                    r.status.state = WorkState::Failed;
                    r.status.detail = detail;
                    self.work.store.as_ref().unwrap().save_work(&r)?;
                    continue;
                }
            };
            let Some((binding, _)) = self.host.binding_for_work(&attachment, &r.task.target) else {
                continue;
            };
            let sid = r.task.target.session_id.clone();
            if let Err((detail, error)) = self.record_prompt_pause(&sid, &r.status.receipt_id, &tag)
            {
                if r.status.state != WorkState::Blocked || r.status.detail != detail {
                    eprintln!("atem runtime: {sid}: {detail}: {error}");
                    r.status.state = WorkState::Blocked;
                    r.status.detail = detail.into();
                    self.work.store.as_ref().unwrap().save_work(&r)?;
                }
                continue;
            }
            // The v1 submit, on the sender's own channel: never a delegated
            // task's (they `continue` above, `schedule_delegated`).
            debug_assert!(r.delegated.is_none(), "a delegated task on the v1 path");
            if r.delegated.is_some() {
                continue;
            }
            let message = json!({"type":"session", "data": {"v":1,"op":"submit", "id":uuid::Uuid::new_v4().to_string(),
                "binding":binding, "request_id":r.status.receipt_id, "kind":"prompt", "payload":{"text":prompt}, "acquire":true}});
            r.status.state = WorkState::Submitting;
            r.status.detail = "dispatch intent persisted".into();
            self.work.store.as_ref().unwrap().save_work(&r)?;
            let effects = self.host.receive(
                &attachment,
                message.to_string().as_bytes(),
                self.clock.now(),
            );
            self.exec(effects, cx);
            // Its turn is a task's: no force send goes into it, and its user
            // message carries the task's mark (designs/task-results.md §3.2).
            self.host.mark_task(&r.status.receipt_id);
            self.note_task_prompt(&r.status.receipt_id, &r);
            // No receipt after a persisted intent remains uncertain, never replayed.
            r.status.state = if self.host.receipt(&r.status.receipt_id).is_some() {
                WorkState::Submitted
            } else {
                // Not admitted, so never pasted: nothing to hold.
                self.drop_prompt_pause(&sid, &r.status.receipt_id);
                WorkState::OutcomeUnknown
            };
            self.work.store.as_ref().unwrap().save_work(&r)?;
        }
        // The interrupt intents (design I.5.7), after every task's record
        // was settled above: what they change, they read fresh.
        self.carry_out_intents(cx)?;
        Ok(())
    }

    /// `r`'s prompt, rendered now from the records with a tag drawn for this
    /// attempt (delegated host-work design III.2): Atem's lines name the
    /// sender, route and message (a local task's and a delivered reply's
    /// come from the outbox and the reply); the stored prompt is only the
    /// sender's text or reply. `Err(detail)` when it can't be (the task
    /// fails with it): checked at enqueue with the longest lines any frame
    /// gets, a record an earlier build accepted is checked here.
    fn render_task_prompt(
        &self,
        r: &WorkRecord,
        paths: &[PathBuf],
    ) -> anyhow::Result<Result<(String, framing::Tag), String>> {
        let frame = self.collab_frame(r)?;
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
        let paths: Option<Vec<String>> = paths
            .iter()
            .map(|p| p.to_str().map(str::to_string))
            .collect();
        let prompt: Result<String, String> = match (&paths, rollback) {
            (None, _) => Err("a screenshot path is not UTF-8".into()),
            // Atem's instruction, then the request as data (owner decision
            // 2026-12-15): its own first line names the rollback task, its
            // requester and route, as any task's.
            (Some(_), Some((of, request))) => framing::rollback_prompt(
                framing::Header::Task {
                    task_id: &r.task.task_id,
                    workflow_id: &r.task.workflow_id,
                    sender: &r.principal,
                    session: None,
                    route_id: &r.route_id,
                    message_id: None,
                },
                of,
                &request,
            )
            .and_then(|p| p.render(&tag))
            .map_err(|e| format!("the prompt could not be rendered: {e}")),
            (Some(paths), None) => {
                let screenshots: Vec<framing::Screenshot> = r
                    .task
                    .attachments
                    .iter()
                    .zip(paths)
                    .map(|(attachment, path)| framing::Screenshot { attachment, path })
                    .collect();
                crate::runtime::collab::task_prompt(r, frame.as_ref(), &screenshots)
                    .prompt()
                    .and_then(|p| p.render(&tag))
                    .map_err(|e| format!("the prompt could not be rendered: {e}"))
            }
        };
        Ok(prompt.and_then(|prompt| {
            if prompt.len() > wire::MAX_PROMPT_BYTES {
                Err(if r.task.attachments.is_empty() {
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
        }))
    }

    /// The tag and the terminal pause of the prompt `receipt_id` on `sid`,
    /// kept durably before the prompt can reach the agent: chat-v1 hides the
    /// tag from attachments without `control`, and the session's terminal
    /// frames are held from them until the prompt's turn ends, after a
    /// restart too (`prompt_tags`). A failed write records nothing (the task
    /// waits with the detail, the error logged once by the caller), so an
    /// attempt that can't be made leaves no tag or pause behind; the next one
    /// draws a fresh tag.
    fn record_prompt_pause(
        &mut self,
        sid: &str,
        receipt_id: &str,
        tag: &framing::Tag,
    ) -> Result<(), (&'static str, std::io::Error)> {
        let state = self.dir.parent().unwrap_or(&self.dir).to_path_buf();
        self.load_pauses(&state, sid);
        // The pause is bounded by the host (a day from now on both clocks),
        // never by the task's deadline: a v1 turn isn't interrupted at it,
        // and the sender chooses it.
        let held = self.view_pauses.get(sid).cloned().unwrap_or_default();
        let mut pauses = held.clone();
        pauses.push(crate::runtime::prompt_tags::Pause::new(
            receipt_id,
            tag,
            &host_now(),
        ));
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

    /// The receipt of `r`'s prompt: for a delegated task its current
    /// attempt's, as host-work's request for that task only
    /// (`attempt_receipt`); else the one under its `receipt_id`.
    pub(super) fn task_receipt(&self, r: &WorkRecord) -> Option<wire::Receipt> {
        if r.delegated.is_some() {
            self.host
                .attempt_receipt(&r.status.receipt_id, &r.task.task_id)
        } else {
            self.host.receipt(&r.status.receipt_id)
        }
    }

    /// `r` follows its prompt's receipt. A task whose turn ended done is
    /// left in the capture wait (designs/task-results.md §1.3): its answer
    /// is read where the sessions are at hand ([`Self::reconcile_at`]).
    fn reconcile_work(&self, r: &mut WorkRecord) -> anyhow::Result<()> {
        let ended = self.reconcile_at(r, None)?;
        debug_assert!(ended.is_none(), "no answer is read without the sessions");
        Ok(())
    }

    /// `r` follows its prompt's receipt; with `sessions`, a task whose turn
    /// ended reads its answer from its session's history
    /// (designs/task-results.md §1.4): `Some` when it completed so, the
    /// record to be written with its answer by [`Self::save_turn_end`].
    fn reconcile_at(
        &self,
        r: &mut WorkRecord,
        sessions: Option<&BTreeMap<SessionId, BrokerSession>>,
    ) -> anyhow::Result<Option<TurnEnd>> {
        let receipt = self.task_receipt(r);
        self.reconcile_receipt(r, receipt, sessions)
    }

    /// [`Self::reconcile_at`] with `r`'s prompt's receipt as the caller
    /// read it ([`Self::task_receipt`]).
    fn reconcile_receipt(
        &self,
        r: &mut WorkRecord,
        receipt: Option<wire::Receipt>,
        sessions: Option<&BTreeMap<SessionId, BrokerSession>>,
    ) -> anyhow::Result<Option<TurnEnd>> {
        use crate::session_protocol::wire::ReceiptState;
        let Some(receipt) = receipt else {
            // Submitted, and its receipt gone (evicted or lost): what became
            // of it can't be known any more. A delegated task says so with
            // §11.6's reason, the one its alert names (no turn state proves
            // its turn ran); a v1 task with v1's text.
            if r.status.state == WorkState::Submitted {
                r.status.state = WorkState::OutcomeUnknown;
                r.status.detail = if r.delegated.is_some() {
                    details::OUTCOME_NOT_ESTABLISHED
                } else {
                    RECEIPT_GONE
                }
                .into();
            }
            return Ok(None);
        };
        r.status.state = match receipt.state {
            ReceiptState::Accepted | ReceiptState::Executing => WorkState::Submitted,
            ReceiptState::Completed => WorkState::AwaitingResult,
            ReceiptState::Rejected => WorkState::Failed,
            ReceiptState::OutcomeUnknown => WorkState::OutcomeUnknown,
        };
        // A task completes at its turn's end (designs/task-results.md
        // §1.4); a message's task and the runtime's own wait for an
        // explicit result.
        if r.is_task() && receipt.state == ReceiptState::Completed {
            return self.task_turn_end(r, &receipt, sessions);
        }
        if receipt.state == ReceiptState::Completed
            && let Ok(Some((_, result))) = self.collab_result_delivery(r)
        {
            r.status.state = WorkState::Completed;
            r.status.result = Some(result.snapshot());
            r.status.detail = "explicit result delivered to the originating agent".into();
            return Ok(None);
        }
        // Another host's reply delivered (design II.4.4): the same.
        if receipt.state == ReceiptState::Completed
            && let Some(store) = self.work.store.as_ref()
            && let Ok(Some((task_id, host_id, reply))) =
                crate::runtime::delegated::results_back::delivery_of(&store.db, &r.task.task_id)
        {
            r.status.state = WorkState::Completed;
            r.status.result = Some(crate::runtime::delegated::results_back::snapshot(
                &task_id, &host_id, &reply,
            ));
            r.status.detail = "explicit result delivered to the originating agent".into();
            return Ok(None);
        }
        // A rejected receipt says why (`control revoked`, `host trust
        // changed`, `session closed`, …).
        if let (ReceiptState::Rejected, Some(detail)) = (receipt.state, &receipt.detail) {
            r.status.detail = detail.clone();
            return Ok(None);
        }
        // A delegated task of unknown outcome says why, as its receipt does
        // (§11.6's `agent exited`, `outcome could not be established`,
        // `write interrupted`; session-v1 R9.14 item 6): the reason the
        // owner's alert names (`host.alerts`). Past its deadline it says
        // that instead (design I.4.6).
        if let (true, ReceiptState::OutcomeUnknown, Some(reason)) = (
            r.delegated.is_some(),
            receipt.state,
            details::UNKNOWN_OUTCOME_REASONS
                .into_iter()
                .find(|reason| receipt.detail.as_deref() == Some(*reason)),
        ) {
            r.status.detail = if r.deadline_passed {
                details::DEADLINE_PASSED_OUTCOME_UNKNOWN
            } else {
                reason
            }
            .into();
            if let Some(reply) = self.collab_reply_of(&r.task.task_id) {
                collab_bridge::apply_reply(r, &reply);
            }
            self.collab_early_end(r)?;
            return Ok(None);
        }
        let interrupted = turn_interrupted(&receipt);
        r.status.detail = if r.status.state == WorkState::Submitted && r.turn_id.is_some() {
            collab_bridge::IN_TURN
        } else if interrupted && self.interrupted_at_deadline(r, &receipt)? {
            // Design I.4.4: the deadline's intent interrupted it.
            details::INTERRUPTED_AT_DEADLINE
        } else if interrupted {
            TURN_INTERRUPTED
        } else if r.is_task() {
            // A task needs no explicit result (its turn's end completes it):
            // its turn not yet known, or its outcome no longer known.
            "agent submission receipt reconciled"
        } else {
            "agent submission receipt reconciled; task completion requires an explicit result"
        }
        .into();
        if let Some(reply) = self.collab_reply_of(&r.task.task_id) {
            collab_bridge::apply_reply(r, &reply);
        }
        self.collab_early_end(r)?;
        Ok(None)
    }

    /// A task's turn ended, its prompt's receipt `completed`
    /// (designs/task-results.md §1.4): interrupted, it fails `turn
    /// interrupted`, or expires `interrupted at deadline` when the
    /// deadline's interrupt ended it; done, its explicit reply is its
    /// result once submitted (`awaiting_result` while its context
    /// publishes), else its turn's final answer, read from `sessions`
    /// (§1.3), replacing a reply refused for good. The capture waits
    /// (`submitted`, `turn ended; reading its answer`) without the
    /// sessions or while its session's history settles. Whatever its
    /// explicit reply, an interrupted turn fails: the reply stays readable.
    fn task_turn_end(
        &self,
        r: &mut WorkRecord,
        receipt: &wire::Receipt,
        sessions: Option<&BTreeMap<SessionId, BrokerSession>>,
    ) -> anyhow::Result<Option<TurnEnd>> {
        use crate::chat::history::{Answer, turn_answer};
        use crate::runtime::collab::results::{Binding, Reply, ReplyState, ResultRow};
        r.status.result = None;
        if turn_interrupted(receipt) {
            (r.status.state, r.status.detail) = if self.interrupted_at_deadline(r, receipt)? {
                (WorkState::Expired, turn_end::INTERRUPTED_AT_DEADLINE.into())
            } else {
                (WorkState::Failed, turn_end::TURN_INTERRUPTED.into())
            };
            return Ok(None);
        }
        let store = self.work.store.as_ref().unwrap();
        let explicit = crate::runtime::collab::results::load(&store.db, &r.task.task_id)?;
        match &explicit {
            Some(row) if row.state == ReplyState::Submitted => {
                r.status.state = WorkState::Completed;
                r.status.result = Some(hw::ContextSnapshot::naming_reply(
                    &r.task.task_id,
                    Some(&row.digest),
                ));
                r.status.detail = turn_end::REPLY_IS_THE_RESULT.into();
                return Ok(None);
            }
            Some(row) if row.state == ReplyState::Publishing => {
                r.status.state = WorkState::AwaitingResult;
                r.status.detail = row.task_detail();
                return Ok(None);
            }
            // Refused for good, or none: the turn's final answer.
            _ => {}
        }
        let session = sessions.map(|sessions| {
            SessionId::parse(&r.task.target.session_id)
                .and_then(|sid| sessions.get(&sid))
                .filter(|s| s.process_gen == r.task.target.process_gen)
        });
        // Its deadline bounds the wait (on `D` for a delegated task): past
        // it, a history still settling isn't read, and the answer couldn't
        // be (a worker that never answers holds neither the task nor its
        // session's queue).
        let settled = |s: &BrokerSession| {
            !s.history_settling() || self.reply_past_deadline(r, host_now().wall_ms, &mut None)
        };
        let session = match session {
            // Read where the sessions are, once its history settled.
            None => None,
            Some(Some(s)) if !settled(s) => None,
            Some(session) => Some(session),
        };
        let Some(session) = session else {
            r.status.state = WorkState::Submitted;
            r.status.detail = turn_end::READING_ITS_ANSWER.into();
            return Ok(None);
        };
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
        let refused = explicit.filter(|row| row.state == ReplyState::Refused);
        r.status.state = WorkState::Completed;
        let (reply, detail) = match answer {
            Answer::Text { text, cut } => {
                let binding = Binding {
                    task_id: r.task.task_id.clone(),
                    session_id: r.task.target.session_id.clone(),
                    process_gen: r.task.target.process_gen.clone(),
                    turn_id: turn_id.unwrap_or_default(),
                };
                let row = ResultRow::new(Reply::answer(binding, text), host_now().wall_ms);
                // The cut is the text a client matches; the refusal is shown.
                let detail = match (cut, &refused) {
                    (true, _) => turn_end::ANSWER_CUT.into(),
                    (false, Some(refused)) => turn_end::answer_replacing(&refused.detail),
                    (false, None) => turn_end::ANSWER_IS_THE_REPLY.into(),
                };
                (Some(row), detail)
            }
            Answer::None => (None, turn_end::WITHOUT_AN_ANSWER.into()),
            Answer::Unreadable => (None, turn_end::ANSWER_UNREADABLE.into()),
        };
        r.status.result = Some(hw::ContextSnapshot::naming_reply(
            &r.task.task_id,
            reply.as_ref().map(|row| row.digest.as_str()),
        ));
        r.status.detail = detail;
        if r.turn_id.is_none() {
            r.turn_id = reply.as_ref().map(|row| row.reply.binding.turn_id.clone());
        }
        Ok(Some(TurnEnd { reply }))
    }

    /// Writes `r` as reconciled: with the answer its turn's end read
    /// (`ended`), both in one transaction (`Store::complete_task`, a
    /// refused reply replaced or, with no answer, gone); else when it
    /// changed from `before` (its status and turn).
    fn save_turn_end(
        &self,
        r: &WorkRecord,
        ended: Option<TurnEnd>,
        before: &(WorkStatus, Option<String>, Option<String>),
    ) -> anyhow::Result<()> {
        let store = self.work.store.as_ref().unwrap();
        match ended {
            Some(ended) => store.complete_task(r, ended.reply.as_ref()),
            None if (&r.status, &r.turn_id, &r.user_message_id)
                != (&before.0, &before.1, &before.2) =>
            {
                store.save_work(r)
            }
            None => Ok(()),
        }
    }

    /// A delegated task's turn, ended interrupted (`receipt`), was the
    /// deadline's (design I.4.4): its attempt's deadline intent delivered
    /// the interrupt to that turn (`delivered_turn`, the receipt's own turn
    /// when it names one). A turn interrupted otherwise (at the terminal,
    /// by a controller) is v1's `turn interrupted` (Task 26 review M1).
    fn interrupted_at_deadline(
        &self,
        r: &WorkRecord,
        receipt: &wire::Receipt,
    ) -> anyhow::Result<bool> {
        if r.delegated.is_none() {
            return Ok(false);
        }
        let delivered = self.work.store.as_ref().unwrap().delivered_turn(
            &r.task.task_id,
            &r.status.receipt_id,
            &crate::runtime::delegated::intents::IntentReason::Deadline,
        )?;
        Ok(delivered.is_some_and(|turn| {
            receipt
                .result
                .as_ref()
                .is_none_or(|result| result.turn_id == turn)
        }))
    }

    /// The task's prompt turn ended interrupted (its receipt's journaled
    /// outcome).
    pub(super) fn work_interrupted(&self, r: &WorkRecord) -> bool {
        self.task_receipt(r)
            .is_some_and(|receipt| turn_interrupted(&receipt))
    }

    /// Why a task accepted under `a` can no longer go on at wall time
    /// `now`, if it can't: its sender's authorization expired, its
    /// principal's control generation moved on (a fence), or its route or
    /// profile approval changed (`work_route_changed`). The host keeps the
    /// control state of every principal a task names
    /// (`SessionHost::keep_principals`), so forgetting one is no change. A
    /// halted session journal is a pause of `local`, no change of its
    /// authority (`local_halted`): its tasks wait for the restart. Never a
    /// delegated task's: design I.3.3's events reach those through the
    /// start check's conditions (`delegated_dispatch`), and their awaiting
    /// and unknown tasks are kept (`Store::settle_lost` reads v1 rows only).
    pub(super) fn work_lost(&self, a: &Accepted, now: u64) -> Option<&'static str> {
        if a.authorization_expires_at.is_some_and(|at| now >= at) {
            return Some(AUTHORIZATION_EXPIRED);
        }
        if (a.principal != "local" || !self.local_halted())
            && self.host.control_gen(&a.principal) != a.control_gen
        {
            return Some(AUTHORITY_CHANGED);
        }
        self.work_route_changed(a)
            .then_some(collab_bridge::ROUTE_CHANGED)
    }

    /// The session journal halted while the device list stays usable (not
    /// faulted, frozen or held): `local` is fenced in memory only, until the
    /// restart brings back its durable control state. Nothing local
    /// dispatches meanwhile (`local_healthy`).
    fn local_halted(&self) -> bool {
        self.host.journal_halted()
            && self.membership_error.is_none()
            && self
                .membership
                .as_ref()
                .is_none_or(|m| !m.is_frozen() && m.faulted().is_none() && m.held().is_none())
    }

    /// `r` fails for the reason `work_lost` named, and its return grant ends
    /// with it: no delivery, no completion, no reply.
    fn work_fail_lost(&self, r: &mut WorkRecord, lost: &'static str) -> anyhow::Result<()> {
        let store = self.work.store.as_ref().unwrap();
        r.status.state = WorkState::Failed;
        r.status.detail = lost.into();
        r.status.result = None;
        let tx = store.db.unchecked_transaction()?;
        store.save_work(r)?;
        tx.execute(
            "UPDATE return_grants SET state='ended' WHERE task_id=?1 AND state IN ('open','consumed')",
            [&r.task.task_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The route or profile approval a task was accepted under is no
    /// longer the one in `runtime.toml`: the route is gone or has another
    /// revision or profile, no longer names the task's principal, or its
    /// profile has another revision or project.
    fn work_route_changed(&self, a: &Accepted) -> bool {
        self.work.config.route_changed(a)
    }
}

/// `project` (a task's or a launch's project) kept hashed under every kid
/// in use ([`task_project_key`](crate::runtime::project_scope::task_project_key),
/// ruling T20c), as the most recently used ([`KeptProjects::keep`]).
fn keep_project(projects: &mut ProjectScopes, kept: &mut KeptProjects, project: &str) {
    kept.keep(projects, project);
}

/// The most sessions `host_routes`' workspace form remembers it logged
/// (`session_unplaced`).
const MAX_UNPLACED_LOGGED: usize = 256;

/// The most projects kept hashed for work ([`KeptProjects`]).
const MAX_KEPT_PROJECTS: usize = 1024;
/// The most projects hashed for launches not (yet) accepted.
const MAX_PROBED_PROJECTS: usize = 64;
/// The most projects hashed for lists and browses (a scoped caller's view
/// of the workspaces and directories): a browse compares at most this many
/// subdirectories (`workspace_requests::MAX_SCOPED_SCAN`).
pub(super) const MAX_LISTED_PROJECTS: usize = 1024;

/// The projects hashed for a `projects` scope beside the sessions' own
/// (ruling T20c's keys, `task_project_key`), each most recently used last:
/// those of the work it may still compare (a scoped sender's tasks,
/// delegated tasks, accepted launches), at most [`MAX_KEPT_PROJECTS`], the
/// oldest beyond it forgotten (asked for again, it is hashed again: `busy`
/// meanwhile); the probes of launches not accepted (a scoped caller's
/// workspace, compared before anything is reserved), at most
/// [`MAX_PROBED_PROJECTS`], so a refused launch keeps nothing for good;
/// and those a scoped caller's `workspace_list` or `workspace_browse`
/// compared, at most [`MAX_LISTED_PROJECTS`]. A key is forgotten only once
/// no class holds it.
#[derive(Default)]
pub(super) struct KeptProjects {
    kept: VecDeque<String>,
    probes: VecDeque<String>,
    /// First in, first out (a list compares up to 1,024 a pass: no
    /// reordering).
    listed: VecDeque<String>,
    listed_keys: HashSet<String>,
    /// Keys no eviction of `listed` takes (a read still comparing them),
    /// so a read can't stay pending because its keys were forgotten for
    /// room: the lists' snapshots being compared, and the browse in hand.
    pinned_lists: Vec<Arc<HashSet<String>>>,
    pinned_browse: HashSet<String>,
}

impl KeptProjects {
    /// `project` kept for work (registered with `projects` if it isn't);
    /// `""`, a project that couldn't be read, never (it is in no `projects`
    /// scope: never hashed).
    fn keep(&mut self, projects: &mut ProjectScopes, project: &str) {
        if project.is_empty() {
            return;
        }
        let key = Self::register(projects, project);
        if self.listed_keys.remove(&key) {
            self.listed.retain(|k| *k != key);
        }
        self.probes.retain(|k| *k != key);
        self.kept.retain(|k| *k != key);
        self.kept.push_back(key);
        while self.kept.len() > MAX_KEPT_PROJECTS {
            if let Some(old) = self.kept.pop_front() {
                self.release(projects, &old);
            }
        }
    }

    /// `project` compared for a launch not accepted yet: hashed, unless kept
    /// for work already (`""` never).
    fn probe(&mut self, projects: &mut ProjectScopes, project: &str) {
        if project.is_empty() {
            return;
        }
        let key = Self::register(projects, project);
        if self.kept.contains(&key) {
            return;
        }
        self.probes.retain(|k| *k != key);
        self.probes.push_back(key);
        while self.probes.len() > MAX_PROBED_PROJECTS {
            if let Some(old) = self.probes.pop_front() {
                self.release(projects, &old);
            }
        }
    }

    /// `project` compared for a list or a browse: hashed (kept for work
    /// already, or listed already: as it is; `""` never).
    pub(super) fn listed(&mut self, projects: &mut ProjectScopes, project: &str) {
        if project.is_empty() {
            return;
        }
        let key = crate::runtime::project_scope::task_project_key(project);
        if self.listed_keys.contains(&key) {
            return;
        }
        let key = Self::register(projects, project);
        if self.kept.contains(&key) {
            return;
        }
        self.listed_keys.insert(key.clone());
        self.listed.push_back(key);
        // Over the bound only for what is pinned (at most what a list
        // snapshot and a browse hold).
        let mut passed = 0;
        while self.listed.len() > MAX_LISTED_PROJECTS && passed < self.listed.len() {
            let Some(old) = self.listed.pop_front() else {
                break;
            };
            if self.pinned(&old) {
                self.listed.push_back(old);
                passed += 1;
                continue;
            }
            passed = 0;
            self.listed_keys.remove(&old);
            self.release(projects, &old);
        }
    }

    /// Whether a read still compares `key`.
    fn pinned(&self, key: &str) -> bool {
        self.pinned_browse.contains(key) || self.pinned_lists.iter().any(|set| set.contains(key))
    }

    /// The list snapshots reads are comparing now (each pass): their keys
    /// stay hashed while any of them is.
    pub(super) fn pin_lists(&mut self, sets: Vec<Arc<HashSet<String>>>) {
        self.pinned_lists = sets;
    }

    /// The keys of the browse being compared: held until the next one.
    pub(super) fn pin_browse(&mut self, keys: HashSet<String>) {
        self.pinned_browse = keys;
    }

    /// `project`'s key, registered with `projects` if it isn't.
    fn register(projects: &mut ProjectScopes, project: &str) -> String {
        let key = crate::runtime::project_scope::task_project_key(project);
        if projects.key_of(&key).is_none() {
            projects.session(&key, Some(project.to_string()));
        }
        key
    }

    /// `key`, dropped from a class, forgotten once no class holds it.
    fn release(&self, projects: &mut ProjectScopes, key: &str) {
        let held = |class: &VecDeque<String>| class.iter().any(|k| k == key);
        if !held(&self.kept) && !held(&self.probes) && !held(&self.listed) {
            projects.forget(key);
        }
    }

    /// How many are kept, probed and listed (tests).
    #[cfg(test)]
    fn counts(&self) -> (usize, usize, usize) {
        (self.kept.len(), self.probes.len(), self.listed.len())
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
        "the replies kept for delegated tasks are over their {} MiB budget: dropped the text and context of {n} {} before {} 30 days, oldest first (records kept)",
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

fn attachment_owner(a: &Sender) -> String {
    a.owner()
}

/// Whether `a` is a remote sender scoped to `projects`.
fn projects_scoped(a: &Sender) -> bool {
    a.remote()
        .and_then(|a| a.scope.as_ref())
        .is_some_and(|scope| scope.projects.is_some())
}

/// [`routes_unlisted_reason`] for a `workspace_routes` result: the
/// ordinary routes' reason, else a session's workspace id.
fn workspace_routes_unlisted_reason(routes: &[hw::WorkspaceRouteInfo]) -> String {
    let ordinary: Vec<hw::RouteInfo> = routes
        .iter()
        .map(|route| hw::RouteInfo {
            id: route.id.clone(),
            revision: route.revision,
            profile_id: route.profile_id.clone(),
            label: route.label.clone(),
            sessions: route
                .sessions
                .iter()
                .map(|s| hw::RouteSession {
                    session_id: s.session_id.clone(),
                    process_gen: s.process_gen.clone(),
                })
                .collect(),
        })
        .collect();
    if hw::routes_result(ordinary.clone()).is_err() {
        return routes_unlisted_reason(&ordinary);
    }
    match routes.iter().find(|route| !route.valid()) {
        Some(route) => format!(
            "route `{}`: a session's workspace id is not one a reader takes",
            route.id
        ),
        None => "a session listed in two workspaces".into(),
    }
}

/// Why a `routes` result built from `routes` (as `host_routes` found them,
/// before sorting) is one a reader would refuse: the first route that
/// isn't, by its id and what of it, or the count.
fn routes_unlisted_reason(routes: &[hw::RouteInfo]) -> String {
    if routes.len() > hw::MAX_ROUTES {
        return format!(
            "{} routes listed, more than a result carries ({})",
            routes.len(),
            hw::MAX_ROUTES
        );
    }
    let invalid = routes.iter().find(|route| {
        let mut sorted = (*route).clone();
        sorted.sessions.sort();
        !sorted.valid()
    });
    match invalid {
        Some(route) => {
            let what = if !(1..=atem_client::canonical::MAX_SAFE_INTEGER).contains(&route.revision)
            {
                "its revision"
            } else if !hw::is_label(&route.label) {
                "its profile's label"
            } else if route.sessions.len() > hw::MAX_ROUTE_SESSIONS {
                "its count of sessions"
            } else {
                "an id, or a session's"
            };
            format!("route `{}`: {what} is not one a reader takes", route.id)
        }
        None => "a route listed twice".into(),
    }
}

/// Where `schedule_work` looks at a task among the active ones (a stable
/// sort; each group in rowid order): 0 in flight (`submitting`,
/// `submitted`), 1 a waiting rollback task (`work_interrupt` with
/// `rollback`: it runs next on its session, ahead of the tasks queued
/// there; owner decision 2026-12-15, for Astation's agreement), 2 every
/// other waiting task.
fn dispatch_rank(r: &WorkRecord) -> u8 {
    match r.status.state {
        WorkState::Submitting | WorkState::Submitted => 0,
        WorkState::Queued | WorkState::Blocked if r.rollback_of.is_some() => 1,
        _ => 2,
    }
}

/// Whether `route`'s consent admits `a` now, as `work_enqueue` checks it
/// (host-work-v1 §2, "Work"): the route's `principals` name it (a route
/// that lists none has the paired Astation's `member:<id>`, filled in when
/// `runtime.toml` loads), and it holds `notify` and `prompt`.
fn route_admits(route: &crate::runtime::host_work::Route, a: &Sender) -> bool {
    route.principals.contains(&a.name())
        && a.allows(Need::Op(Op::Notify))
        && a.allows(Need::Op(Op::Prompt))
}

/// Whether `direct`, the implied route (designs/task-results.md §2.3;
/// owner decision 2026-12-13, agreed with Astation, #120 7689758065),
/// admits `a`: its channel is a native member's (`ClientKind::Native`)
/// holding `control`, which brings `notify` and `prompt`. Services,
/// browser grants, `local` and host senders: never.
fn direct_admits(a: &Sender) -> bool {
    a.remote().is_some_and(|authority| {
        authority.client_kind == atem_client::principal::ClientKind::Native
            && authority.allows(Need::Control)
            && authority.allows(Need::Op(Op::Notify))
            && authority.allows(Need::Op(Op::Prompt))
    })
}

/// Whether a task's `route` admits `a` now: a configured route's consent
/// ([`route_admits`]), or `direct`'s ([`direct_admits`]).
fn task_route_admits(route: TaskRoute, a: &Sender) -> bool {
    match route {
        TaskRoute::Configured(route, _) => route_admits(route, a),
        TaskRoute::Direct => direct_admits(a),
    }
}

/// Whether `a`'s scope covers the session `session_id` on `host_id`: the
/// host, the session and the session's own launch project.
fn authority_session(
    a: &Sender,
    host_id: &str,
    session_id: &str,
    projects: &ProjectScopes,
) -> bool {
    a.in_scope(host_id, session_id, &|e| projects.matches(session_id, e))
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
        include!("delegated/alerts_tests.rs");
        include!("delegated/task_hints_tests.rs");
        include!("delegated/resolve_tests.rs");
        include!("delegated/owner_tests.rs");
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
        include!("delegated/owner_ops_tests.rs");
        include!("delegated/results_tests.rs");
        include!("delegated/remote_stops_tests.rs");
        include!("delegated/host_launch_tests.rs");
        // Results at the turn's end (designs/task-results.md §1.12), v1
        // and delegated, on the helpers above.
        include!("turn_results_tests.rs");
    }
    /// Unlock custody's plumbing (#234, the custody plan's row 7), beside
    /// the rig.
    mod custody_tests {
        use super::*;
        use atem_client::custody::CustodyObject;
        include!("custody/bridge_tests.rs");
    }
    /// Unlock custody's r9 carrier (#234, the custody plan's row 11),
    /// beside the rig.
    mod custody_unlock_tests {
        use super::*;
        include!("custody/unlock_bridge_tests.rs");
    }
    /// `host_routes` (`host.routes`), beside the rig.
    mod host_routes_tests {
        use super::*;
        include!("host_routes_tests.rs");
    }
    /// Sign-in modes and models (`host.agent_options`), beside the rig.
    mod agent_auth_tests {
        use super::*;
        include!("agent_auth_bridge_tests.rs");
    }
    /// Launches into workspaces, routes by workspace, listing, browsing and
    /// deleting workspaces, and their expiry, beside the rig.
    mod workspace_tests {
        use super::*;
        include!("workspace_bridge_tests.rs");
        include!("workspace_requests_tests.rs");
        include!("workspace_lifecycle_tests.rs");
    }
    use crate::runtime::adopt::SpawnRequest;
    use crate::runtime::broker::{InProcess, Launcher};
    use crate::runtime::protocol::LaunchEnv;
    use atem_client::session::messages::{Delivery, Destination, Message, Recipient};

    struct LocalRig {
        bridge: HostBridge,
        app: App,
        sessions: BTreeMap<SessionId, BrokerSession>,
        sid: SessionId,
        fake: PathBuf,
        /// The rig's root, its one workspace root (canonical): its session
        /// runs in `<root>/project`.
        root: PathBuf,
    }

    /// The rig's `runtime.toml` header: version 2, hosting on, the rig's
    /// root as its one workspace root.
    fn rig_toml_head(root: &Path) -> String {
        format!("version = 2\nenabled = true\n[workspaces]\nroots = [{root:?}]\n")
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
            model: None,
            models: Vec::new(),
            session_id,
            process_gen,
            provider: crate::session::Provider::Claude,
            args: vec![],
            cwd: cwd.into(),
            rows: 24,
            cols: 80,
            no_repo_config: workspace.as_ref().is_some_and(|w| w.no_repo_config),
            workspace: workspace
                .as_ref()
                .map(crate::runtime::adopt::SpawnWorkspace::of),
            cred_rows: Default::default(),
            credentials: false,
            profile_id: None,
        }
    }

    impl LocalRig {
        /// The rig's project directory (where its session runs) as a
        /// `host_launch` workspace: `{root, path}`, the rig's root and
        /// `project`.
        fn workspace(&self) -> atem_client::session::workspace::WorkspaceSpec {
            atem_client::session::workspace::WorkspaceSpec::Path(
                atem_client::session::workspace::RootPath {
                    root: self.root.to_str().unwrap().into(),
                    path: "project".into(),
                },
            )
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
            // A host with a pinned device list: collaboration runs nowhere
            // else.
            bridge.list_pinned_in_test = true;
            let cwd = root.join("project");
            std::fs::create_dir_all(&cwd).unwrap();
            let fake = root.join("fake");
            std::fs::create_dir_all(&fake).unwrap();
            let config: Config = toml::from_str(&format!(
                r#"{head}
[collab]
send = true
[[profiles]]
id = "p"
revision = 1
label = "p"
provider = "claude"
principals = ["member:owner"]
[[routes]]
id = "r"
revision = 1
profile_id = "p"
principals = ["local"]
"#,
                head = rig_toml_head(root)
            ))
            .unwrap();
            config.validate().unwrap();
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
                bridge,
                app,
                sessions,
                sid,
                fake,
                root: root.to_path_buf(),
            };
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
                assert!(Instant::now() < deadline, "local work did not progress");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }

        fn message(&self) -> Message {
            let host = self.bridge.work_host();
            Message {
                message_id: uuid::Uuid::new_v4().to_string(),
                workflow_id: uuid::Uuid::new_v4().to_string(),
                sender: "local".into(),
                kind: Default::default(),
                reply_to: None,
                from_session: Some(SessionId::new().to_string()),
                created_at: host_now().wall_ms,
                expires_at: host_now().wall_ms + 60_000,
                text: "COLLAB_TEST_PROMPT".into(),
                context: vec![],
                mark: None,
                recipients: vec![Recipient {
                    recipient_id: uuid::Uuid::new_v4().to_string(),
                    host: host.clone(),
                    destination: Destination::Agent {
                        route_id: "r".into(),
                        route_revision: 1,
                        target: wire::Target {
                            account_id: host.account_id,
                            atem_device_id: host.atem_device_id,
                            host_trust_gen: host.host_trust_gen,
                            session_id: self.sid.to_string(),
                            process_gen: self.sessions[&self.sid].process_gen.clone(),
                        },
                    },
                }],
            }
        }

        fn publish(&mut self, message: &Message) -> atem_client::session::messages::MessageReceipt {
            self.bridge
                .local_publish(
                    message,
                    &mut Cx {
                        client: &self.app.astation_client,
                        sessions: &mut self.sessions,
                    },
                )
                .unwrap()
        }

        fn work(&self, m: &Message) -> WorkRecord {
            self.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .work(&m.recipients[0].recipient_id)
                .unwrap()
                .unwrap()
        }
    }

    impl Drop for LocalRig {
        fn drop(&mut self) {
            for s in self.sessions.values() {
                let _ = s.stop();
            }
        }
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

    /// Without `host.delegated` and without a delegated task in the store
    /// the bridge builds no delegated clock (as main): the passes and an
    /// orderly stop write no clock row, and the status reports none.
    #[test]
    fn a_bridge_without_a_host_clock_writes_no_clock_row_and_reports_no_status() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            assert!(rig.bridge.work.clock.is_none());
            rig.bridge.work.clock_due = Instant::now();
            one_pass(&mut rig);
            std::thread::sleep(Duration::from_millis(5));
            rig.bridge.work.clock_due = Instant::now();
            one_pass(&mut rig);
            rig.bridge.close_cleanly();
            assert!(rig.bridge.work.clock.is_none());
            assert_eq!(stored_clock(&rig), None);
            assert_eq!(rig.bridge.clock_status(), None);
        });
    }

    #[test]
    fn a_local_task_dispatches_as_a_prompt_with_a_receipt() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let message = rig.message();
            assert!(matches!(
                rig.publish(&message).recipients[0].delivery,
                Delivery::Work { .. }
            ));
            rig.until(|r| {
                r.fake.join("input").is_file()
                    && std::fs::read_to_string(r.fake.join("input"))
                        .unwrap()
                        .contains("COLLAB_TEST_PROMPT")
            })
            .await;
            rig.publish(&message); // immutable retry, never a second submission
            std::fs::write(rig.fake.join("complete"), "").unwrap();
            rig.until(|r| r.work(&message).status.state == WorkState::AwaitingResult)
                .await;
            let work = rig.work(&message);
            assert_eq!(
                rig.bridge
                    .host
                    .receipt(&work.status.receipt_id)
                    .unwrap()
                    .state,
                wire::ReceiptState::Completed
            );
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
    fn a_route_without_local_refuses_it() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            rig.bridge.work.config.routes[0].principals = vec!["member:owner".into()];
            let message = rig.message();
            assert!(
                matches!(&rig.publish(&message).recipients[0].delivery, Delivery::Refused { code } if code == "forbidden")
            );
            assert!(
                rig.bridge
                    .work
                    .store
                    .as_ref()
                    .unwrap()
                    .open_tasks()
                    .unwrap()
                    .is_empty()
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
                    client_kind: ClientKind::Native,
                    authorization_ms: 60_000,
                })
                .unwrap();
            rig.bridge
                .host
                .welcome_r9(&att, rig.bridge.clock.now())
                .unwrap();
            let message = rig.message();
            let target = message.task(&message.recipients[0]).unwrap().target;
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
            rig.publish(&message);
            rig.until(|r| r.work(&message).status.state == WorkState::Blocked)
                .await;
            assert_eq!(
                rig.work(&message).status.detail,
                "waiting for controller to release the lease"
            );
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
            rig.until(|r| r.work(&message).status.state == WorkState::Submitted)
                .await;
            assert_eq!(
                rig.bridge.host.lease_holder(rig.sid.as_str()),
                Some(rig.bridge.local_attachment())
            );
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

    /// The task of `message` under a return grant whose sender is the
    /// rig's own session (stage 1: an open grant per local request task).
    fn grant(rig: &LocalRig, message: &Message) {
        use crate::runtime::collab::results::{self, Origin, ReturnGrant};
        let task = rig.work(message);
        let store = rig.bridge.work.store.as_ref().unwrap();
        let tx = store.db.unchecked_transaction().unwrap();
        results::save_grant(
            &tx,
            &ReturnGrant {
                task_id: task.task.task_id.clone(),
                message_id: message.message_id.clone(),
                workflow_id: message.workflow_id.clone(),
                origin: Origin {
                    target: task.task.target.clone(),
                    control_gen: rig.bridge.host.control_gen("local"),
                    route: None,
                },
                recipient: task.task.target.clone(),
                expires_at: message.expires_at,
                ended: None,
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
                    task_id: Some(task.into()),
                    text: text.into(),
                    memory: vec![],
                    vault: vault.iter().map(|v| v.to_string()).collect(),
                },
                &rig.sessions,
            )
            .map(|row| row.result_id)
            .map_err(|e| e.to_string())
    }

    /// Spec section 10, "Storage": a grant or result is written when its
    /// state changes, never on a pass where nothing did. "Ending early": a
    /// sender that is gone cancels nothing: its task keeps awaiting its
    /// result, its detail written once.
    #[test]
    fn grants_are_written_on_change_only_and_a_gone_sender_keeps_its_task() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let message = rig.message();
            rig.publish(&message);
            grant(&rig, &message);
            count_writes(&rig);
            let task = rig.work(&message).task.task_id;
            rig.until(|r| r.work(&message).turn_id.is_some()).await;
            assert_eq!(reply(&mut rig, &task, "done", &[]).map(|_| ()), Ok(()));
            std::fs::write(rig.fake.join("complete"), "").unwrap();
            rig.until(|r| r.work(&message).status.state == WorkState::AwaitingResult)
                .await;
            idle(&mut rig, 300).await;
            let (grants, results) = (writes(&rig, "return_grants"), writes(&rig, "results"));
            assert_eq!(results, 1, "the reply, once");
            // Nothing changes: nothing is written, pass after pass.
            idle(&mut rig, 800).await;
            assert_eq!(writes(&rig, "return_grants"), grants);
            assert_eq!(writes(&rig, "results"), results);
            assert_eq!(rig.work(&message).status.state, WorkState::AwaitingResult);

            // The sending process ends: the grant ends once, and the task
            // keeps awaiting its result, its detail written once.
            let tasks = writes(&rig, "work");
            rig.sessions[&rig.sid].stop().unwrap();
            rig.until(|r| r.work(&message).status.detail == collab_bridge::SENDER_GONE)
                .await;
            assert_eq!(rig.work(&message).status.state, WorkState::AwaitingResult);
            idle(&mut rig, 500).await;
            assert_eq!(writes(&rig, "return_grants"), grants + 1);
            assert_eq!(writes(&rig, "results"), results);
            assert_eq!(writes(&rig, "work"), tasks + 1);
            let state: String = rig
                .bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .db
                .query_row(
                    "SELECT state FROM return_grants WHERE task_id=?1",
                    [&task],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(state, "ended");
        });
    }

    /// A queued local task whose target route or profile approval changed
    /// fails at once ("route changed") instead of holding its session's
    /// queue until it expires, the one in its turn once that ends; the
    /// session's next task goes on.
    #[test]
    fn a_queued_local_task_whose_route_changed_fails_and_frees_its_session() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let first = rig.message();
            rig.publish(&first);
            rig.until(|r| r.work(&first).turn_id.is_some()).await;
            let queued = rig.message();
            rig.publish(&queued);
            rig.until(|r| {
                r.work(&queued).status.detail == "waiting for an earlier task on this session"
            })
            .await;
            // The owner approves a new revision of the route.
            rig.bridge.work.config.routes[0].revision = 2;
            rig.until(|r| r.work(&queued).status.state == WorkState::Failed)
                .await;
            assert_eq!(rig.work(&queued).status.detail, "route changed");
            // The turn in progress is not touched; once it ends, its task
            // fails too: it can't await a result under the old route.
            assert_eq!(rig.work(&first).status.state, WorkState::Submitted);
            std::fs::write(rig.fake.join("complete"), "").unwrap();
            rig.until(|r| r.work(&first).status.state == WorkState::Failed)
                .await;
            assert_eq!(rig.work(&first).status.detail, "route changed");
            let mut next = rig.message();
            next.text = "UNDER_THE_NEW_REVISION".into();
            if let Destination::Agent { route_revision, .. } = &mut next.recipients[0].destination {
                *route_revision = 2;
            }
            rig.publish(&next);
            rig.until(|r| {
                std::fs::read_to_string(r.fake.join("input"))
                    .unwrap_or_default()
                    .contains("UNDER_THE_NEW_REVISION")
            })
            .await;
        });
    }

    /// A task of `principal` (accepted at `control_gen`) to the rig's
    /// session, written as it is in `state` with a receipt no host has; its
    /// id.
    fn insert_task(
        rig: &LocalRig,
        principal: &str,
        control_gen: u64,
        state: WorkState,
        expires_at: u64,
    ) -> String {
        let message = rig.message();
        let mut task = message.task(&message.recipients[0]).unwrap();
        task.expires_at = expires_at;
        let record = WorkRecord {
            delegated: None,
            deadline_passed: false,
            cancel_id: None,
            list_stop: None,
            rollback_of: None,
            principal: principal.into(),
            attachment_owner: String::new(),
            control_gen,
            route_id: "r".into(),
            route_revision: 1,
            profile_id: "p".into(),
            profile_revision: 1,
            project: "local:project".into(),
            digest: hw::digest(b"task"),
            status: WorkStatus {
                task_id: task.task_id.clone(),
                receipt_id: uuid::Uuid::new_v4().to_string(),
                state,
                detail: String::new(),
                result: None,
                resolved: None,
            },
            task,
            turn_id: None,
            user_message_id: None,
            authorization_expires_at: None,
            message: None,
        };
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .execute(
                "INSERT INTO work(id,record,state) VALUES(?1,?2,?3)",
                rusqlite::params![
                    record.task.task_id,
                    serde_json::to_string(&record).unwrap(),
                    serde_json::to_value(state).unwrap().as_str().unwrap()
                ],
            )
            .unwrap();
        record.task.task_id
    }

    fn stored(rig: &LocalRig, id: &str) -> WorkStatus {
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .work(id)
            .unwrap()
            .unwrap()
            .status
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
                client_kind: ClientKind::Native,
                authorization_ms: 60_000,
            })
            .unwrap();
        rig.bridge
            .host
            .welcome_r9(&att, rig.bridge.clock.now())
            .unwrap();
        att
    }

    /// A submitted task whose receipt was rejected names the receipt's own
    /// reason: here its sender's control was revoked before the held prompt
    /// was dispatched.
    #[test]
    fn a_rejected_receipt_gives_the_task_its_reason() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            rig.bridge.host.hold_dispatch(true);
            let message = rig.message();
            rig.publish(&message);
            rig.until(|r| r.work(&message).status.state == WorkState::Submitted)
                .await;
            let effects = rig.bridge.host.fence_principal("local", 0);
            rig.bridge.exec(
                effects,
                &mut Cx {
                    client: &rig.app.astation_client,
                    sessions: &mut rig.sessions,
                },
            );
            rig.until(|r| r.work(&message).status.state == WorkState::Failed)
                .await;
            assert_eq!(rig.work(&message).status.detail, "control revoked");
            assert!(
                !rig.fake.join("input").is_file() || {
                    !std::fs::read_to_string(rig.fake.join("input"))
                        .unwrap()
                        .contains("COLLAB_TEST_PROMPT")
                }
            );
        });
    }

    /// Two local tasks of the rig's session: one awaiting its result under
    /// a return grant, one blocked behind a remote controller's lease.
    async fn awaiting_and_blocked(rig: &mut LocalRig) -> (Message, Message) {
        let done = rig.message();
        rig.publish(&done);
        grant(rig, &done);
        rig.until(|r| r.work(&done).turn_id.is_some()).await;
        std::fs::write(rig.fake.join("complete"), "").unwrap();
        rig.until(|r| r.work(&done).status.state == WorkState::AwaitingResult)
            .await;
        let att = controller(rig);
        let queued = rig.message();
        let target = queued.task(&queued.recipients[0]).unwrap().target;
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
        rig.publish(&queued);
        rig.until(|r| r.work(&queued).status.state == WorkState::Blocked)
            .await;
        (done, queued)
    }

    /// A device-list write fault (§R9.3) holds the list, fences every
    /// remote principal and `local` in memory, and halts the session
    /// journal: `local`'s tasks that are not in a turn fail ("sender's
    /// authority changed"), never "sender gone", the one awaiting its result
    /// with its return grant ended.
    #[test]
    fn a_device_list_fault_fails_local_tasks() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::membership::{HostFences, HostPin, MembershipHost};
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let (done, queued) = awaiting_and_blocked(&mut rig).await;
            // The list as a write fault leaves it: its fault record, so it
            // opens held.
            let pairing = crate::paths::ProfilePaths::in_dir(root).pairing;
            let journal = root.join("runtime/journal");
            let mut log = TestLog::genesis("acct", &secret("rig astation"));
            log.add_host("host", 1, &secret("rig host"));
            let pin = HostPin {
                host_id: "host".into(),
                host_trust_gen: 1,
            };
            MembershipHost::pin(&pairing, &journal, &pin, &log.log, &secret("rig host")).unwrap();
            std::fs::write(
                root.join("pairing/membership.fault"),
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
            for message in [&done, &queued] {
                rig.until(|r| r.work(message).status.state == WorkState::Failed)
                    .await;
                assert_eq!(
                    rig.work(message).status.detail,
                    "sender's authority changed"
                );
            }
            let grant: String = rig
                .bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .db
                .query_row(
                    "SELECT state FROM return_grants WHERE task_id=?1",
                    [&done.recipients[0].recipient_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(grant, "ended");
        });
    }

    /// A session journal halted by a failed write, the device list usable,
    /// is a pause, not a change of `local`'s authority: `local` is fenced in
    /// memory only, its tasks wait (none is failed) and its durable control
    /// generation, the one they were accepted under, is what the restart
    /// brings back.
    #[test]
    fn a_halted_session_journal_pauses_local_tasks() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let (done, queued) = awaiting_and_blocked(&mut rig).await;
            let accepted = rig.work(&queued).control_gen;
            rig.bridge.host.journal_mut().fail_append_of(1, false);
            let effects = rig.bridge.host.fence_principal("service:other", 0);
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
            assert_eq!(rig.work(&done).status.state, WorkState::AwaitingResult);
            assert!(!rig.work(&queued).status.state.terminal());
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

    /// Forgetting a principal's control state is no revocation, and can't
    /// hide one: the host keeps the control state of every principal a task
    /// names (browser principals are forgotten otherwise once nothing of
    /// theirs is live).
    #[test]
    fn principals_named_by_tasks_keep_their_control_state() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            rig.bridge.work.config.routes[0].principals =
                vec!["local".into(), "browser:a".into(), "browser:b".into()];
            let now = host_now().wall_ms;
            // `b` was fenced once before its task was accepted.
            let effects = rig.bridge.host.fence_principal("browser:b", 0);
            rig.bridge.exec(
                effects,
                &mut Cx {
                    client: &rig.app.astation_client,
                    sessions: &mut rig.sessions,
                },
            );
            let a = insert_task(&rig, "browser:a", 1, WorkState::Blocked, now + 60_000);
            let b = insert_task(&rig, "browser:b", 2, WorkState::Blocked, now + 60_000);
            idle(&mut rig, 300).await;
            // `a` is fenced; then another principal's control write, which
            // forgets browser principals nothing names.
            let effects = rig.bridge.host.fence_principal("browser:a", 0);
            rig.bridge.exec(
                effects,
                &mut Cx {
                    client: &rig.app.astation_client,
                    sessions: &mut rig.sessions,
                },
            );
            controller(&mut rig);
            assert_eq!(rig.bridge.host.control_gen("browser:a"), 2);
            assert_eq!(rig.bridge.host.control_gen("browser:b"), 2);
            rig.until(|r| stored(r, &a).state == WorkState::Failed)
                .await;
            assert_eq!(stored(&rig, &a).detail, "sender's authority changed");
            idle(&mut rig, 300).await;
            assert_eq!(stored(&rig, &b).state, WorkState::Blocked);
        });
    }

    /// A submitted task whose receipt the session host no longer has is of
    /// unknown outcome, and then expires at its deadline, freeing its
    /// session for the next task.
    #[test]
    fn a_submitted_task_whose_receipt_is_gone_ends() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let control = rig.bridge.host.control_gen("local");
            let lost = insert_task(
                &rig,
                "local",
                control,
                WorkState::Submitted,
                host_now().wall_ms + 1_500,
            );
            rig.until(|r| stored(r, &lost).state == WorkState::OutcomeUnknown)
                .await;
            assert_eq!(stored(&rig, &lost).detail, "receipt no longer available");
            let next = rig.message();
            rig.publish(&next);
            rig.until(|r| {
                r.work(&next).status.detail == "waiting for an earlier task on this session"
            })
            .await;
            rig.until(|r| stored(r, &lost).state == WorkState::Expired)
                .await;
            assert_eq!(
                stored(&rig, &lost).detail,
                crate::runtime::host_work::EXPIRED_UNKNOWN
            );
            rig.until(|r| {
                std::fs::read_to_string(r.fake.join("input"))
                    .unwrap_or_default()
                    .contains("COLLAB_TEST_PROMPT")
            })
            .await;
        });
    }

    /// A send accepted while its context was still publishing goes on when
    /// its session ends meanwhile: its tasks are made and run, with their
    /// return grants ended from the start, and the task then awaits its
    /// result (the reply kept, never delivered).
    #[test]
    fn a_context_send_whose_session_ended_still_makes_its_tasks() {
        use crate::runtime::collab::Publication;
        use crate::runtime::collab_context::{ContextSpec, VaultRef};
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            encryption_on(root);
            let mut message = rig.message();
            message.recipients[0].destination = Destination::Select {
                selectors: vec!["atem:atem-host/r".into()],
                budget: 32,
                launch: false,
            };
            // The sending session is no longer there.
            let mut origin = origin_of(&rig);
            origin.target.session_id = message.from_session.clone().unwrap();
            origin.target.process_gen = uuid::Uuid::new_v4().to_string();
            crate::runtime::collab::reserve_context(
                rig.bridge.work.store.as_ref().unwrap(),
                &rig.bridge.work.config.collab,
                &message,
                &Publication {
                    atem_id: "atem-host".into(),
                    origin,
                    launch: false,
                    workspace: None,
                    context: vec![ContextSpec::Vault {
                        reference: VaultRef::parse("v-context:1@1").unwrap(),
                    }],
                    remote: None,
                },
            )
            .unwrap();
            rig.until(|r| {
                outbox_detail(r, &message) == "relay unreachable; publication will retry"
            })
            .await;
            let (tx, rx) = tokio::sync::oneshot::channel();
            tx.send(Ok(vec![snapshot("the published context")]))
                .unwrap();
            rig.bridge
                .work
                .context_jobs
                .insert(message.message_id.clone(), rx);
            rig.until(|r| outbox_detail(r, &message) == "delivered to local queue")
                .await;
            let task = rig
                .bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .open_tasks()
                .unwrap()
                .remove(0);
            let id = task.task.task_id.clone();
            let grant: String = rig
                .bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .db
                .query_row(
                    "SELECT state FROM return_grants WHERE task_id=?1",
                    [&id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(grant, "ended", "ended from the start");
            rig.until(|r| {
                std::fs::read_to_string(r.fake.join("input"))
                    .unwrap_or_default()
                    .contains("the published context")
            })
            .await;
            std::fs::write(rig.fake.join("complete"), "").unwrap();
            rig.until(|r| stored(r, &id).state == WorkState::AwaitingResult)
                .await;
            rig.until(|r| stored(r, &id).detail == collab_bridge::SENDER_GONE)
                .await;
        });
    }

    /// A send whose context was still publishing when `local` lost the
    /// authority it was accepted under makes no task: its publication is
    /// refused ("sender's authority changed").
    #[test]
    fn a_context_send_under_a_changed_authority_is_refused() {
        use crate::runtime::collab::Publication;
        use crate::runtime::collab_context::{ContextSpec, VaultRef};
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let mut message = rig.message();
            message.recipients[0].destination = Destination::Select {
                selectors: vec!["atem:atem-host/r".into()],
                budget: 32,
                launch: false,
            };
            let mut origin = origin_of(&rig);
            origin.control_gen -= 1;
            crate::runtime::collab::reserve_context(
                rig.bridge.work.store.as_ref().unwrap(),
                &rig.bridge.work.config.collab,
                &message,
                &Publication {
                    atem_id: "atem-host".into(),
                    origin,
                    launch: false,
                    workspace: None,
                    context: vec![ContextSpec::Vault {
                        reference: VaultRef::parse("v-context:1@1").unwrap(),
                    }],
                    remote: None,
                },
            )
            .unwrap();
            rig.until(|r| outbox_detail(r, &message) == "sender's authority changed")
                .await;
            assert_eq!(rows(&rig, "work"), 0);
        });
    }

    /// `[collab] send = false` refuses new sends only: a send accepted while
    /// its context was publishing still completes.
    #[test]
    fn a_context_send_completes_after_sending_is_switched_off() {
        use crate::runtime::collab::Publication;
        use crate::runtime::collab_context::{ContextSpec, VaultRef};
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            encryption_on(root);
            let mut message = rig.message();
            message.recipients[0].destination = Destination::Select {
                selectors: vec!["atem:atem-host/r".into()],
                budget: 32,
                launch: false,
            };
            crate::runtime::collab::reserve_context(
                rig.bridge.work.store.as_ref().unwrap(),
                &rig.bridge.work.config.collab,
                &message,
                &Publication {
                    atem_id: "atem-host".into(),
                    origin: origin_of(&rig),
                    launch: false,
                    workspace: None,
                    context: vec![ContextSpec::Vault {
                        reference: VaultRef::parse("v-context:1@1").unwrap(),
                    }],
                    remote: None,
                },
            )
            .unwrap();
            rig.until(|r| {
                outbox_detail(r, &message) == "relay unreachable; publication will retry"
            })
            .await;
            rig.bridge.work.config.collab.send = false;
            let (tx, rx) = tokio::sync::oneshot::channel();
            tx.send(Ok(vec![snapshot("published after send = false")]))
                .unwrap();
            rig.bridge
                .work
                .context_jobs
                .insert(message.message_id.clone(), rx);
            rig.until(|r| outbox_detail(r, &message) == "delivered to local queue")
                .await;
            assert_eq!(rows(&rig, "work"), 1);
        });
    }

    /// The work pass drops, about once a minute, the payloads of what
    /// settled a day past its deadline and keeps the record; a task still
    /// in its turn keeps its payload whatever its deadline.
    #[test]
    fn the_work_pass_drops_the_payloads_of_settled_records_past_the_retention() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let old = host_now().wall_ms - crate::runtime::host_work::PAYLOAD_RETENTION_MS - 1;
            // A task in its turn, its deadline (as stored) a day past.
            let running = rig.message();
            rig.publish(&running);
            rig.until(|r| r.work(&running).turn_id.is_some()).await;
            let store = rig.bridge.work.store.as_ref().unwrap();
            store
                .db
                .execute(
                    "UPDATE work SET record=json_set(record,'$.task.expires_at',?2) WHERE id=?1",
                    rusqlite::params![running.recipients[0].recipient_id, old],
                )
                .unwrap();
            // A completed one, as old.
            let message = rig.message();
            let mut task = message.task(&message.recipients[0]).unwrap();
            task.expires_at = old;
            let record = WorkRecord {
                delegated: None,
                deadline_passed: false,
                cancel_id: None,
                list_stop: None,
                rollback_of: None,
                principal: "member:owner".into(),
                attachment_owner: String::new(),
                control_gen: 0,
                route_id: "r".into(),
                route_revision: 1,
                profile_id: "p".into(),
                profile_revision: 1,
                project: "local:project".into(),
                digest: hw::digest(b"task"),
                status: WorkStatus {
                    task_id: task.task_id.clone(),
                    receipt_id: uuid::Uuid::new_v4().to_string(),
                    state: WorkState::Completed,
                    detail: String::new(),
                    result: None,
                    resolved: None,
                },
                task,
                turn_id: None,
                user_message_id: None,
                authorization_expires_at: None,
                message: None,
            };
            store
                .db
                .execute(
                    "INSERT INTO work(id,record,state) VALUES(?1,?2,'completed')",
                    rusqlite::params![record.task.task_id, serde_json::to_string(&record).unwrap()],
                )
                .unwrap();
            let ids = [
                record.task.task_id,
                running.recipients[0].recipient_id.clone(),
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
            assert_eq!(prompt(&rig, &ids[0]), "", "settled and past the retention");
            assert!(!prompt(&rig, &ids[1]).is_empty(), "still in its turn");
        });
    }

    /// `work_interrupt`, `work_resolve` and `alert_list` as a channel hands
    /// them to the bridge.
    fn delegated_requests(host: &HostTarget) -> [hw::Request; 3] {
        let id = || uuid::Uuid::new_v4().to_string();
        [
            hw::Request::WorkInterrupt {
                v: 1,
                id: id(),
                host: host.clone(),
                task_id: id(),
                rollback: None,
            },
            hw::Request::WorkResolve {
                v: 1,
                id: id(),
                host: host.clone(),
                task_id: id(),
                resolution: hw::Resolution::Failed {
                    detail: "agent exited".into(),
                },
            },
            hw::Request::AlertList {
                v: 1,
                id: id(),
                host: host.clone(),
                after: None,
            },
        ]
    }

    /// The delegated ops of step 3 never reach the bridge (the channel
    /// refuses an op of a feature the host doesn't advertise). One that did
    /// is refused `busy`, never half-served: `work_interrupt`,
    /// `work_resolve` and `alert_list`.
    #[test]
    fn delegated_ops_that_reach_the_bridge_are_busy() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let local = rig.bridge.local_attachment().to_string();
            let host = rig.bridge.work_host();
            for request in &delegated_requests(&host) {
                assert_eq!(
                    rig.bridge.work_request(
                        &local,
                        request,
                        &mut Cx {
                            client: &rig.app.astation_client,
                            sessions: &mut rig.sessions,
                        },
                    ),
                    Err("busy".into()),
                    "{request:?}"
                );
            }
        });
    }

    /// With the hook on (step 4, Decision 10) the bridge hands
    /// `host.delegated`'s ops to their handlers, after the checks every
    /// request has (the host triple, the caller's authority):
    /// `work_interrupt` (Task 27) and `work_resolve` answer a delegated
    /// task's sender or owner only, so `local` is `forbidden` (their own
    /// tests are in `delegated/work_interrupt_tests.rs` and
    /// `delegated/resolve_tests.rs`). `alert_list` needs `host.alerts`, and
    /// then answers native members holding `control` only: `local` is
    /// `forbidden` (the alerts' own tests are in
    /// `delegated/alerts_tests.rs`).
    #[test]
    fn delegated_ops_with_the_hook_are_handed_to_delegated() {
        use crate::runtime::test_hooks::HostFeatures;
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let local = rig.bridge.local_attachment().to_string();
            let host = rig.bridge.work_host();
            let ask = |rig: &mut LocalRig, request: &hw::Request| {
                rig.bridge.work_request(
                    &local,
                    request,
                    &mut Cx {
                        client: &rig.app.astation_client,
                        sessions: &mut rig.sessions,
                    },
                )
            };
            let busy = |detail| {
                Err(crate::session_protocol::r9::HostWorkError {
                    code: "busy",
                    detail,
                })
            };
            let [interrupt, resolve, alerts] = delegated_requests(&host);
            rig.bridge.features = HostFeatures::parse("host.delegated").unwrap();
            assert_eq!(ask(&mut rig, &interrupt), Err("forbidden".into()), "local");
            assert_eq!(ask(&mut rig, &resolve), Err("forbidden".into()), "local");
            assert_eq!(ask(&mut rig, &alerts), busy(None), "host.alerts is off");
            rig.bridge.features = HostFeatures::parse("host.delegated,host.alerts").unwrap();
            assert_eq!(ask(&mut rig, &alerts), Err("forbidden".into()), "local");
            // The checks every request has come first.
            let mut other = host.clone();
            other.host_trust_gen += 1;
            let [stale, ..] = delegated_requests(&other);
            assert_eq!(ask(&mut rig, &stale), Err("stale_target".into()));
        });
    }

    /// The rig's host with a pinned device list (`acct`, this host at
    /// trust generation 1, a phone holding `control`), opened as the
    /// runtime opens a list pinned while it runs; a route `rm` the phone
    /// may use; and the phone's authority, as its channel resolves it.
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
        use crate::session_protocol::membership::r9log::{TestLog, host_now as now, secret};
        use crate::session_protocol::membership::{HostPin, MembershipHost};
        use atem_client::channel::Principal;
        let mut log = TestLog::genesis("acct", &secret("delegated astation"));
        log.add_host("host", 1, &secret("delegated host"));
        log.add_native("dev-phone", &["control", "view"]);
        let pairing = crate::profile::Sources::in_dir(&root.join("profile"))
            .paths
            .pairing;
        let pin = HostPin {
            host_id: "host".into(),
            host_trust_gen: 1,
        };
        MembershipHost::pin(
            &pairing,
            &rig.bridge.dir,
            &pin,
            &log.log,
            &secret("delegated host"),
        )
        .unwrap();
        rig.bridge.pairing = Some(pairing);
        rig.bridge.reopen_list_if_changed(&mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        });
        // Nothing else of the pairing takes part in these tests.
        rig.bridge.pairing = None;
        assert!(rig.bridge.membership.is_some() && rig.bridge.host_key.is_some());
        rig.bridge
            .work
            .config
            .routes
            .push(crate::runtime::host_work::Route {
                id: "rm".into(),
                revision: 1,
                profile_id: "p".into(),
                principals: vec!["member:dev-phone".into()],
                labels: vec![],
                paths: vec![],
                launch: Default::default(),
                results: false,
                auto_report: Default::default(),
            });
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

    /// The phone's `work_enqueue` of `prompt` through route `rm` to the
    /// rig's session.
    fn phone_enqueue(rig: &LocalRig, prompt: &str) -> hw::Request {
        let host = rig.bridge.work_host();
        hw::Request::Enqueue {
            v: 1,
            id: uuid::Uuid::new_v4().to_string(),
            host: host.clone(),
            route_id: "rm".into(),
            route_revision: 1,
            task: hw::WorkTask {
                task_id: uuid::Uuid::new_v4().to_string(),
                workflow_id: uuid::Uuid::new_v4().to_string(),
                target: wire::Target {
                    account_id: host.account_id,
                    atem_device_id: host.atem_device_id,
                    host_trust_gen: host.host_trust_gen,
                    session_id: rig.sid.to_string(),
                    process_gen: rig.sessions[&rig.sid].process_gen.clone(),
                },
                expires_at: host_now().wall_ms + 60_000,
                prompt: prompt.into(),
                context: vec![],
                attachments: vec![],
            },
        }
    }

    /// [`phone_enqueue`] naming the implied route `direct` at revision 1
    /// (designs/task-results.md §2.2).
    fn direct_enqueue(rig: &LocalRig, prompt: &str) -> hw::Request {
        let mut req = phone_enqueue(rig, prompt);
        if let hw::Request::Enqueue { route_id, .. } = &mut req {
            *route_id = hw::DIRECT_ROUTE.into();
        }
        req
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

    fn enqueued(req: &hw::Request) -> String {
        match req {
            hw::Request::Enqueue { task, .. } => task.task_id.clone(),
            _ => unreachable!(),
        }
    }

    /// Design I.4.1, Decision 13: a native member's `work_enqueue` with
    /// `host.delegated` on stores its admission record with the task,
    /// durable before the reply (another connection reads it then): the
    /// sender, its key, the route and revision, the target, the ops and
    /// scope it held, no grant expiry (a native's authority doesn't
    /// expire) and the device list's seq. The reply is `work`, `queued`.
    /// Without the hook the same sender's task has none. With no gate open
    /// (no feeds, no channel of the phone's) the task waits `blocked`,
    /// `revocations not yet checked`, never sent on the v1 path, and its
    /// admission doesn't change.
    #[test]
    fn admission_record_freezes_route_target_grant_and_list_seq() {
        use crate::runtime::delegated::{Admission, DelegatedSender, details};
        use crate::runtime::test_hooks::HostFeatures;
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let (seq, phone) = pin_phone(&mut rig, root);

            let v1 = phone_enqueue(&rig, "V1_TASK_PROMPT");
            as_phone(&mut rig, &phone, &v1).unwrap();
            assert_eq!(stored_record(&rig, &enqueued(&v1)).delegated, None);

            rig.bridge.features = HostFeatures::parse("host.delegated").unwrap();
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
                feed: None,
                route_id: "rm".into(),
                route_revision: 1,
                ops_at_admission: atem_client::principal::op_names(&Op::ALL.into_iter().collect())
                    .into_iter()
                    .map(String::from)
                    .collect(),
                scope_at_admission: Value::Null,
                grant_expires_at: None,
                device_list_seq: seq,
                projects_matched: vec![],
                host: None,
                mailbox: None,
            };
            assert_eq!(record.delegated.as_ref(), Some(&admission));
            let hw::Request::Enqueue { task, .. } = &req else {
                unreachable!()
            };
            assert_eq!(record.task.target, task.target);
            assert_eq!((record.route_id.as_str(), record.route_revision), ("rm", 1));
            let ResultBody::Work { work } = reply else {
                panic!("a work result: {reply:?}");
            };
            assert_eq!(work.state, WorkState::Queued);
            assert_eq!(work.detail, "waiting for a ready agent");
            assert_eq!(work, record.status);

            // A retry is the recorded task, its admission as it was.
            let mut retry = req.clone();
            if let hw::Request::Enqueue { id, .. } = &mut retry {
                *id = uuid::Uuid::new_v4().to_string();
            }
            assert!(as_phone(&mut rig, &phone, &retry).is_ok());
            rig.until(|r| {
                stored_record(r, &task_id).status.detail == details::REVOCATIONS_NOT_YET_CHECKED
            })
            .await;
            idle(&mut rig, 300).await;
            let after = stored_record(&rig, &task_id);
            assert_eq!(after.status.state, WorkState::Blocked);
            assert_eq!(after.delegated.as_ref(), Some(&admission));
            assert!(
                !std::fs::read_to_string(rig.fake.join("input"))
                    .unwrap_or_default()
                    .contains("DELEGATED_TASK_PROMPT")
            );
        });
    }

    /// Design I.6.4: behind `host.delegated` a task's `receipt_id` is its
    /// current attempt's id: the id fixed at enqueue until its first
    /// attempt, then the latest attempt's, ended or not. A v1 task has no
    /// attempts.
    #[test]
    fn work_query_shows_the_current_attempt_id() {
        use crate::runtime::delegated::attempts::AttemptEnd;
        use crate::runtime::test_hooks::HostFeatures;
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let (_, phone) = pin_phone(&mut rig, root);
            let v1 = phone_enqueue(&rig, "V1_TASK_PROMPT");
            as_phone(&mut rig, &phone, &v1).unwrap();
            rig.bridge.features = HostFeatures::parse("host.delegated").unwrap();
            let req = phone_enqueue(&rig, "DELEGATED_TASK_PROMPT");
            let task_id = enqueued(&req);
            let ResultBody::Work { work } = as_phone(&mut rig, &phone, &req).unwrap() else {
                panic!("a work result");
            };
            let host = rig.bridge.work_host();
            let query = |rig: &mut LocalRig, task_id: &str| {
                let req = hw::Request::WorkQuery {
                    v: 1,
                    id: uuid::Uuid::new_v4().to_string(),
                    host: host.clone(),
                    task_id: task_id.into(),
                };
                match as_phone(rig, &phone, &req).unwrap() {
                    ResultBody::Work { work } => work,
                    other => panic!("a work result: {other:?}"),
                }
            };
            assert_eq!(query(&mut rig, &task_id).receipt_id, work.receipt_id);
            let attempt = |rig: &LocalRig| {
                let store = rig.bridge.work.store.as_ref().unwrap();
                let tx = store.immediate().unwrap();
                let a = store.new_attempt(&tx, &task_id).unwrap();
                tx.commit().unwrap();
                a
            };
            let first = attempt(&rig);
            let seen = query(&mut rig, &task_id);
            assert_eq!(seen.receipt_id, first.attempt_id);
            assert_eq!(seen.state, WorkState::Queued);
            {
                let store = rig.bridge.work.store.as_ref().unwrap();
                let tx = store.immediate().unwrap();
                store
                    .end_attempt(&tx, &task_id, &first.attempt_id, AttemptEnd::NotAdmitted)
                    .unwrap();
                tx.commit().unwrap();
            }
            assert_eq!(query(&mut rig, &task_id).receipt_id, first.attempt_id);
            let second = attempt(&rig);
            assert_ne!(second.attempt_id, first.attempt_id);
            assert_eq!(query(&mut rig, &task_id).receipt_id, second.attempt_id);
            // The v1 task keeps the one id fixed at its enqueue.
            let v1_id = enqueued(&v1);
            let before = query(&mut rig, &v1_id).receipt_id;
            let store = rig.bridge.work.store.as_ref().unwrap();
            let tx = store.immediate().unwrap();
            assert!(store.new_attempt(&tx, &v1_id).is_err());
            drop(tx);
            assert_eq!(query(&mut rig, &v1_id).receipt_id, before);
        });
    }

    /// A retry of a request whose payload was dropped is answered from its
    /// record by its digest, as before the drop: the same `work_enqueue` or
    /// `message_publish` gets the receipt recorded, another content
    /// `request_id_reused`.
    #[test]
    fn a_retry_after_its_payload_was_dropped_is_deduplicated_by_its_digest() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let local = rig.bridge.local_attachment().to_string();
            let host = rig.bridge.work_host();
            let message = rig.message();
            rig.publish(&message);
            let mut task = message.task(&message.recipients[0]).unwrap();
            task.task_id = uuid::Uuid::new_v4().to_string();
            let enqueue = |task: &hw::WorkTask| hw::Request::Enqueue {
                v: 1,
                id: uuid::Uuid::new_v4().to_string(),
                host: host.clone(),
                route_id: "r".into(),
                route_revision: 1,
                task: task.clone(),
            };
            let request = |rig: &mut LocalRig, req: &hw::Request| {
                rig.bridge.work_request(
                    &local,
                    req,
                    &mut Cx {
                        client: &rig.app.astation_client,
                        sessions: &mut rig.sessions,
                    },
                )
            };
            assert!(request(&mut rig, &enqueue(&task)).is_ok());
            // Both settle before they are dispatched.
            for task_id in [&task.task_id, &message.recipients[0].recipient_id] {
                let cancel = hw::Request::Cancel {
                    v: 1,
                    id: uuid::Uuid::new_v4().to_string(),
                    host: host.clone(),
                    task_id: task_id.clone(),
                };
                assert!(request(&mut rig, &cancel).is_ok());
            }
            let recorded = request(&mut rig, &enqueue(&task)).unwrap();
            let published = rig.publish(&message);
            let dropped = rig
                .bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .drop_payloads(message.expires_at + crate::runtime::host_work::PAYLOAD_RETENTION_MS)
                .unwrap();
            assert_eq!((dropped.tasks, dropped.messages), (2, 1));
            assert_eq!(rig.work(&message).task.prompt, "");
            assert_eq!(request(&mut rig, &enqueue(&task)), Ok(recorded));
            assert_eq!(rig.publish(&message), published);
            let mut other = task.clone();
            other.prompt.push('!');
            assert_eq!(
                request(&mut rig, &enqueue(&other)),
                Err("request_id_reused".into())
            );
            let mut other = message.clone();
            other.text.push('!');
            assert_eq!(
                rig.bridge.local_publish(
                    &other,
                    &mut Cx {
                        client: &rig.app.astation_client,
                        sessions: &mut rig.sessions,
                    },
                ),
                Err("request_id_reused")
            );
        });
    }

    /// A submitted reply that can't be carried to its sender (here its text
    /// was damaged after it was checked) uses up its one delivery with a
    /// trace in status, never silently.
    #[test]
    fn an_undeliverable_result_leaves_a_trace() {
        use crate::runtime::collab::results::{self, Origin, OriginRoute, ReturnGrant};
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            // The rig's session sends to itself, through a route that takes
            // results.
            rig.bridge.work.config.routes[0].results = true;
            let message = rig.message();
            rig.publish(&message);
            let task = rig.work(&message);
            {
                let store = rig.bridge.work.store.as_ref().unwrap();
                let tx = store.db.unchecked_transaction().unwrap();
                results::save_grant(
                    &tx,
                    &ReturnGrant {
                        task_id: task.task.task_id.clone(),
                        message_id: message.message_id.clone(),
                        workflow_id: message.workflow_id.clone(),
                        origin: Origin {
                            target: task.task.target.clone(),
                            control_gen: rig.bridge.host.control_gen("local"),
                            route: Some(OriginRoute {
                                id: "r".into(),
                                revision: 1,
                                profile_id: "p".into(),
                                profile_revision: 1,
                                project: "local:project".into(),
                                results: true,
                            }),
                        },
                        recipient: task.task.target.clone(),
                        expires_at: message.expires_at,
                        ended: None,
                    },
                )
                .unwrap();
                tx.commit().unwrap();
            }
            let id = task.task.task_id.clone();
            rig.until(|r| r.work(&message).turn_id.is_some()).await;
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
            let grant_state = |rig: &LocalRig| -> String {
                rig.bridge
                    .work
                    .store
                    .as_ref()
                    .unwrap()
                    .db
                    .query_row(
                        "SELECT state FROM return_grants WHERE task_id=?1",
                        [&id],
                        |r| r.get(0),
                    )
                    .unwrap()
            };
            rig.until(|r| grant_state(r) != "open").await;
            let trace = "result could not be delivered: context has control characters";
            rig.until(|r| r.work(&message).status.detail == trace).await;
            let row = results::load(&rig.bridge.work.store.as_ref().unwrap().db, &id)
                .unwrap()
                .unwrap();
            assert_eq!(row.detail, trace);
            assert!(row.work_id.is_none(), "nothing was queued");
            assert_eq!(grant_state(&rig), "consumed");
        });
    }

    /// Malformed references and text out of bounds are refused before a
    /// result row exists (spec section 10; a reply's vault reference names
    /// its entry).
    #[test]
    fn a_malformed_reply_is_refused_before_a_row_exists() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let message = rig.message();
            rig.publish(&message);
            let task = rig.work(&message).task.task_id;
            rig.until(|r| r.work(&message).turn_id.is_some()).await;
            let stored = |rig: &LocalRig| {
                crate::runtime::collab::results::load(
                    &rig.bridge.work.store.as_ref().unwrap().db,
                    &task,
                )
                .unwrap()
                .is_some()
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

    fn send_request(to: &[&str]) -> crate::runtime::collab::SendRequest {
        crate::runtime::collab::SendRequest {
            to: to.iter().map(|s| s.to_string()).collect(),
            text: "check".into(),
            memory: vec![],
            vault: vec![],
            launch: false,
            expires_ms: 60_000,
            workspace: None,
        }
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
    fn a_message_that_could_never_dispatch_is_refused_before_anything_is_counted() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let host = rig.bridge.work_host();
            let origin = crate::runtime::collab::results::Origin {
                target: wire::Target {
                    account_id: host.account_id.clone(),
                    atem_device_id: host.atem_device_id.clone(),
                    host_trust_gen: host.host_trust_gen,
                    session_id: rig.sid.to_string(),
                    process_gen: rig.sessions[&rig.sid].process_gen.clone(),
                },
                control_gen: 0,
                route: None,
            };
            let mut message = rig.message();
            message.from_session = Some(rig.sid.to_string());
            message.recipients[0].destination = Destination::Select {
                selectors: vec!["tag:x".into()],
                budget: 32,
                launch: false,
            };
            // Both pass the shared message rules; only the task rules refuse.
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
                message.context = vec![snapshot(&text)];
                assert!(message.valid_local(), "{problem}");
                let error = rig
                    .bridge
                    .collab_accept(
                        "atem-host",
                        &message,
                        &origin,
                        collab_launch_bridge::LaunchAsk::default(),
                        &rig.sessions,
                        None,
                    )
                    .unwrap_err();
                assert_eq!(error.to_string(), problem);
                assert_eq!(rows(&rig, "counters"), 0, "{problem}");
                assert_eq!(rows(&rig, "outbox"), 0, "{problem}");
            }
            // The same message without the problem is accepted, and counts once.
            message.context = vec![snapshot("fits")];
            rig.bridge
                .collab_accept(
                    "atem-host",
                    &message,
                    &origin,
                    collab_launch_bridge::LaunchAsk::default(),
                    &rig.sessions,
                    None,
                )
                .unwrap();
            assert_eq!(counted(&rig, &format!("send:{}", message.workflow_id)), 1);
            assert_eq!(
                counted(&rig, &format!("receive:{}", message.workflow_id)),
                1
            );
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
            let mut request = send_request(&["tag:x"]);
            request.memory = vec!["mem_f00dbabe".into()];
            let error = rig
                .bridge
                .collab_send("atem-host", &rig.sid, request, &rig.sessions)
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "the prompt with its context is over 32 KiB"
            );
            assert_eq!(rows(&rig, "outbox"), 0);
            assert_eq!(rows(&rig, "counters"), 0);
        });
    }

    #[test]
    fn a_bad_selector_or_expiry_is_refused_with_its_own_reason() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let error = rig
                .bridge
                .collab_send(
                    "atem-host",
                    &rig.sid,
                    send_request(&["tag:ok", "project:ok", "tag:Bad"]),
                    &rig.sessions,
                )
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "selector 3: names are 1-32 of a-z, 0-9 and -"
            );
            let mut request = send_request(&["tag:ok"]);
            request.expires_ms = 500;
            let error = rig
                .bridge
                .collab_send("atem-host", &rig.sid, request, &rig.sessions)
                .unwrap_err();
            assert_eq!(error.to_string(), "expiry must be between 1s and 24h");
            assert_eq!(rows(&rig, "counters"), 0);
        });
    }

    #[test]
    fn unavailable_collaboration_says_what_is_missing() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let why = |rig: &mut LocalRig| {
                rig.bridge
                    .collab_send(
                        "atem-host",
                        &rig.sid,
                        send_request(&["tag:ok"]),
                        &rig.sessions,
                    )
                    .unwrap_err()
                    .to_string()
            };
            rig.bridge.work.config.collab.send = false;
            assert_eq!(
                why(&mut rig),
                "collaboration unavailable: set `[collab] send = true` in runtime.toml"
            );
            rig.bridge.work.config.enabled = false;
            assert_eq!(
                why(&mut rig),
                "collaboration unavailable: set `enabled = true` in runtime.toml; \
                 set `[collab] send = true` in runtime.toml"
            );
            rig.bridge.work.config.enabled = true;
            rig.bridge.work.config.collab.send = true;
            rig.bridge.work.config_problem = Some("profile `p`: bad".into());
            assert_eq!(
                why(&mut rig),
                "collaboration unavailable: runtime.toml is not valid (profile `p`: bad); \
                 fix it, then see `atem runtime check`"
            );
        });
    }

    #[test]
    fn collaboration_needs_a_pairing() {
        local_test(async |root| {
            let mut bridge =
                HostBridge::open(&root.join("runtime/journal"), None, Clock::default()).unwrap();
            bridge.work.config = Config {
                version: 1,
                enabled: true,
                collab: crate::runtime::host_work::Collab {
                    send: true,
                    ..Default::default()
                },
                ..Default::default()
            };
            let error = bridge
                .collab_send(
                    "atem-host",
                    &SessionId::new(),
                    send_request(&["tag:ok"]),
                    &BTreeMap::new(),
                )
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "collaboration unavailable: pair and verify this device with Astation (`atem pair`)"
            );
        });
    }

    /// A host whose device list goes away runs no collaboration: `local`
    /// loses its authority, so a queued local task fails and is never
    /// dispatched, and a new send is refused with the fix.
    #[test]
    fn collaboration_needs_a_pinned_device_list() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let first = rig.message();
            rig.publish(&first);
            rig.until(|r| r.work(&first).status.state == WorkState::Submitted)
                .await;
            let mut second = rig.message();
            second.text = "QUEUED_BEHIND_THE_FIRST".into();
            rig.publish(&second);
            rig.bridge.list_pinned_in_test = false;
            rig.until(|r| r.work(&second).status.state == WorkState::Failed)
                .await;
            assert_eq!(
                rig.work(&second).status.detail,
                "sender's authority changed"
            );
            std::fs::write(rig.fake.join("complete"), "").unwrap();
            let error = rig
                .bridge
                .collab_send(
                    "atem-host",
                    &rig.sid,
                    send_request(&["tag:ok"]),
                    &rig.sessions,
                )
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "collaboration unavailable: collaboration needs a pinned device list: \
                 run `atem pair verify`"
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
        use crate::session_protocol::membership::r9log::{TestLog, host_now, secret};
        use crate::session_protocol::membership::{HostFences, HostPin, MembershipHost};
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            rig.bridge.list_pinned_in_test = false;
            assert!(!rig.bridge.list_pinned());
            let pairing = crate::paths::ProfilePaths::in_dir(root).pairing;
            let journal = root.join("runtime/journal");
            let mut log = TestLog::genesis("acct", &secret("rig astation"));
            log.add_host("host", 1, &secret("rig host"));
            let pin = HostPin {
                host_id: "host".into(),
                host_trust_gen: 1,
            };
            MembershipHost::pin(&pairing, &journal, &pin, &log.log, &secret("rig host")).unwrap();
            let mut fences = HostFences::new(&mut rig.bridge.host);
            let (m, _) = MembershipHost::open(&pairing, &journal, 1, &host_now(), &mut fences)
                .unwrap()
                .unwrap();
            rig.bridge.membership = Some(m);
            assert!(rig.bridge.list_pinned());
            rig.bridge.membership_error = Some("damaged".into());
            assert!(!rig.bridge.list_pinned());
            // The seam never hides an error.
            rig.bridge.list_pinned_in_test = true;
            assert!(!rig.bridge.list_pinned());
        });
    }

    /// `runtime.toml` text of a launch route `q` (Claude, `tag:q`,
    /// `launch = "on_message"`) whose one workspace path, `cwd` (under the
    /// rig's root, its only root), runs no session.
    fn launch_toml(cwd: &Path, route_revision: u64) -> String {
        format!(
            r#"{head}
[[profiles]]
id = "q"
revision = 1
label = "q"
provider = "claude"
principals = ["member:owner"]
[[routes]]
id = "q"
revision = {route_revision}
profile_id = "q"
labels = ["tag:q"]
principals = ["local"]
paths = [{path:?}]
launch = "on_message"
"#,
            head = rig_toml_head(cwd.parent().unwrap()),
            path = cwd.file_name().unwrap().to_str().unwrap()
        )
    }

    /// The rig's configuration plus the launch route `q`.
    fn launch_route(rig: &mut LocalRig, root: &Path) -> PathBuf {
        let cwd = root.join("launch-project");
        std::fs::create_dir_all(&cwd).unwrap();
        let extra: Config = toml::from_str(&launch_toml(&cwd, 1)).unwrap();
        let mut config = rig.bridge.work.config.clone();
        config.profiles.extend(extra.profiles);
        config.routes.extend(extra.routes);
        config.validate().unwrap();
        rig.bridge.work.config = config;
        cwd
    }

    /// A message of the rig's own session to the agents `selector` names.
    fn select_message(rig: &LocalRig, selector: &str) -> Message {
        let mut message = rig.message();
        message.from_session = Some(rig.sid.to_string());
        message.recipients[0].destination = Destination::Select {
            selectors: vec![selector.into()],
            budget: 32,
            launch: false,
        };
        message
    }

    fn origin_of(rig: &LocalRig) -> crate::runtime::collab::results::Origin {
        let host = rig.bridge.work_host();
        crate::runtime::collab::results::Origin {
            target: wire::Target {
                account_id: host.account_id,
                atem_device_id: host.atem_device_id,
                host_trust_gen: host.host_trust_gen,
                session_id: rig.sid.to_string(),
                process_gen: rig.sessions[&rig.sid].process_gen.clone(),
            },
            control_gen: rig.bridge.host.control_gen("local"),
            route: None,
        }
    }

    fn accept(rig: &mut LocalRig, message: &Message, launch: bool) {
        let origin = origin_of(rig);
        rig.bridge
            .collab_accept(
                "atem-host",
                message,
                &origin,
                collab_launch_bridge::LaunchAsk {
                    launch,
                    workspace: None,
                },
                &rig.sessions,
                None,
            )
            .unwrap();
    }

    /// Accepts a message to the launch route `q` by its instance address
    /// (`--launch` needs one), with or without `--launch`.
    fn send_q(rig: &mut LocalRig, launch: bool) -> Message {
        let message = select_message(rig, "atem:atem-host/q");
        accept(rig, &message, launch);
        message
    }

    fn outbox_detail(rig: &LocalRig, message: &Message) -> String {
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .query_row(
                "SELECT detail FROM outbox WHERE message_id=?1",
                [&message.message_id],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn launch_records(rig: &LocalRig) -> Vec<LaunchRecord> {
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .open_launches()
            .unwrap()
    }

    fn task_targets(rig: &LocalRig) -> Vec<(String, Option<String>)> {
        let store = rig.bridge.work.store.as_ref().unwrap();
        store
            .open_tasks()
            .unwrap()
            .into_iter()
            .map(|t| {
                let launch: Option<String> = store
                    .db
                    .query_row(
                        "SELECT launch_request_id FROM resolutions WHERE task_id=?1",
                        [&t.task.task_id],
                        |r| r.get(0),
                    )
                    .unwrap();
                (t.task.target.session_id, launch)
            })
            .collect()
    }

    /// The worker the launcher would start for the launch `record` reserved.
    async fn start_reserved(rig: &mut LocalRig, root: &Path, record: &LaunchRecord, cwd: &Path) {
        let launcher = Launcher::InProcess(InProcess {
            state: root.join("runtime"),
            socket_dir: root.join("ws"),
            chat_root: root.join("chat"),
        });
        let request = rig_request(
            &rig.bridge.work.config,
            root,
            SessionId::parse(&record.status.session_id).unwrap(),
            record.status.process_gen.clone(),
            cwd,
        );
        let fake = root.join("fake-q");
        std::fs::create_dir_all(&fake).unwrap();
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
        rig.sessions.insert(
            request.session_id.clone(),
            BrokerSession::launched(handle, &request, created),
        );
    }

    /// Spec section 5: only a send that asks (`--launch`) starts a session,
    /// and only on a route whose owner allows it; without it the route has
    /// no match.
    #[test]
    fn a_route_launches_only_for_a_message_that_asks() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            launch_route(&mut rig, root);
            let quiet = select_message(&rig, "atem:atem-host/q");
            accept(&mut rig, &quiet, false);
            assert_eq!(rows(&rig, "launches"), 0);
            assert_eq!(rows(&rig, "resolutions"), 0);
            assert_eq!(rows(&rig, "work"), 0);
            assert!(rig.bridge.work.launches.is_empty());
            assert!(rig.bridge.work.pending.is_empty());
            assert_eq!(outbox_detail(&rig, &quiet), "no_match");

            let asked = select_message(&rig, "atem:atem-host/q");
            accept(&mut rig, &asked, true);
            assert_eq!(rows(&rig, "launches"), 1);
            assert_eq!(rows(&rig, "work"), 1);
            assert_eq!(rig.bridge.work.launches.len(), 1);
            assert_eq!(rig.bridge.work.pending.len(), 1);
            assert_eq!(outbox_detail(&rig, &asked), "delivered to local queue");
        });
    }

    /// Spec section 5: `--launch` starts only a route that an
    /// `atem:<atem_id>/<route_id>` selector of the same send names; a route
    /// that another selector (a label, the bare instance) matches gets none.
    #[test]
    fn launch_starts_only_a_route_its_send_names() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            launch_route(&mut rig, root);
            let mut message = select_message(&rig, "tag:q");
            message.recipients[0].destination = Destination::Select {
                selectors: vec![
                    "atem:atem-host/r".into(),
                    "tag:q".into(),
                    "atem:atem-host".into(),
                ],
                budget: 32,
                launch: false,
            };
            accept(&mut rig, &message, true);
            assert_eq!(rows(&rig, "launches"), 0);
            assert_eq!(outbox_detail(&rig, &message), "no_match");
            let named = select_message(&rig, "atem:atem-host/q");
            accept(&mut rig, &named, true);
            assert_eq!(rows(&rig, "launches"), 1);
            assert_eq!(outbox_detail(&rig, &named), "delivered to local queue");
        });
    }

    /// A send with context is accepted once its context is published, after
    /// any retries: with `--launch` that is when its route launches, and
    /// without it no session is started (spec sections 5 and 8). The first
    /// attempt finds no relay (no pairing here); the retry gets the
    /// publication's result as the publisher's job would hand it over.
    #[test]
    fn a_context_send_launches_once_published_and_only_with_the_flag() {
        use crate::runtime::collab::Publication;
        use crate::runtime::collab_context::{ContextSpec, VaultRef};
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            encryption_on(root);
            launch_route(&mut rig, root);
            for launch in [false, true] {
                let message = select_message(&rig, "atem:atem-host/q");
                crate::runtime::collab::reserve_context(
                    rig.bridge.work.store.as_ref().unwrap(),
                    &rig.bridge.work.config.collab,
                    &message,
                    &Publication {
                        atem_id: "atem-host".into(),
                        origin: origin_of(&rig),
                        launch,
                        workspace: None,
                        context: vec![ContextSpec::Vault {
                            reference: VaultRef::parse("v-context:1@1").unwrap(),
                        }],
                        remote: None,
                    },
                )
                .unwrap();
                rig.until(|r| {
                    outbox_detail(r, &message) == "relay unreachable; publication will retry"
                })
                .await;
                assert_eq!(
                    rows(&rig, "launches"),
                    0,
                    "{launch}: not before publication"
                );
                let (tx, rx) = tokio::sync::oneshot::channel();
                tx.send(Ok(vec![snapshot("the published context")]))
                    .unwrap();
                rig.bridge
                    .work
                    .context_jobs
                    .insert(message.message_id.clone(), rx);
                rig.until(|r| {
                    outbox_detail(r, &message) != "relay unreachable; publication will retry"
                })
                .await;
                assert_eq!(
                    (
                        outbox_detail(&rig, &message).as_str(),
                        rows(&rig, "launches")
                    ),
                    if launch {
                        ("delivered to local queue", 1)
                    } else {
                        ("no_match", 0)
                    },
                    "{launch}"
                );
            }
        });
    }

    /// A session the runtime adds (`Server::insert_session` calls
    /// `session_added`) is its route's candidate at once: before, its launch
    /// project was learned at the next pass only, so a message handled in
    /// between resolved to no session (`no_match`) and was never delivered.
    #[test]
    fn a_session_added_since_the_last_pass_is_a_candidate_at_once() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let launcher = Launcher::InProcess(InProcess {
                state: root.join("runtime"),
                socket_dir: root.join("ws"),
                chat_root: root.join("chat"),
            });
            let request = rig.request_in(&root.join("project"));
            let fake = root.join("fake-added");
            std::fs::create_dir_all(&fake).unwrap();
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
            let sid = request.session_id.clone();
            rig.sessions.insert(
                sid.clone(),
                BrokerSession::launched(handle, &request, created),
            );
            let found = |rig: &LocalRig| {
                rig.bridge
                    .collab_candidates(&rig.sessions)
                    .iter()
                    .any(|c| c.session_id == sid.as_str())
            };
            // No pass since: its launch project isn't known yet.
            assert!(!found(&rig));
            rig.bridge.session_added(&sid);
            assert_eq!(
                rig.bridge.projects.key_of(sid.as_str()),
                Some("local:project")
            );
            assert!(found(&rig), "a session the runtime added is no candidate");
            rig.bridge.session_removed(&sid, None);
            assert!(rig.bridge.projects.key_of(sid.as_str()).is_none());
        });
    }

    /// Spec section 5: messages share a pending launch, including one that
    /// just started and whose project isn't known yet (no second session in
    /// that window), and a later one reaches the session by its project.
    #[test]
    fn a_pending_launch_is_shared_until_its_project_is_known() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let cwd = launch_route(&mut rig, root);
            let first = select_message(&rig, "atem:atem-host/q");
            accept(&mut rig, &first, true);
            let record = launch_records(&rig).remove(0);
            let (session, request) = (
                record.status.session_id.clone(),
                record.status.request_id.clone(),
            );
            // Still starting: shared.
            send_q(&mut rig, true);
            assert_eq!(rows(&rig, "launches"), 1);
            // The launcher has started the worker; no pass has read its
            // launch project yet.
            start_reserved(&mut rig, root, &record, &cwd).await;
            rig.bridge.remote_launched(&request, LaunchState::Started);
            assert!(rig.bridge.work.pending.is_empty());
            assert!(rig.bridge.projects.key_of(&session).is_none());
            send_q(&mut rig, true);
            assert_eq!(rows(&rig, "launches"), 1, "no second launch in the window");
            // Even a message that didn't ask reaches it: the agent is there.
            send_q(&mut rig, false);
            // The project becomes known: the session is found as any other.
            rig.until(|r| r.bridge.projects.key_of(&session) == Some("local:launch-project"))
                .await;
            send_q(&mut rig, true);
            assert_eq!(rows(&rig, "launches"), 1);
            let targets = task_targets(&rig);
            assert_eq!(targets.len(), 5);
            assert!(targets.iter().all(|(s, _)| *s == session), "{targets:?}");
            assert_eq!(
                targets.iter().filter(|(_, l)| l.is_some()).count(),
                4,
                "{targets:?}"
            );
        });
    }

    /// Spec section 9, "Pauses, not fences": a local launch that has not
    /// started when `runtime.toml` stops loading waits for it to load again,
    /// then starts. Its task is not failed meanwhile. Hosting switched off
    /// is a deliberate stop instead: it fences a launch not started (below).
    #[test]
    fn a_launch_that_has_not_started_waits_out_an_invalid_file() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            launch_route(&mut rig, root);
            let message = select_message(&rig, "atem:atem-host/q");
            accept(&mut rig, &message, true);
            let request = launch_records(&rig)[0].status.request_id.clone();
            let good = rig.bridge.work.config.clone();
            {
                rig.bridge.work.config = Config::default();
                rig.bridge.work.config_problem = Some("expected a table".into());
                idle(&mut rig, 350).await;
                assert!(rig.bridge.take_remote_launches().is_empty(), "held");
                assert!(
                    rig.bridge.work.pending[&request]
                        .permit
                        .load(Ordering::SeqCst),
                    "not fenced"
                );
                assert_eq!(launch_records(&rig)[0].status.state, LaunchState::Starting);
                let task = rig
                    .bridge
                    .work
                    .store
                    .as_ref()
                    .unwrap()
                    .open_tasks()
                    .unwrap()
                    .remove(0);
                assert!(!task.status.state.terminal(), "{:?}", task.status);
                rig.bridge.work.config = good.clone();
                rig.bridge.work.config_problem = None;
            }
            idle(&mut rig, 350).await;
            let launches = rig.bridge.take_remote_launches();
            assert_eq!(launches.len(), 1);
            assert_eq!(launches[0].request_id, request);
            assert!(
                rig.bridge.work.pending[&request]
                    .permit
                    .load(Ordering::SeqCst)
            );
            let task = rig
                .bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .open_tasks()
                .unwrap()
                .remove(0);
            assert_eq!(task.status.state, WorkState::Blocked);
            assert_eq!(task.status.detail, "launching the approved route");
        });
    }

    /// Hosting switched off (`enabled = false` in a file that loads) is a
    /// deliberate stop: a local launch that has not started is fenced, as a
    /// remote one is (handed out to fail at its guard, never held), and
    /// switching hosting on again doesn't revive it. Its task waits, as
    /// queued tasks do, and then takes the launch's outcome.
    #[test]
    fn hosting_switched_off_fences_a_local_launch_not_started() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            launch_route(&mut rig, root);
            send_q(&mut rig, true);
            let request = launch_records(&rig)[0].status.request_id.clone();
            let good = rig.bridge.work.config.clone();
            rig.bridge.work.config.enabled = false;
            idle(&mut rig, 350).await;
            let launches = rig.bridge.take_remote_launches();
            assert_eq!(launches.len(), 1, "released to fail, never held");
            assert_eq!(launches[0].request_id, request);
            assert!(
                !rig.bridge.work.pending[&request]
                    .permit
                    .load(Ordering::SeqCst)
            );
            assert!(!(launches[0].guard)());
            let task = rig
                .bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .open_tasks()
                .unwrap()
                .remove(0);
            assert!(!task.status.state.terminal(), "{:?}", task.status);
            rig.bridge.work.config = good;
            idle(&mut rig, 350).await;
            assert!(
                !rig.bridge.work.pending[&request]
                    .permit
                    .load(Ordering::SeqCst),
                "never revived"
            );
        });
    }

    /// A receipt database fault can't end without a restart, so a local
    /// launch that has not started is fenced at once, like a remote one: it
    /// is handed out to fail at its guard, never held.
    #[test]
    fn a_receipt_database_fault_fences_a_waiting_local_launch() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            launch_route(&mut rig, root);
            send_q(&mut rig, true);
            let request = launch_records(&rig)[0].status.request_id.clone();
            rig.bridge.work_fail();
            let launches = rig.bridge.take_remote_launches();
            assert_eq!(launches.len(), 1, "released to fail, never held");
            assert_eq!(launches[0].request_id, request);
            assert!(
                !rig.bridge.work.pending[&request]
                    .permit
                    .load(Ordering::SeqCst)
            );
            assert!(!(launches[0].guard)());
        });
    }

    /// A plain session-journal halt fences a local launch that has not
    /// started (only a restart ends the halt, and the restart drops the
    /// launch anyway): it is handed out to be refused at its guard, like
    /// every fenced launch.
    #[test]
    fn a_halted_journal_fences_a_local_launch_not_started() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            launch_route(&mut rig, root);
            send_q(&mut rig, true);
            let request = launch_records(&rig)[0].status.request_id.clone();
            rig.bridge.host.journal_mut().fail_append_of(1, false);
            let effects = rig.bridge.host.fence_principal("service:other", 0);
            rig.bridge.exec(
                effects,
                &mut Cx {
                    client: &rig.app.astation_client,
                    sessions: &mut rig.sessions,
                },
            );
            assert!(rig.bridge.host.journal_halted());
            idle(&mut rig, 350).await;
            let launches = rig.bridge.take_remote_launches();
            assert_eq!(launches.len(), 1, "released to fail, never held");
            assert_eq!(launches[0].request_id, request);
            assert!(
                !rig.bridge.work.pending[&request]
                    .permit
                    .load(Ordering::SeqCst)
            );
            assert!(!(launches[0].guard)());
        });
    }

    /// Every statement traced (`plans_scan_no_kept_table`).
    static TRACED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

    fn traced(sql: &str) {
        TRACED.lock().unwrap().push(sql.to_string());
    }

    /// Every statement a start (recovery, the reconcile of unknown
    /// outcomes), the 100 ms passes, the payload pass, a send (one that
    /// launches, one while that session's project is unknown) and a reply
    /// (with `--task`, and an identical one without) run on the work store
    /// reads the tables that keep closed records only through an index
    /// that leaves them out: no plan scans one, and beside 3000 closed
    /// records no statement takes more VM steps than beside 1000.
    #[test]
    fn a_start_a_pass_a_send_and_a_reply_scan_no_kept_table() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let cwd = launch_route(&mut rig, root);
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
            let mut launching = send_request(&["atem:atem-host/q"]);
            launching.launch = true;
            rig.bridge
                .collab_send("atem-host", &rig.sid, launching, &rig.sessions)
                .unwrap();
            let record = launch_records(&rig).remove(0);
            start_reserved(&mut rig, root, &record, &cwd).await;
            rig.bridge
                .remote_launched(&record.status.request_id, LaunchState::Started);
            let sent = rig
                .bridge
                .collab_send(
                    "atem-host",
                    &rig.sid,
                    send_request(&["atem:atem-host/q"]),
                    &rig.sessions,
                )
                .unwrap();
            let message = rig.message();
            rig.publish(&message);
            rig.until(|r| r.work(&message).turn_id.is_some()).await;
            let task = message.recipients[0].recipient_id.clone();
            let first = reply(&mut rig, &task, "the answer", &[]).unwrap();
            let again = rig
                .bridge
                .collab_reply(
                    &rig.sid,
                    crate::runtime::collab::ReplyRequest {
                        task_id: None,
                        text: "the answer".into(),
                        memory: vec![],
                        vault: vec![],
                    },
                    &rig.sessions,
                )
                .unwrap();
            assert_eq!(again.result_id, first);
            // `atem message status`: inside the session and from outside
            // any, the latest and one message.
            let sid = rig.sid.clone();
            for (caller, id) in [
                (Some(&sid), None),
                (None, None),
                (Some(&sid), Some(sent.as_str())),
                (None, Some(sent.as_str())),
            ] {
                assert!(!rig.bridge.collab_status(caller, id).unwrap().is_empty());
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
                "WHERE state='submitting'",
                "WHERE state='outcome_unknown'",
                "CROSS JOIN launches l",
                "FROM return_grants g",
                "FROM grant_dues WHERE due_ms",
                "CROSS JOIN work w ON w.id=g.task_id WHERE g.task_id=",
                "FROM work_waits WHERE due_ms",
                "FROM work_waits WHERE session_id",
                "route_id,route_revision,profile_id,profile_revision,project FROM work_waits",
                "CROSS JOIN publications p",
                "FROM resolutions WHERE session_id",
                "FROM results WHERE digest",
                "ORDER BY created_ms DESC,rowid DESC LIMIT 32",
                "FROM outbox o\n    WHERE message_id=",
                "CROSS JOIN work w ON w.id=o.id WHERE o.kind='work' ORDER BY",
                "FROM open_records o CROSS JOIN work w ON w.id=o.id\n    WHERE o.kind='work' AND",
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

    /// `n` tasks of the rig's session awaiting their result, each with a
    /// prompt of `prompt` bytes and an open return grant from that session
    /// (as `collab_accept` records them), an hour before their deadline.
    fn add_awaiting(rig: &LocalRig, n: usize, prompt: usize) {
        use crate::runtime::collab::results::{self, Origin, ReturnGrant};
        let store = rig.bridge.work.store.as_ref().unwrap();
        let control_gen = rig.bridge.host.control_gen("local");
        let tx = store.db.unchecked_transaction().unwrap();
        for _ in 0..n {
            let message = rig.message();
            let mut task = message.task(&message.recipients[0]).unwrap();
            task.expires_at = host_now().wall_ms + 3_600_000;
            task.prompt = "x".repeat(prompt);
            let record = WorkRecord {
                delegated: None,
                deadline_passed: false,
                cancel_id: None,
                list_stop: None,
                rollback_of: None,
                principal: "local".into(),
                attachment_owner: Sender::Local.owner(),
                control_gen,
                route_id: "r".into(),
                route_revision: 1,
                profile_id: "p".into(),
                profile_revision: 1,
                project: "local:project".into(),
                digest: hw::digest(b"task"),
                status: WorkStatus {
                    task_id: task.task_id.clone(),
                    receipt_id: uuid::Uuid::new_v4().to_string(),
                    state: WorkState::AwaitingResult,
                    detail: "agent submission receipt reconciled; task completion requires an explicit result".into(),
                    result: None,
                    resolved: None,
                },
                task,
                turn_id: Some("turn-0".into()),
                user_message_id: None,
                authorization_expires_at: None,
                message: None,
            };
            tx.execute(
                "INSERT INTO work(id,record,state) VALUES(?1,?2,'awaiting_result')",
                rusqlite::params![record.task.task_id, serde_json::to_string(&record).unwrap()],
            )
            .unwrap();
            results::save_grant(
                &tx,
                &ReturnGrant {
                    task_id: record.task.task_id.clone(),
                    message_id: message.message_id.clone(),
                    workflow_id: message.workflow_id.clone(),
                    origin: Origin {
                        target: record.task.target.clone(),
                        control_gen,
                        route: None,
                    },
                    recipient: record.task.target.clone(),
                    expires_at: record.task.expires_at,
                    ended: None,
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

    fn awaiting(rig: &LocalRig) -> i64 {
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .query_row(
                "SELECT count(*) FROM work WHERE state='awaiting_result'",
                [],
                |r| r.get(0),
            )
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
    /// changed reads no task awaiting its result and no return grant: beside
    /// 4,000 of them (4 KiB prompts) it runs exactly the VM steps it runs
    /// beside 500. A changed input (here: none recorded yet) checks every
    /// task again in that pass, and makes every grant due, looked at 256 a
    /// pass.
    #[test]
    fn a_pass_where_nothing_changed_does_the_same_work_beside_thousands_of_awaiting_tasks() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            // The payload pass (once a minute) is not this pass.
            rig.bridge.work.cleanup = Instant::now() + Duration::from_secs(3600);
            count_store_steps(&rig);
            add_awaiting(&rig, 500, 4096);
            drain(&mut rig);
            let fewer: Vec<u64> = (0..3).map(|_| one_pass(&mut rig).0).collect();
            add_awaiting(&rig, 3500, 4096);
            assert!(drain(&mut rig) >= 3500 / 256, "new grants, 256 a pass");
            let more: Vec<u64> = (0..3).map(|_| one_pass(&mut rig).0).collect();
            assert_eq!(fewer, more);
            assert_eq!(awaiting(&rig), 4000);
            rig.bridge.work.inputs = None;
            let (recheck, _) = one_pass(&mut rig);
            assert!(
                recheck > more[0] + 4000 * 10,
                "{recheck} steps re-check 4000 tasks"
            );
            assert!(drain(&mut rig) >= 4000 / 256 - 1);
            assert_eq!(one_pass(&mut rig).0, more[0]);
            assert_eq!(awaiting(&rig), 4000);
        });
    }

    /// Timings of a pass beside 4,096 tasks awaiting their result, with 4 KiB
    /// and 30 KiB prompts (each with an open return grant). Run in release:
    /// `cargo test --release --bin atem -- --ignored --nocapture pass_timings`.
    #[test]
    #[ignore = "a timing report, not a check"]
    fn pass_timings_beside_awaiting_tasks() {
        for prompt in [4 * 1024, 30 * 1024] {
            local_test(async |root| {
                let mut rig = LocalRig::new(root).await;
                rig.bridge.work.cleanup = Instant::now() + Duration::from_secs(3600);
                count_store_steps(&rig);
                add_awaiting(&rig, 4096, prompt);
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
                    "4096 awaiting tasks, {} KiB prompts: pass median {:?}, max {:?}; after an input change {:?}, then {} passes of at most {:?}",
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
    /// that keeps them: settled tasks, ended grants, replies, messages,
    /// accepted, refused and expired sends with their publications,
    /// launches and resolutions (to `sessions` in turn). None is open
    /// (`open_records`).
    fn add_closed_records(db: &rusqlite::Connection, n: std::ops::Range<usize>, sessions: &[&str]) {
        let tx = db.unchecked_transaction().unwrap();
        for i in n {
            let id = format!("closed-{i}");
            let settled = ["completed", "failed", "cancelled", "expired"][i % 4];
            let sent = ["accepted", "refused", "expired"][i % 3];
            let replied = ["submitted", "refused"][i % 2];
            let session = sessions[i % sessions.len()];
            for (sql, state) in [
                (
                    "INSERT INTO work(id,record,state) VALUES(?1,'{}',?2)",
                    settled,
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
                ("INSERT INTO messages(id,record) VALUES(?1,?2)", "{}"),
                (
                    "INSERT INTO outbox(message_id,envelope,state,detail,next_try_ms,created_ms)
                    VALUES(?1,'{}',?2,'',0,0)",
                    sent,
                ),
                (
                    "INSERT INTO publications(message_id,record) VALUES(?1,?2)",
                    "{}",
                ),
                ("INSERT INTO origins(message_id,record) VALUES(?1,?2)", "{}"),
                ("INSERT INTO launches(id,record) VALUES(?1,?2)", "{}"),
                (
                    "INSERT INTO resolutions(message_id,recipient_id,task_id,route_id,session_id,
                    process_gen,record) VALUES(?1,?1,?1,'r',?2,'p','{}')",
                    session,
                ),
                (
                    "INSERT INTO closed_records(kind,id,at_ms) VALUES('work',?1,0)",
                    "",
                ),
            ] {
                let params: &[&dyn rusqlite::ToSql] = if sql.contains("?2") {
                    &[&id, &state]
                } else {
                    &[&id]
                };
                tx.execute(sql, params).unwrap();
            }
        }
        tx.execute("DELETE FROM open_records WHERE id LIKE 'closed-%'", [])
            .unwrap();
        tx.commit().unwrap();
    }

    /// The local launch-on-message cap counts open launches only: with
    /// `MAX_RECORDS` launches settled a day past their deadline, a send
    /// that would launch is refused until the pass closes them.
    #[test]
    fn a_local_launch_counts_only_open_launches() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            launch_route(&mut rig, root);
            {
                let store = rig.bridge.work.store.as_ref().unwrap();
                let tx = store.db.unchecked_transaction().unwrap();
                for _ in 0..crate::runtime::host_work::MAX_RECORDS {
                    let record = LaunchRecord {
                        principal: "local".into(),
                        profile_id: "q".into(),
                        profile_revision: 1,
                        expires_at: 1,
                        digest: hw::digest(b"launch"),
                        status: LaunchStatus {
                            request_id: uuid::Uuid::new_v4().to_string(),
                            session_id: SessionId::new().to_string(),
                            process_gen: uuid::Uuid::new_v4().to_string(),
                            state: LaunchState::Failed,
                            detail: None,
                        },
                        workspace: None,
                        report: None,
                    };
                    tx.execute(
                        "INSERT INTO launches(id,record) VALUES(?1,?2)",
                        rusqlite::params![
                            record.status.request_id,
                            serde_json::to_string(&record).unwrap()
                        ],
                    )
                    .unwrap();
                }
                tx.commit().unwrap();
            }
            let message = select_message(&rig, "atem:atem-host/q");
            let origin = origin_of(&rig);
            let refused = rig
                .bridge
                .collab_accept(
                    "atem-host",
                    &message,
                    &origin,
                    collab_launch_bridge::LaunchAsk {
                        launch: true,
                        workspace: None,
                    },
                    &rig.sessions,
                    None,
                )
                .unwrap_err();
            assert!(
                refused
                    .to_string()
                    .contains("launch receipt capacity reached"),
                "{refused}"
            );
            assert_eq!(rows(&rig, "work"), 0);
            rig.bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .drop_payloads(host_now().wall_ms)
                .unwrap();
            send_q(&mut rig, true);
            assert_eq!(rows(&rig, "work"), 1);
            assert_eq!(
                crate::runtime::host_work::open_records(
                    &rig.bridge.work.store.as_ref().unwrap().db,
                    "launches"
                )
                .unwrap(),
                1
            );
        });
    }

    /// A return grant records why it ended only for an early end, its task
    /// going on: a grant whose task was cancelled records none, its sender
    /// gone or not; one whose sender left while its task waits records it.
    #[test]
    fn a_grant_records_why_it_ended_only_when_it_ended_early() {
        use crate::runtime::collab::results::{self, EarlyEnd, Origin, ReturnGrant};
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let (cancelled, waiting) = (rig.message(), rig.message());
            for message in [&cancelled, &waiting] {
                rig.publish(message);
                let task = rig.work(message);
                let mut gone = task.task.target.clone();
                gone.session_id = SessionId::new().to_string();
                let store = rig.bridge.work.store.as_ref().unwrap();
                let tx = store.db.unchecked_transaction().unwrap();
                results::save_grant(
                    &tx,
                    &ReturnGrant {
                        task_id: task.task.task_id.clone(),
                        message_id: message.message_id.clone(),
                        workflow_id: message.workflow_id.clone(),
                        origin: Origin {
                            target: gone,
                            control_gen: rig.bridge.host.control_gen("local"),
                            route: None,
                        },
                        recipient: task.task.target.clone(),
                        expires_at: message.expires_at,
                        ended: None,
                    },
                )
                .unwrap();
                tx.commit().unwrap();
            }
            rig.bridge
                .collab_cancel(None, &cancelled.recipients[0].recipient_id)
                .unwrap();
            idle(&mut rig, 300).await;
            let ended = |message: &Message| -> (String, Option<EarlyEnd>) {
                let store = rig.bridge.work.store.as_ref().unwrap();
                let state = store
                    .db
                    .query_row(
                        "SELECT state FROM return_grants WHERE task_id=?1",
                        [&message.recipients[0].recipient_id],
                        |r| r.get(0),
                    )
                    .unwrap();
                let grant = results::grant(store, &message.recipients[0].recipient_id)
                    .unwrap()
                    .unwrap();
                (state, grant.ended)
            };
            assert_eq!(ended(&cancelled), ("ended".to_string(), None));
            assert_eq!(
                ended(&waiting),
                ("ended".to_string(), Some(EarlyEnd::SenderGone))
            );
        });
    }

    /// An identical reply without `--task` after its task closed (a day
    /// past its deadline) answers as before the close: the recorded reply
    /// (`results::replied_with`), as with `--task`; another reply still
    /// finds no task.
    #[test]
    fn an_identical_reply_after_its_task_closed_answers_as_before() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let message = rig.message();
            rig.publish(&message);
            grant(&rig, &message);
            rig.until(|r| r.work(&message).turn_id.is_some()).await;
            let task = message.recipients[0].recipient_id.clone();
            let first = reply(&mut rig, &task, "the answer", &[]).unwrap();
            std::fs::write(rig.fake.join("complete"), "").unwrap();
            rig.until(|r| r.work(&message).status.state == WorkState::AwaitingResult)
                .await;
            rig.bridge
                .collab_complete(None, &task, &rig.sessions)
                .unwrap();
            let retries = |rig: &mut LocalRig| {
                let untasked = |rig: &mut LocalRig, text: &str| {
                    rig.bridge
                        .collab_reply(
                            &rig.sid,
                            crate::runtime::collab::ReplyRequest {
                                task_id: None,
                                text: text.into(),
                                memory: vec![],
                                vault: vec![],
                            },
                            &rig.sessions,
                        )
                        .map(|row| row.result_id)
                        .map_err(|e| e.to_string())
                };
                [
                    untasked(rig, "the answer"),
                    reply(rig, &task, "the answer", &[]),
                    untasked(rig, "another answer"),
                ]
            };
            let before = retries(&mut rig);
            assert_eq!(before[0], Ok(first.clone()));
            let store = rig.bridge.work.store.as_ref().unwrap();
            store
                .drop_payloads(message.expires_at + crate::runtime::host_work::PAYLOAD_RETENTION_MS)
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

    /// `[collab] send = false` is no pause: it refuses new sends and never
    /// stops a launch already accepted.
    #[test]
    fn turning_sending_off_does_not_stop_an_accepted_launch() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            launch_route(&mut rig, root);
            send_q(&mut rig, true);
            rig.bridge.work.config.collab.send = false;
            idle(&mut rig, 350).await;
            let launches = rig.bridge.take_remote_launches();
            assert_eq!(launches.len(), 1);
            assert!(
                rig.bridge.work.pending[&launches[0].request_id]
                    .permit
                    .load(Ordering::SeqCst)
            );
        });
    }

    /// A real change still fences: a route changed while paused fences the
    /// launch the moment the pause ends, before it can start.
    #[test]
    fn a_route_changed_during_a_pause_fences_the_waiting_launch() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            launch_route(&mut rig, root);
            send_q(&mut rig, true);
            let request = launch_records(&rig)[0].status.request_id.clone();
            let good = rig.bridge.work.config.clone();
            rig.bridge.work.config = Config::default();
            rig.bridge.work.config_problem = Some("expected a table".into());
            idle(&mut rig, 350).await;
            assert!(rig.bridge.take_remote_launches().is_empty());
            // The owner fixes the file, and the route has a new revision.
            let mut changed = good.clone();
            changed
                .routes
                .iter_mut()
                .find(|r| r.id == "q")
                .unwrap()
                .revision = 2;
            rig.bridge.work.config = changed;
            rig.bridge.work.config_problem = None;
            let launches = rig.bridge.take_remote_launches();
            assert_eq!(launches.len(), 1, "released to fail, never to start");
            assert!(
                !rig.bridge.work.pending[&request]
                    .permit
                    .load(Ordering::SeqCst)
            );
            assert!(!(launches[0].guard)());
        });
    }

    /// A launch that waits out a pause does not wait past its message: once
    /// that expired it is handed out to fail at its guard, not held for good.
    #[test]
    fn a_waiting_launch_whose_message_expired_is_released() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            launch_route(&mut rig, root);
            send_q(&mut rig, true);
            let request = launch_records(&rig)[0].status.request_id.clone();
            rig.bridge.work.config = Config::default();
            rig.bridge.work.config_problem = Some("expected a table".into());
            idle(&mut rig, 350).await;
            assert!(rig.bridge.take_remote_launches().is_empty());
            rig.bridge
                .work
                .pending
                .get_mut(&request)
                .unwrap()
                .expires_at = 0;
            let launches = rig.bridge.take_remote_launches();
            assert_eq!(launches.len(), 1);
            assert!(!(launches[0].guard)());
        });
    }

    /// A launch handed to the spawner re-reads `runtime.toml` at the spawn
    /// boundary, as a remote one does: a file that doesn't load, hosting
    /// switched off or a changed approval stops it.
    #[test]
    fn a_launch_under_way_stops_on_an_invalid_file_hosting_off_or_a_change() {
        use std::os::unix::fs::PermissionsExt;
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let cwd = launch_route(&mut rig, root);
            send_q(&mut rig, true);
            let launches = rig.bridge.take_remote_launches();
            assert_eq!(launches.len(), 1);
            let guard = &launches[0].guard;
            let write = |text: &str| {
                let path = root.join("runtime.toml");
                std::fs::write(&path, text).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            };
            write(&launch_toml(&cwd, 1));
            assert!(guard(), "the approved file");
            // At the spawn boundary the guard fails closed: a file that
            // doesn't load may be the edit that removes the route.
            write("not = [valid");
            assert!(!guard(), "an invalid file fences it");
            write(&launch_toml(&cwd, 1).replace("enabled = true", "enabled = false"));
            assert!(!guard(), "hosting off fences it");
            write(&launch_toml(&cwd, 1));
            assert!(guard(), "the approved file again");
            write(&launch_toml(&cwd, 2));
            assert!(!guard(), "a changed route is a change");
            write(&launch_toml(&cwd, 1).replace("launch = \"on_message\"", "launch = \"off\""));
            assert!(!guard(), "a route that no longer launches");
        });
    }

    /// A queued local task under an open return grant, as
    /// `collab_accept` records it; its id.
    fn queued_with_grant(rig: &LocalRig) -> String {
        use crate::runtime::collab::results::{self, Origin, ReturnGrant};
        let control_gen = rig.bridge.host.control_gen("local");
        let id = insert_task(
            rig,
            "local",
            control_gen,
            WorkState::Queued,
            host_now().wall_ms + 60_000,
        );
        let task = stored_record(rig, &id);
        let store = rig.bridge.work.store.as_ref().unwrap();
        let tx = store.db.unchecked_transaction().unwrap();
        results::save_grant(
            &tx,
            &ReturnGrant {
                task_id: id.clone(),
                message_id: uuid::Uuid::new_v4().to_string(),
                workflow_id: task.task.workflow_id.clone(),
                origin: Origin {
                    target: task.task.target.clone(),
                    control_gen,
                    route: None,
                },
                recipient: task.task.target.clone(),
                expires_at: task.task.expires_at,
                ended: None,
            },
        )
        .unwrap();
        tx.commit().unwrap();
        id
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

    /// `atem message cancel` ends the task's return grant in the same
    /// transaction, needs the store as a reply or a completion does
    /// (`collab_store_ready`: refused during a receipt-database fault), and
    /// a write that fails stops hosting until a restart (`work_fail`).
    #[test]
    fn a_cancel_ends_its_grant_with_the_task_and_needs_a_working_store() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let id = queued_with_grant(&rig);
            rig.bridge.collab_cancel(None, &id).unwrap();
            let task = stored_record(&rig, &id);
            assert_eq!(task.status.state, WorkState::Cancelled);
            assert_eq!(grant_state(&rig, &id), "ended", "no pass needed");

            let id = queued_with_grant(&rig);
            rig.bridge.work.error = true;
            let refused = rig.bridge.collab_cancel(None, &id).unwrap_err().to_string();
            assert!(
                refused.contains("agent hosting records are unavailable"),
                "{refused}"
            );
            assert_eq!(stored_record(&rig, &id).status.state, WorkState::Queued);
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
            assert!(rig.bridge.collab_cancel(None, &id).is_err());
            assert!(rig.bridge.work.error, "hosting stopped");
            assert_eq!(grant_state(&rig, &id), "open", "nothing half-written");
        });
    }

    /// A task whose record can't be read stops no pass and no hosting: a
    /// waiting one (not JSON, so `work_waits` has no deadline for it) and
    /// a queued one (a shape this build doesn't know) are settled once,
    /// failed with "record unreadable", their return grants ended, and the
    /// queue goes on: a local task behind them is dispatched.
    #[test]
    fn a_task_whose_record_cant_be_read_stops_no_pass() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let waiting = queued_with_grant(&rig);
            let queued = queued_with_grant(&rig);
            let db = &rig.bridge.work.store.as_ref().unwrap().db;
            db.execute(
                "UPDATE work SET state='awaiting_result',record='{not json' WHERE id=?1",
                [&waiting],
            )
            .unwrap();
            db.execute(
                "UPDATE work SET record=json_set(record,'$.status.state','nonsense') WHERE id=?1",
                [&queued],
            )
            .unwrap();
            let behind = insert_task(
                &rig,
                "local",
                rig.bridge.host.control_gen("local"),
                WorkState::Queued,
                host_now().wall_ms + 60_000,
            );
            let state = |r: &LocalRig, id: &str| -> String {
                r.bridge
                    .work
                    .store
                    .as_ref()
                    .unwrap()
                    .db
                    .query_row("SELECT state FROM work WHERE id=?1", [id], |r| r.get(0))
                    .unwrap()
            };
            rig.until(|r| state(r, &behind) == "submitted").await;
            assert!(!rig.bridge.work.error, "hosting goes on");
            for id in [&waiting, &queued] {
                assert_eq!(state(&rig, id), "failed");
                assert_eq!(grant_state(&rig, id), "ended");
            }
        });
    }

    /// A local launch the runtime refused to start (the live-session limit,
    /// a restart) fails its tasks with that cause, not with a hint at the
    /// route's directory or environment.
    #[test]
    fn a_refused_launch_says_why_in_its_tasks() {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            launch_route(&mut rig, root);
            send_q(&mut rig, true);
            let request = launch_records(&rig)[0].status.request_id.clone();
            rig.bridge
                .launch_refused(&request, "at most 16 sessions can run at once".into());
            assert_eq!(launch_records(&rig)[0].status.state, LaunchState::Failed);
            rig.until(|r| {
                r.bridge
                    .work
                    .store
                    .as_ref()
                    .unwrap()
                    .open_tasks()
                    .unwrap()
                    .first()
                    .is_some_and(|t| t.status.state == WorkState::Failed)
            })
            .await;
            let task = rig
                .bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .open_tasks()
                .unwrap()
                .remove(0);
            assert_eq!(
                task.status.detail,
                "approved route launch not started: at most 16 sessions can run at once"
            );
        });
    }

    /// The principals a store's unfinished tasks name are kept from the
    /// bridge's open on (`HostBridge::open`), before any control write: a
    /// browser principal fenced before the restart keeps its control state
    /// through another principal's control write, so its task, accepted at
    /// that generation, isn't failed.
    #[test]
    fn principals_named_by_tasks_are_kept_from_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let _profile = crate::test_profile::use_dir(dir.path());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let journal = dir.path().join("runtime/journal");
            let state = dir.path().join("runtime");
            let host = HostTarget {
                account_id: "acct".into(),
                atem_device_id: "host".into(),
                host_trust_gen: 1,
            };
            let task_id = uuid::Uuid::new_v4().to_string();
            {
                let mut bridge = HostBridge::open(&journal, None, Clock::default()).unwrap();
                // `browser:b` was fenced once; its task came after.
                let _ = bridge.host.fence_principal("browser:b", 0);
                assert_eq!(bridge.host.control_gen("browser:b"), 2);
                let store = Store::open(&state).unwrap();
                store.bind(&host).unwrap();
                store
                    .enqueue(&WorkRecord {
                        delegated: None,
                        deadline_passed: false,
                        cancel_id: None,
                        list_stop: None,
                        rollback_of: None,
                        principal: "browser:b".into(),
                        attachment_owner: String::new(),
                        control_gen: 2,
                        route_id: "r".into(),
                        route_revision: 1,
                        profile_id: "p".into(),
                        profile_revision: 1,
                        project: "local:project".into(),
                        digest: hw::digest(b"task"),
                        task: hw::WorkTask {
                            task_id: task_id.clone(),
                            workflow_id: uuid::Uuid::new_v4().to_string(),
                            target: wire::Target {
                                account_id: host.account_id.clone(),
                                atem_device_id: host.atem_device_id.clone(),
                                host_trust_gen: host.host_trust_gen,
                                session_id: SessionId::new().to_string(),
                                process_gen: uuid::Uuid::new_v4().to_string(),
                            },
                            expires_at: host_now().wall_ms + 60_000,
                            prompt: "kept".into(),
                            context: vec![],
                            attachments: vec![],
                        },
                        status: WorkStatus {
                            task_id: task_id.clone(),
                            receipt_id: uuid::Uuid::new_v4().to_string(),
                            state: WorkState::Queued,
                            detail: String::new(),
                            result: None,
                            resolved: None,
                        },
                        turn_id: None,
                        user_message_id: None,
                        authorization_expires_at: None,
                        message: None,
                    })
                    .unwrap();
            }
            let app = App::new();
            let mut sessions = BTreeMap::new();
            let mut cx = Cx {
                client: &app.astation_client,
                sessions: &mut sessions,
            };
            let mut bridge = HostBridge::open(&journal, None, Clock::default()).unwrap();
            // Another principal's control write, which forgets the browser
            // principals nothing names.
            let effects = bridge.host.fence_principal("service:other", 0);
            bridge.exec(effects, &mut cx);
            assert_eq!(bridge.host.control_gen("browser:b"), 2);
            assert!(bridge.adopt_identity(
                &Identity {
                    account_id: host.account_id.clone(),
                    atem_device_id: host.atem_device_id.clone(),
                    host_trust_gen: host.host_trust_gen,
                },
                &mut cx
            ));
            let config: Config = toml::from_str(&format!(
                r#"{head}
[[profiles]]
id = "p"
revision = 1
label = "p"
provider = "claude"
principals = ["browser:b"]
[[routes]]
id = "r"
revision = 1
profile_id = "p"
principals = ["browser:b"]
"#,
                head = rig_toml_head(dir.path())
            ))
            .unwrap();
            bridge.work.config = config;
            bridge.work.store = Some(Store::open(&state).unwrap());
            for _ in 0..3 {
                bridge.work.scheduled = Instant::now();
                bridge.work_pass(&mut cx);
            }
            let task = bridge
                .work
                .store
                .as_ref()
                .unwrap()
                .work(&task_id)
                .unwrap()
                .unwrap();
            assert_eq!(task.status.state, WorkState::Blocked, "{:?}", task.status);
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
            bridge.work.config.enabled = true;
            bridge.work.config.collab.send = true;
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

    /// The switches in `runtime.toml` pause local work; they never fence it.
    /// Only a real change of authority does. `[collab] send = false` is no
    /// pause at all: it refuses new sends, and local work goes on.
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
            bridge.work.config.enabled = true;
            bridge.work.config.collab.send = true;
            bridge.sync_local(&mut cx);
            let attachment = bridge.local_attachment().to_string();
            assert!(!attachment.is_empty());
            assert!(bridge.local_healthy());
            assert!(bridge.collab_paused().is_empty());
            let generation = bridge.host.control_gen("local");

            // Each pause, then the recovery: the same attachment, the same
            // generation, nothing fenced.
            let good = bridge.work.config.clone();
            for pause in 0..3 {
                match pause {
                    0 => bridge.work.config.enabled = false,
                    1 => {
                        bridge.work.config = Config::default();
                        bridge.work.config_problem = Some("expected a table".into());
                    }
                    _ => bridge.work.error = true,
                }
                bridge.sync_local(&mut cx);
                assert!(!bridge.local_healthy(), "pause {pause}");
                assert!(!bridge.collab_paused().is_empty(), "pause {pause}");
                assert_eq!(bridge.local_attachment(), attachment, "pause {pause}");
                assert_eq!(bridge.host.control_gen("local"), generation);
                assert_eq!(bridge.host.attachment_principal(&attachment), Some("local"));
                bridge.work.config = good.clone();
                bridge.work.config_problem = None;
                bridge.work.error = false;
                bridge.sync_local(&mut cx);
                assert!(bridge.local_healthy(), "pause {pause}");
                assert!(bridge.collab_paused().is_empty(), "pause {pause}");
                assert_eq!(bridge.local_attachment(), attachment, "pause {pause}");
                assert_eq!(bridge.host.control_gen("local"), generation);
            }

            // Sending switched off: local work goes on as it was.
            bridge.work.config.collab.send = false;
            bridge.sync_local(&mut cx);
            assert!(bridge.local_healthy());
            assert!(bridge.collab_paused().is_empty());
            assert_eq!(bridge.local_attachment(), attachment);
            assert_eq!(bridge.host.control_gen("local"), generation);
            bridge.work.config.collab.send = true;

            // A pause that began before any attachment: it comes with the
            // recovery, and still nothing was fenced.
            bridge.work.config.enabled = false;
            let mut other = identity;
            other.host_trust_gen += 1;
            assert!(bridge.adopt_identity(&other, &mut cx));
            bridge.sync_local(&mut cx);
            assert!(bridge.local_attachment().is_empty());
            let fenced = bridge.host.control_gen("local");
            assert!(fenced > generation, "a new host identity fences `local`");
            bridge.sync_local(&mut cx);
            assert_eq!(bridge.host.control_gen("local"), fenced);
            // Back with sending still off: the attachment the queued local
            // work needs comes back too.
            bridge.work.config.enabled = true;
            bridge.work.config.collab.send = false;
            bridge.sync_local(&mut cx);
            assert!(!bridge.local_attachment().is_empty());
            assert_eq!(bridge.host.control_gen("local"), fenced);
        });
    }
}
