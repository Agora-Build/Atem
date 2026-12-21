//! `host.agent_options` as the bridge serves it (designs/agent-auth.md §3,
//! §4): each profile's modes and models, a launch's report, and the
//! sign-ins `oauth` launches that found their CLI signed out wait on.
//!
//! One sign-in at a time per provider, shared only by the launches of one
//! login identity ([`LoginKey`]: the provider binary and the environment
//! entries that locate its credentials). A launch of another identity
//! waits for the one under way to end, then runs its own; it never joins.
//! Only the launcher whose launch started a sign-in, or a native manager,
//! drives it (`start`, `code`); every launcher may cancel its own launch.
//! A launch waiting on a sign-in is bound to its principal, not the channel
//! it came on: it outlives that channel, its actions and reports come over
//! any channel of its principal, and its hand-off after the sign-in waits
//! for one (Stage 2's created workspaces do the same, `create_sender`).
//! A launch nobody holds a channel for (a local or delegated one) that finds
//! its CLI signed out fails at once. Each terminal ([`sign_in::SignIn`]) is
//! driven on a thread of its own: its calls can block.
use super::*;
use crate::runtime::agent_auth;
use crate::runtime::host_work::LaunchAuth;
use crate::runtime::protocol::LaunchEnv;
use crate::runtime::sign_in::{self, SignInFailure, SignInProvider, SignInState};
use atem_client::session::agent_options::{
    self as ao, AuthCheck, Refusal, SignInAction, SignInCode, SignInKind,
};
use sha2::{Digest, Sha256};
use std::sync::mpsc;
use zeroize::Zeroizing;

/// How long a sign-in lasts from its start, `choose` included (§4 step 6).
const SIGN_IN_FOR: Duration = Duration::from_secs(10 * 60);
/// How often a sign-in's thread polls its terminal.
const POLL_EVERY: Duration = Duration::from_millis(200);

/// A waiting launch's detail when its sender's control generation moved on
/// (§H): it fails at once, `sign_in_canceled`.
pub(super) const SIGN_IN_CONTROL_CHANGED: &str = "its sender's control changed";

/// The detail of a launch with no channel-holding launcher (a local or
/// delegated one) that found its CLI signed out: `sign_in_failed`, no
/// login started that nobody could see.
pub(super) const SIGNED_OUT_UNATTENDED: &str = "the agent's CLI is signed out: sign in on the host (`claude auth login` / `codex login`) and launch again";

const NO_SIGN_IN: &str = "the launch is not signing in";
const NO_CHOICE: &str = "the sign-in is not waiting for a choice";
const NO_CODE: &str = "the sign-in is not waiting for a code";

/// A delegated sender's launch the spawn boundary's check fails while it
/// waits on its sign-in: `sign_in_expired` past its expiry on the delegated
/// clock, else `sign_in_canceled` with the check's detail (§11.6).
fn delegated_fence(detail: &'static str) -> Standing {
    if detail == crate::runtime::delegated::details::EXPIRED_BEFORE_THE_SPAWN {
        Standing::Fenced(Refusal::SignInExpired, None)
    } else {
        Standing::Fenced(Refusal::SignInCanceled, Some(detail))
    }
}

/// A failed launch's detail once its sign-in ended (`host_launch_query`).
fn ended_detail(refusal: Refusal) -> String {
    format!("the agent's sign-in ended ({})", refusal.as_str())
}

/// The refusals a sign-in ends a launch with.
fn by_sign_in(refusal: Refusal) -> bool {
    matches!(
        refusal,
        Refusal::SignInFailed
            | Refusal::SignInExpired
            | Refusal::SignInLinkRejected
            | Refusal::SignInCanceled
    )
}

/// What a launch's mode decided before its spawn (`server.rs`, after
/// [`crate::runtime::agent_auth::decide`]).
pub enum Prepared {
    /// It went on to its spawn after this check.
    Checked(AuthCheck),
    /// Refused, nothing started; a `credentials` launch's with the words
    /// of why (its launch's `detail`).
    Refused(Refusal, Option<String>),
    /// Signed out: it waits for a sign-in, nothing started.
    SignIn(Box<SignInWait>),
}

pub struct SignInWait {
    pub launch: RemoteLaunch,
    /// The agent's `oauth` environment (provider key names removed): the
    /// login runs with it.
    pub env: LaunchEnv,
    /// The provider binary the agent would run (`agent_auth::bin`); none
    /// when it isn't found.
    pub bin: Option<PathBuf>,
}

/// A launch prepared for its spawn ([`RemoteLaunch::prepare`]).
pub struct Ready {
    pub request: crate::runtime::adopt::SpawnRequest,
    pub env: LaunchEnv,
    pub decision: agent_auth::Decision,
    /// With [`agent_auth::Decision::SignIn`], the provider binary the
    /// agent would run, if found: its sign-in runs it.
    pub bin: Option<PathBuf>,
    /// A `credentials` launch let through: the account's credential, for
    /// its worker's `start` only (designs/agent-auth.md §2).
    pub credential: Option<crate::runtime::worker_protocol::WireCredential>,
    /// A `credentials` launch refused: why, in words (never a value).
    pub refused: Option<crate::runtime::cred_launch::CredRefused>,
}

impl RemoteLaunch {
    /// What the runtime does before the spawn: its directory still there,
    /// its worker request and environment in its mode with its model, and
    /// what its mode decides (designs/agent-auth.md §2): an `oauth`
    /// launch's status check runs in its workspace only when the
    /// workspace's own agent configuration loads, else in a private
    /// directory. Blocking: that check runs its provider's CLI, up to
    /// `timeout`.
    pub fn prepare(
        &self,
        workspace: crate::runtime::adopt::SpawnWorkspace,
        timeout: Duration,
    ) -> anyhow::Result<Ready> {
        self.workspace.present()?;
        let (mut request, mut env) = self.profile.launch_with(
            &self.workspace.dir,
            self.session_id.clone(),
            self.process_gen.clone(),
            self.workspace.no_repo_config,
            self.auth,
            self.model.as_deref(),
        )?;
        request.workspace = Some(workspace);
        // Its status check and login may run in a private directory: a
        // relative credential location means the workspace's, as for the
        // agent.
        if matches!(
            env.check,
            agent_auth::ModeCheck::SignIn
                | agent_auth::ModeCheck::SettingsArg
                | agent_auth::ModeCheck::Credentials
        ) {
            agent_auth::resolve_identity_paths(&mut env.env, &self.workspace.dir);
        }
        let place = agent_auth::CheckPlace {
            workspace: &self.workspace.dir,
            repo_config_loads: !self.workspace.no_repo_config,
            private: &self.private,
            managed: &self.managed,
        };
        let decision =
            agent_auth::decide(request.provider, &env, place, self.after_sign_in, timeout);
        let bin = (decision == agent_auth::Decision::SignIn)
            .then(|| agent_auth::bin(request.provider, &env.env))
            .flatten();
        // `credentials`, its settings check passed: the account's
        // credential for its workspace's project, resolved now, before the
        // spawn; a refusal spawns nothing (e2e-encryption.md "The
        // `credentials` launch mode", "Before the spawn").
        let (decision, credential, refused) = match decision {
            // A launch its guard already refuses (its sender's authority,
            // hosting, its approval; a delegated launch's fences and
            // expiry) reads no key: its spawn refuses it as before. (A
            // delegated launch's own spawn check, which marks the launch
            // let go, runs once, at the spawn.)
            agent_auth::Decision::Spawn(_)
                if self.auth == agent_auth::AuthMode::Credentials && !(self.guard)() =>
            {
                (decision, None, None)
            }
            agent_auth::Decision::Spawn(_) if self.auth == agent_auth::AuthMode::Credentials => {
                let mut rows = crate::creds::read::KeptRows::default();
                let resolved =
                    crate::runtime::cred_launch::project_of(self.workspace.project.as_deref())
                        .and_then(|project| {
                            self.creds
                                .resolve(request.provider, Some(project), &mut rows)
                        });
                match resolved {
                    Ok(credential) => {
                        request.cred_rows = rows;
                        (decision, Some(credential), None)
                    }
                    Err(refused) => (
                        agent_auth::Decision::Refuse(refused.refusal),
                        None,
                        Some(refused),
                    ),
                }
            }
            decision => (decision, None, None),
        };
        Ok(Ready {
            request,
            env: env.env,
            decision,
            bin,
            credential,
            refused,
        })
    }
}

/// A sign-in terminal as its thread drives it: [`sign_in::SignIn`], or a
/// test's script. Dropping it ends the login.
pub(super) trait Terminal: Send {
    fn poll(&mut self) -> SignInState;
    fn submit_code(&mut self, code: &str) -> anyhow::Result<()>;
}

impl Terminal for sign_in::SignIn {
    fn poll(&mut self) -> SignInState {
        sign_in::SignIn::poll(self).clone()
    }

    fn submit_code(&mut self, code: &str) -> anyhow::Result<()> {
        sign_in::SignIn::submit_code(self, code)
    }
}

/// What a login starts with.
pub(super) struct Login {
    pub provider: SignInProvider,
    pub kind: Option<SignInKind>,
    pub bin: PathBuf,
    pub env: LaunchEnv,
    /// A private directory of its own, never a workspace (§4).
    pub cwd: PathBuf,
    /// Until the sign-in's deadline.
    pub expiry: Duration,
}

pub(super) type Starter =
    Arc<dyn Fn(&Login) -> anyhow::Result<Box<dyn Terminal>> + Send + Sync + 'static>;

fn start_login(login: &Login) -> anyhow::Result<Box<dyn Terminal>> {
    let bin = login
        .bin
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("the provider binary's path is not UTF-8"))?;
    let config = sign_in::SignInConfig {
        expiry: login.expiry,
        ..Default::default()
    };
    Ok(Box::new(sign_in::SignIn::start_with(
        config,
        login.provider,
        login.kind,
        bin,
        &login.env,
        &login.cwd,
    )?))
}

/// A terminal's thread: its state as last polled, and where codes go.
/// Dropped, the thread drops the terminal, which kills the login.
struct Driver {
    view: Arc<std::sync::Mutex<SignInState>>,
    codes: mpsc::Sender<Zeroizing<String>>,
}

impl Driver {
    fn start(starter: Starter, login: Login) -> Self {
        let view = Arc::new(std::sync::Mutex::new(SignInState::Opening));
        let (codes, rx) = mpsc::channel::<Zeroizing<String>>();
        let shared = view.clone();
        let spawned = std::thread::Builder::new()
            .name("atem-sign-in".into())
            .spawn(move || drive(starter, login, rx, shared));
        let driver = Self { view, codes };
        if spawned.is_err() {
            driver.set(SignInState::Failed(SignInFailure::NoLink));
        }
        driver
    }

    /// One that couldn't start: `sign_in_failed`.
    fn failed() -> Self {
        let driver = Self {
            view: Arc::new(std::sync::Mutex::new(SignInState::Opening)),
            codes: mpsc::channel().0,
        };
        driver.set(SignInState::Failed(SignInFailure::NoLink));
        driver
    }

    fn state(&self) -> SignInState {
        self.view
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn set(&self, state: SignInState) {
        *self
            .view
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = state;
    }
}

fn drive(
    starter: Starter,
    login: Login,
    codes: mpsc::Receiver<Zeroizing<String>>,
    view: Arc<std::sync::Mutex<SignInState>>,
) {
    let set = |state: SignInState| {
        *view
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = state;
    };
    let provider = login.provider.as_str();
    let mut terminal = match starter(&login) {
        Ok(terminal) => terminal,
        Err(error) => {
            eprintln!("atem runtime: the {provider} sign-in didn't start: {error:#}");
            set(SignInState::Failed(SignInFailure::NoLink));
            return;
        }
    };
    drop(login);
    loop {
        match codes.recv_timeout(POLL_EVERY) {
            Ok(code) => {
                if terminal.submit_code(&code).is_err() {
                    // Never the code: only that it wasn't written.
                    eprintln!("atem runtime: the {provider} sign-in's code couldn't be written");
                    set(SignInState::Failed(SignInFailure::NoLink));
                    return;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            // Nothing waits on it any more: dropping the terminal ends it.
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
        let state = terminal.poll();
        let finished = state.is_finished();
        set(state);
        if finished {
            return;
        }
    }
}

/// Who may share a sign-in (I2): one provider binary whose environment
/// locates its credentials in one place ([`agent_auth::IDENTITY_NAMES`],
/// relative ones made absolute first).
#[derive(Clone, Debug, PartialEq, Eq)]
struct LoginKey {
    provider: SignInProvider,
    bin: Option<PathBuf>,
    identity: Vec<Option<String>>,
}

impl LoginKey {
    fn of(provider: SignInProvider, bin: &Option<PathBuf>, env: &LaunchEnv) -> Self {
        let value = |name: &str| {
            env.0
                .iter()
                .rev()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        };
        Self {
            provider,
            bin: bin.clone(),
            identity: agent_auth::IDENTITY_NAMES
                .iter()
                .map(|name| value(name))
                .collect(),
        }
    }
}

/// A launch a sign-in let through: its report's `sign_in`, and the kind
/// and the code's digest that sign-in last took, so a repeat of either (its
/// reply lost) is still answered with the report.
struct LetThrough {
    view: ao::SignIn,
    kind: Option<SignInKind>,
    code: Option<[u8; 32]>,
    /// The principal whose launch started that sign-in.
    owner: String,
}

/// A launch waiting for its own sign-in while another identity's runs, with
/// what its login will run with.
struct Waiter {
    key: LoginKey,
    launch: RemoteLaunch,
    env: LaunchEnv,
}

/// The sign-ins launches wait on, at most one per provider.
#[derive(Default)]
pub(super) struct SignIns {
    active: Vec<Active>,
    /// Launches whose login identity isn't the one signing in for their
    /// provider: each runs its own once that one ends, in order.
    queued: Vec<Waiter>,
    /// Launches a sign-in let through, as their reports show them
    /// (`verifying`): first `held` (their record still `signing_in`, which
    /// a restart fails) until a channel of their principal is open, then
    /// handed on while their status check runs again (their record
    /// `pending`, which a restart reads safely).
    verifying: HashMap<String, LetThrough>,
    pub(super) held: Vec<RemoteLaunch>,
    /// Tests: scripted terminals in place of logins.
    #[cfg(test)]
    pub(super) starter: Option<Starter>,
    /// Tests: principals taken as native managers of the account (the rig
    /// pins no device list to read it from).
    #[cfg(test)]
    pub(super) managers: HashSet<String>,
    /// Tests: the managed settings launches read (none: never the host's).
    #[cfg(test)]
    pub(super) managed: Vec<PathBuf>,
    /// Tests: a principal's service refusal as `service_refused` would
    /// answer it (`busy`, `forbidden`; the rig keeps no control state).
    #[cfg(test)]
    pub(super) refused: HashMap<String, &'static str>,
}

impl SignIns {
    fn starter(&self) -> Starter {
        #[cfg(test)]
        if let Some(starter) = &self.starter {
            return starter.clone();
        }
        Arc::new(start_login)
    }

    fn waiting(&mut self, request_id: &str) -> Option<&mut Active> {
        self.active
            .iter_mut()
            .find(|a| a.waiters.iter().any(|l| l.request_id == request_id))
    }

    fn queued(&self, request_id: &str) -> Option<&Waiter> {
        self.queued
            .iter()
            .find(|w| w.launch.request_id == request_id)
    }

    /// The sign-in `request_id` waits on as its report shows it to
    /// `viewer`. A launch queued behind another identity's sign-in sees
    /// `opening`, never that sign-in's link or code; so does a co-waiter of
    /// another principal than the one whose launch started the shared
    /// sign-in, while it is open or verifying (R2-1): only that principal
    /// and native managers see the link and the user code.
    fn view(&self, request_id: &str, viewer: &Viewer) -> Option<ao::SignIn> {
        if let Some(active) = self
            .active
            .iter()
            .find(|a| a.waiters.iter().any(|l| l.request_id == request_id))
        {
            return Some(viewer.shown(active.wire(), &active.owner));
        }
        if let Some(waiter) = self.queued(request_id) {
            let ahead = self
                .active
                .iter()
                .find(|a| a.key.provider == waiter.key.provider)
                .map_or_else(|| host_now().wall_ms, |a| a.expires_at);
            return Some(ao::SignIn {
                provider: waiter.key.provider.into(),
                state: ao::SignInState::Opening,
                kinds: None,
                url: None,
                domain: None,
                code: None,
                user_code: None,
                expires_at: ahead.saturating_add(SIGN_IN_FOR.as_millis() as u64),
            });
        }
        self.verifying
            .get(request_id)
            .map(|t| viewer.shown(t.view.clone(), &t.owner))
    }

    /// Whether `request_id` waits on a sign-in, or was let through by one
    /// and isn't settled yet.
    fn holds(&self, request_id: &str) -> bool {
        self.active
            .iter()
            .any(|a| a.waiters.iter().any(|l| l.request_id == request_id))
            || self.queued(request_id).is_some()
            || self.verifying.contains_key(request_id)
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.active.is_empty() && self.queued.is_empty() && self.held.is_empty()
    }
}

struct Active {
    key: LoginKey,
    began: Instant,
    expires_at: u64,
    /// The login's environment: the first waiting launch's.
    env: LaunchEnv,
    /// The login's directory: private, removed with the sign-in (§4).
    dir: tempfile::TempDir,
    /// None: Claude waiting for `start` (`choose`).
    driver: Option<Driver>,
    /// The kind the login runs with (Claude's `start`).
    kind: Option<SignInKind>,
    /// The code went to the terminal: `verifying` while it still says
    /// `open`.
    code_sent: bool,
    /// The SHA-256 of the code last written, so a repeat after a lost reply
    /// is answered and not written again (in memory only; never the code).
    last_code: Option<[u8; 32]>,
    /// The principal whose launch started it: its launcher drives it.
    owner: String,
    waiters: Vec<RemoteLaunch>,
}

impl Active {
    /// The login started (again) with `kind`: any login of it before ends,
    /// and its deadline stays the sign-in's.
    fn start(&mut self, starter: Starter, kind: Option<SignInKind>) {
        self.driver = None;
        self.kind = kind;
        self.code_sent = false;
        self.last_code = None;
        let Some(bin) = self.key.bin.clone() else {
            eprintln!(
                "atem runtime: the {} sign-in didn't start: its CLI wasn't found",
                self.key.provider.as_str()
            );
            self.driver = Some(Driver::failed());
            return;
        };
        let login = Login {
            provider: self.key.provider,
            kind,
            bin,
            env: self.env.clone(),
            cwd: self.dir.path().to_path_buf(),
            expiry: SIGN_IN_FOR.saturating_sub(self.began.elapsed()),
        };
        self.driver = Some(Driver::start(starter, login));
    }

    /// Its `sign_in` (§4) as its terminal shows it now: `choose` until a
    /// Claude `start`; a Codex link without its user code yet is still
    /// `opening`; once the code was written or the login ended,
    /// `verifying`. A link a reader would refuse is never shown: such an
    /// `open` reads as `opening`, with no link or user code, until the next
    /// pass refuses its launches for it ([`Self::ended`]). The terminal's
    /// thread sets its state on its own time, so a report can come between
    /// that thread showing the link and the pass judging it.
    fn wire(&self) -> ao::SignIn {
        let wire = self.wire_as(self.driver.as_ref().map(Driver::state).as_ref());
        if wire.valid() {
            return wire;
        }
        ao::SignIn {
            state: ao::SignInState::Opening,
            kinds: None,
            url: None,
            domain: None,
            code: None,
            user_code: None,
            ..wire
        }
    }

    /// Its `sign_in` with its terminal in `state` (none: no login yet), its
    /// link as the login printed it, unchecked.
    fn wire_as(&self, state: Option<&SignInState>) -> ao::SignIn {
        let mut wire = ao::SignIn {
            provider: self.key.provider.into(),
            state: ao::SignInState::Opening,
            kinds: None,
            url: None,
            domain: None,
            code: None,
            user_code: None,
            expires_at: self.expires_at,
        };
        let Some(state) = state else {
            wire.state = ao::SignInState::Choose;
            wire.kinds = Some(SignInKind::ALL.to_vec());
            return wire;
        };
        match state {
            SignInState::Open {
                url,
                domain,
                code_required,
                user_code,
            } => match (code_required, user_code) {
                (true, _) if self.code_sent => wire.state = ao::SignInState::Verifying,
                (true, _) => {
                    wire.state = ao::SignInState::Open;
                    wire.url = Some(url.clone());
                    wire.domain = Some((*domain).into());
                    wire.code = Some(ao::CodeEntry::Required);
                }
                (false, Some(user_code)) => {
                    wire.state = ao::SignInState::Open;
                    wire.url = Some(url.clone());
                    wire.domain = Some((*domain).into());
                    wire.code = Some(ao::CodeEntry::None);
                    wire.user_code = Some(user_code.clone());
                }
                (false, None) => {}
            },
            SignInState::Opening | SignInState::Failed(_) => {}
            SignInState::Verifying | SignInState::Exited { .. } => {
                wire.state = ao::SignInState::Verifying;
            }
        }
        wire
    }

    /// A Claude login that exited without success after its code (the code
    /// was wrong, or the CLI gave up): the sign-in waits for a new `start`,
    /// before its deadline, rather than failing its launches (M8).
    fn code_turned_down(&self) -> bool {
        self.code_sent
            && self.began.elapsed() < SIGN_IN_FOR
            && self
                .driver
                .as_ref()
                .is_some_and(|d| d.state() == SignInState::Exited { success: false })
    }

    /// How it ended, if it did: `Ok` for a login that exited 0 (its
    /// launches check their status again), else the refusal.
    fn ended(&self) -> Option<Result<(), Refusal>> {
        if self.began.elapsed() >= SIGN_IN_FOR {
            return Some(Err(Refusal::SignInExpired));
        }
        let state = self.driver.as_ref()?.state();
        match &state {
            SignInState::Exited { success: true } => Some(Ok(())),
            SignInState::Exited { success: false } => Some(Err(Refusal::SignInFailed)),
            SignInState::Failed(failure) => Some(Err(failure.refusal())),
            // A link a reader would refuse (Atem's reading of §3: printable
            // ASCII, at most 4096 bytes, its host exactly the domain) is
            // never sent: judged on this one reading of the terminal.
            SignInState::Open { .. } if !self.wire_as(Some(&state)).valid() => {
                Some(Err(Refusal::SignInLinkRejected))
            }
            _ => None,
        }
    }
}

/// Who asks for a launch's report (R2-1): a principal, and whether it is a
/// native manager holding `control`.
struct Viewer {
    principal: String,
    manager: bool,
}

impl Viewer {
    /// `sign_in` as this viewer sees a sign-in `owner`'s launch started: as
    /// it is for that principal or a manager; for anyone else, an open or
    /// verifying sign-in is `opening`, with no link, code or kinds.
    fn shown(&self, mut sign_in: ao::SignIn, owner: &str) -> ao::SignIn {
        if self.manager || self.principal == owner {
            return sign_in;
        }
        if matches!(
            sign_in.state,
            ao::SignInState::Open | ao::SignInState::Verifying
        ) {
            sign_in.state = ao::SignInState::Opening;
            sign_in.kinds = None;
            sign_in.url = None;
            sign_in.domain = None;
            sign_in.code = None;
            sign_in.user_code = None;
        }
        sign_in
    }
}

fn invalid(detail: &'static str) -> HostWorkError {
    HostWorkError {
        code: "invalid_request",
        detail: Some(detail.into()),
    }
}

/// How a launch bound to its sign-in stands (I1): its principal's control
/// generation, its profile's approval and its expiry, and the channel of
/// its principal it would go on now.
enum Standing {
    /// Fenced: its refusal (`sign_in_canceled`, or `sign_in_expired` for a
    /// delegated launch past its expiry on the delegated clock) and the
    /// detail its failure carries.
    Fenced(Refusal, Option<&'static str>),
    /// Not fenced, no channel of its principal open: it waits for one.
    Away,
    /// Not fenced, its principal's current authority on this channel.
    On(String),
    /// A delegated sender's launch the spawn boundary's check doesn't fail:
    /// no channel is a condition (design I.4.3, "Launches").
    Free,
}

/// Why a launch stops waiting on its sign-in this pass.
enum Stop {
    /// Its record went (another identity's store): nothing to say.
    Gone,
    Refused(Refusal, Option<&'static str>),
}

impl HostBridge {
    /// `host_agent_options`: the profiles `host_profiles` lists to `a`, in
    /// its order, each with its modes and models.
    pub(super) fn agent_options(&self, a: &Sender) -> Result<ResultBody, HostWorkError> {
        let options = self
            .work
            .config
            .profiles
            .iter()
            .filter(|p| self.profile_allowed(p, a, true))
            .map(Profile::agent_option)
            .collect();
        hw::agent_options_result(options).map_err(|why| {
            eprintln!("atem runtime: host_agent_options answered busy: {why}");
            "busy".into()
        })
    }

    /// The root of Atem's private directories for the sign-ins' logins and
    /// the status checks kept out of a workspace (`<runtime>/sign-in`).
    pub(super) fn sign_in_root(&self) -> PathBuf {
        self.dir.parent().unwrap_or(&self.dir).join("sign-in")
    }

    /// What resolves a `credentials` launch's credential and its session's
    /// refreshes (`cred_launch`).
    pub fn cred_resolver(&self) -> crate::runtime::cred_launch::Resolver {
        self.work.creds.clone()
    }

    /// A launch handed out whose spawn boundary said to wait (a delegated
    /// launch's check, or a `credentials` launch whose refused guard kept
    /// its key unread, `adopt::NotSpawned::Wait`): out of the launcher's
    /// hands, queued again to be prepared again; nothing when it was fenced
    /// meanwhile (its pending entry gone).
    pub fn launch_again(&mut self, launch: RemoteLaunch) {
        self.start_view().forget_launch(&launch.request_id);
        if self.work.pending.contains_key(&launch.request_id) {
            self.work.launches.push_back(launch);
        }
    }

    /// Whether a `credentials` session launched with `profile` may still
    /// hold a key (each refresh asks): hosting is on (`runtime.toml`
    /// loads, `enabled`), the profile is still there listing
    /// `credentials`, and a device list is pinned and opens. Its launcher's
    /// own later authority isn't asked (the design's refresh re-checks the
    /// account's Credentials and the cred agent, not who launched).
    pub fn credentials_allowed(&self, profile: Option<&str>) -> bool {
        self.work.config.enabled
            && self.work.config_problem.is_none()
            && self.list_pinned()
            && profile
                .and_then(|id| self.work.config.profile(id))
                .is_some_and(|p| {
                    p.auth_modes()
                        .contains(&crate::runtime::agent_auth::AuthMode::Credentials)
                })
    }

    /// The managed settings a launch's settings check reads
    /// ([`agent_auth::managed_settings`]; tests: the bridge's own list,
    /// none unless a test sets it, R2-2).
    pub(super) fn managed_settings(&self) -> Vec<PathBuf> {
        #[cfg(test)]
        return self.work.sign_ins.managed.clone();
        #[cfg(not(test))]
        agent_auth::managed_settings()
    }

    /// Whether `a` is a native manager of the account holding `control`: it
    /// follows and drives any launch's sign-in.
    fn sign_in_manager(&mut self, a: &Sender) -> bool {
        let Some(authority) = a.remote().filter(|a| a.allows(Need::Control)) else {
            return false;
        };
        #[cfg(test)]
        if self.work.sign_ins.managers.contains(&authority.name()) {
            return true;
        }
        let authority = authority.clone();
        self.r9_call(|_, parts| crate::session_protocol::r9::native_manager(parts, &authority))
    }

    /// `request_id`'s launch as `a` may follow it here: as
    /// `host_launch_query` lets it (its launcher), or, for a native manager
    /// holding `control`, while the launch is signing in or once its
    /// sign-in ended it (I4; the actions' rule). Anyone else, an unknown
    /// launch included, is `forbidden` with no detail.
    fn sign_in_launch(
        &mut self,
        a: &Sender,
        request_id: &str,
    ) -> Result<LaunchRecord, HostWorkError> {
        match self.queryable_launch(a, request_id) {
            Ok(record) => return Ok(record),
            Err(error) if error.code == "busy" => return Err(error),
            Err(_) => {}
        }
        if !self.sign_in_manager(a) {
            return Err("forbidden".into());
        }
        let store = self.work.store.as_ref().ok_or("busy")?;
        let record = store
            .launch(request_id)
            .map_err(crate::runtime::store_busy::store_busy("launch"))?
            .ok_or("forbidden")?;
        let ended_by_sign_in = record
            .report
            .as_ref()
            .and_then(|r| r.refusal)
            .is_some_and(by_sign_in);
        if !self.work.sign_ins.holds(request_id) && !ended_by_sign_in {
            return Err("forbidden".into());
        }
        Ok(record)
    }

    /// `host_launch_report`: to whoever may query the launch, and to a
    /// native manager (holding `control`) for a launch signing in.
    pub(super) fn launch_report(
        &mut self,
        a: &Sender,
        request_id: &str,
    ) -> Result<ResultBody, HostWorkError> {
        let record = self.sign_in_launch(a, request_id)?;
        let viewer = self.viewer(a);
        self.report_result(&record, &viewer)
    }

    /// `a` as the report path sees it (R2-1).
    fn viewer(&mut self, a: &Sender) -> Viewer {
        Viewer {
            principal: a.name(),
            manager: self.sign_in_manager(a),
        }
    }

    /// Launch `p`'s own deadline as the wall clock reads it: a delegated
    /// sender's is on the delegated clock, so it is now plus what remains
    /// there (with no reading of it, as sent).
    fn launch_deadline(&self, p: &PendingLaunch) -> u64 {
        let now_d = self.start_view().now_d_ms;
        match (&p.delegated, now_d) {
            (Some(d), Some(now_d)) => host_now()
                .wall_ms
                .saturating_add(d.launch.expires_at.saturating_sub(now_d)),
            _ => p.expires_at,
        }
    }

    fn report_result(
        &self,
        record: &LaunchRecord,
        viewer: &Viewer,
    ) -> Result<ResultBody, HostWorkError> {
        let id = &record.status.request_id;
        // Never past the launch's own `expires_at` (§4 step 6).
        let sign_in = (record.status.state == LaunchState::Starting)
            .then(|| self.work.sign_ins.view(id, viewer))
            .flatten()
            .map(|mut sign_in| {
                if let Some(p) = self.work.pending.get(id) {
                    sign_in.expires_at = sign_in.expires_at.min(self.launch_deadline(p));
                }
                sign_in
            });
        let mut report = record.report(sign_in.clone());
        // Let through by its sign-in, its status check running again.
        if let Some(sign_in) = sign_in
            && report.auth.check == AuthCheck::Pending
        {
            report.auth.check = AuthCheck::SigningIn;
            report.sign_in = Some(sign_in);
        }
        hw::launch_report_result(report).map_err(|why| {
            eprintln!("atem runtime: launch {id}'s report answered busy: {why}");
            "busy".into()
        })
    }

    /// `host_launch_sign_in` (§3, §4): from the launch's launcher (as
    /// `host_launch_query` allows it, over any channel of its principal) or
    /// a native manager holding `control`. `start` and `code` drive the
    /// sign-in only for the launcher whose launch started it, or a manager
    /// (a co-waiter's are `forbidden`); `cancel` fails only the launch
    /// named. A repeat of the last `start` or `code` (a reply lost) is
    /// answered with the report and does nothing again, and so is a
    /// `cancel` of a launch it already canceled; a `start` after a code
    /// asks for the login again. Any other action the sign-in can't take
    /// now, or a launch waiting for none, is `invalid_request`. Answers the
    /// launch's report.
    pub(super) fn launch_sign_in(
        &mut self,
        a: &Sender,
        request_id: &str,
        action: SignInAction,
        kind: Option<SignInKind>,
        code: Option<&SignInCode>,
    ) -> Result<ResultBody, HostWorkError> {
        let record = self.sign_in_launch(a, request_id)?;
        match action {
            SignInAction::Cancel => self.sign_in_cancel(&record)?,
            SignInAction::Start => {
                let kind = kind.ok_or(invalid("start needs a kind"))?;
                self.sign_in_start(a, request_id, kind)?;
            }
            SignInAction::Code => {
                let code = code.ok_or(invalid(NO_CODE))?;
                self.sign_in_code(a, request_id, code)?;
            }
        }
        let store = self.work.store.as_ref().ok_or("busy")?;
        let record = store
            .launch(request_id)
            .map_err(crate::runtime::store_busy::store_busy("launch"))?
            .ok_or("forbidden")?;
        let viewer = self.viewer(a);
        self.report_result(&record, &viewer)
    }

    /// Whether `a` drives the sign-in `request_id` waits on: the principal
    /// whose launch started it, or a native manager.
    fn drives(&mut self, a: &Sender, request_id: &str) -> bool {
        let owner = self
            .work
            .sign_ins
            .waiting(request_id)
            .map(|active| active.owner.clone());
        owner.is_some_and(|owner| owner == a.name()) || self.sign_in_manager(a)
    }

    fn sign_in_start(
        &mut self,
        a: &Sender,
        request_id: &str,
        kind: SignInKind,
    ) -> Result<(), HostWorkError> {
        if self.work.sign_ins.waiting(request_id).is_none() {
            let sign_ins = &self.work.sign_ins;
            if sign_ins.queued(request_id).is_some() {
                return Err(invalid(NO_CHOICE));
            }
            // Its sign-in let it through: the same `start` again is answered
            // with the report.
            let owner = sign_ins
                .verifying
                .get(request_id)
                .filter(|through| through.kind == Some(kind))
                .map(|through| through.owner.clone());
            return match owner {
                Some(owner) if owner == a.name() || self.sign_in_manager(a) => Ok(()),
                Some(_) => Err("forbidden".into()),
                None => Err(invalid(NO_SIGN_IN)),
            };
        }
        if !self.drives(a, request_id) {
            return Err("forbidden".into());
        }
        let starter = self.work.sign_ins.starter();
        let active = self
            .work
            .sign_ins
            .waiting(request_id)
            .expect("checked above");
        if active.key.provider != SignInProvider::Claude {
            return Err(invalid(NO_CHOICE));
        }
        match (&active.driver, active.code_sent) {
            (None, _) => active.start(starter, Some(kind)),
            // After its code: the login asked for again (the code was
            // wrong, or the CLI waits on), its deadline unchanged.
            (Some(_), true) => {
                eprintln!("atem runtime: the claude sign-in's login starts again");
                active.start(starter, Some(kind));
            }
            // The same `start` again, its reply lost: nothing more to do.
            (Some(_), false) if active.kind == Some(kind) => {}
            (Some(_), false) => return Err(invalid(NO_CHOICE)),
        }
        Ok(())
    }

    fn sign_in_code(
        &mut self,
        a: &Sender,
        request_id: &str,
        code: &SignInCode,
    ) -> Result<(), HostWorkError> {
        let digest: [u8; 32] = Sha256::digest(code.as_str().as_bytes()).into();
        if self.work.sign_ins.waiting(request_id).is_none() {
            let sign_ins = &self.work.sign_ins;
            if sign_ins.queued(request_id).is_some() {
                return Err(invalid(NO_CODE));
            }
            // Its sign-in let it through: the same code again is answered
            // with the report.
            let owner = sign_ins
                .verifying
                .get(request_id)
                .filter(|through| through.code == Some(digest))
                .map(|through| through.owner.clone());
            return match owner {
                Some(owner) if owner == a.name() || self.sign_in_manager(a) => Ok(()),
                Some(_) => Err("forbidden".into()),
                None => Err(invalid(NO_SIGN_IN)),
            };
        }
        if !self.drives(a, request_id) {
            return Err("forbidden".into());
        }
        let active = self
            .work
            .sign_ins
            .waiting(request_id)
            .expect("checked above");
        // The same code again, its reply lost: never written twice.
        if active.code_sent && active.last_code == Some(digest) {
            return Ok(());
        }
        let waits = !active.code_sent
            && active.driver.as_ref().is_some_and(|d| {
                matches!(
                    d.state(),
                    SignInState::Open {
                        code_required: true,
                        ..
                    }
                )
            });
        let driver = active.driver.as_ref().filter(|_| waits);
        let Some(driver) = driver else {
            return Err(invalid(NO_CODE));
        };
        if driver
            .codes
            .send(Zeroizing::new(code.as_str().to_owned()))
            .is_err()
        {
            return Err(invalid(NO_CODE));
        }
        active.code_sent = true;
        active.last_code = Some(digest);
        Ok(())
    }

    /// `cancel`: the launch named fails `sign_in_canceled`, whatever it
    /// waits on; the login ends with the last launch waiting on it.
    fn sign_in_cancel(&mut self, record: &LaunchRecord) -> Result<(), HostWorkError> {
        let id = record.status.request_id.as_str();
        let sign_ins = &mut self.work.sign_ins;
        let before = (sign_ins.queued.len(), sign_ins.held.len());
        let mut found = false;
        for active in &mut sign_ins.active {
            let waiting = active.waiters.len();
            active.waiters.retain(|l| l.request_id != id);
            found |= active.waiters.len() != waiting;
        }
        sign_ins.queued.retain(|w| w.launch.request_id != id);
        sign_ins.held.retain(|l| l.request_id != id);
        found |= before != (sign_ins.queued.len(), sign_ins.held.len());
        if !found {
            // Canceled already (its reply lost): the report says so.
            let canceled = record
                .report
                .as_ref()
                .is_some_and(|r| r.refusal == Some(Refusal::SignInCanceled));
            return if canceled {
                Ok(())
            } else {
                Err(invalid(NO_SIGN_IN))
            };
        }
        sign_ins.verifying.remove(id);
        // The last one waiting: the login ends with it.
        sign_ins.active.retain(|a| !a.waiters.is_empty());
        self.sign_in_refused(id, Refusal::SignInCanceled, None);
        self.start_queued();
        Ok(())
    }

    /// What `request_id`'s launch decided before its spawn. `true`: it
    /// waits for a sign-in (or failed for want of one, or its credential:
    /// failed with its detail), nothing more to report of it now.
    pub fn launch_prepared(&mut self, request_id: &str, outcome: Prepared) -> bool {
        self.work.sign_ins.verifying.remove(request_id);
        match outcome {
            Prepared::Checked(check) => self.update_report(request_id, |r| r.checked(check)),
            Prepared::Refused(refusal, detail) => {
                self.update_report(request_id, |r| r.refused(refusal));
                eprintln!(
                    "atem runtime: launch {request_id} refused before its spawn: {}",
                    refusal.as_str()
                );
                // A `credentials` refusal says why in its launch's
                // `detail` too (`host_launch_query`).
                if let Some(detail) = detail {
                    self.launch_refused(request_id, detail);
                    return true;
                }
            }
            Prepared::SignIn(wait) => {
                self.launch_signs_in(*wait);
                return true;
            }
        }
        false
    }

    /// `wait`'s launch found its CLI signed out (§4). A launch with no
    /// channel behind it (a local launch, a local route's launch on message,
    /// a host sender's launch on message) fails at once (I4'). Any other,
    /// one that came over a channel (a delegated sender's included), waits
    /// on its provider's sign-in: the one under way for its login identity,
    /// or, with another identity's under way, its own once that ends; else
    /// its own starts now (Codex's login at once; Claude's once a `start`
    /// chooses its kind).
    fn launch_signs_in(&mut self, wait: SignInWait) {
        let SignInWait { launch, env, bin } = wait;
        let id = launch.request_id.clone();
        let Some(p) = self.work.pending.get_mut(&id) else {
            return;
        };
        if p.local_route.is_some() || p.principal == "local" || p.attachment.is_empty() {
            self.update_report(&id, |r| r.refused(Refusal::SignInFailed));
            eprintln!(
                "atem runtime: launch {id} failed: its agent's CLI is signed out and no \
                 channel of its sender can sign it in"
            );
            self.launch_refused(&id, SIGNED_OUT_UNATTENDED.into());
            return;
        }
        p.signing_in = true;
        self.update_report(&id, |r| r.checked(AuthCheck::SigningIn));
        if self.work.error {
            return;
        }
        // Fenced while its check ran: from here it is bound to its
        // principal (I1), so the channel it came on closing meanwhile no
        // longer fences it; whatever else did still does. (A delegated
        // launch's channel never fenced it.)
        let paused = self.work.config_problem.is_some();
        if let Some(p) = self.work.pending.get(&id)
            && p.delegated.is_none()
            && !p.permit.load(Ordering::SeqCst)
            && host_now().wall_ms < p.expires_at
            && !matches!(self.sign_in_standing(&id, paused), Standing::Fenced(..))
            && let Some(p) = self.work.pending.get(&id)
        {
            p.permit.store(true, Ordering::SeqCst);
        }
        let Some(provider) = SignInProvider::parse(&launch.profile.provider) else {
            self.sign_in_refused(&id, Refusal::SignInFailed, None);
            return;
        };
        eprintln!(
            "atem runtime: launch {id} waits for its agent's {} sign-in",
            provider.as_str()
        );
        let key = LoginKey::of(provider, &bin, &env);
        let sign_ins = &mut self.work.sign_ins;
        if let Some(active) = sign_ins.active.iter_mut().find(|a| a.key == key) {
            active.waiters.push(launch);
            return;
        }
        let waiter = Waiter { key, launch, env };
        if sign_ins.active.iter().any(|a| a.key.provider == provider) {
            sign_ins.queued.push(waiter);
            return;
        }
        self.begin_sign_in(waiter);
    }

    /// `waiter`'s own sign-in, started: in a private directory of its own,
    /// Codex's login at once. One that can't start fails its launch.
    fn begin_sign_in(&mut self, waiter: Waiter) {
        let id = waiter.launch.request_id.clone();
        let Some(owner) = self.work.pending.get(&id).map(|p| p.principal.clone()) else {
            return;
        };
        let dir = match agent_auth::private_dir(&self.sign_in_root()) {
            Ok(dir) => dir,
            Err(error) => {
                eprintln!(
                    "atem runtime: launch {id}'s sign-in has no directory to run in: {error}"
                );
                self.sign_in_refused(&id, Refusal::SignInFailed, None);
                return;
            }
        };
        let starter = self.work.sign_ins.starter();
        let Waiter { key, launch, env } = waiter;
        let mut active = Active {
            key,
            began: Instant::now(),
            expires_at: host_now()
                .wall_ms
                .saturating_add(SIGN_IN_FOR.as_millis() as u64),
            env,
            dir,
            driver: None,
            kind: None,
            code_sent: false,
            last_code: None,
            owner,
            waiters: vec![launch],
        };
        if active.key.provider == SignInProvider::Codex {
            active.start(starter, None);
        }
        self.work.sign_ins.active.push(active);
    }

    /// Queued launches whose provider no longer signs in: the first one's
    /// own sign-in starts, the others of its login identity with it.
    fn start_queued(&mut self) {
        loop {
            let sign_ins = &mut self.work.sign_ins;
            let Some(at) = sign_ins.queued.iter().position(|w| {
                !sign_ins
                    .active
                    .iter()
                    .any(|a| a.key.provider == w.key.provider)
            }) else {
                return;
            };
            let first = sign_ins.queued.remove(at);
            let (joining, rest): (Vec<Waiter>, Vec<Waiter>) = std::mem::take(&mut sign_ins.queued)
                .into_iter()
                .partition(|w| w.key == first.key);
            sign_ins.queued = rest;
            let id = first.launch.request_id.clone();
            eprintln!("atem runtime: launch {id}'s own sign-in starts");
            self.begin_sign_in(first);
            if let Some(active) = self
                .work
                .sign_ins
                .active
                .iter_mut()
                .find(|a| a.waiters.iter().any(|l| l.request_id == id))
            {
                active.waiters.extend(joining.into_iter().map(|w| w.launch));
            } else {
                // Its sign-in couldn't start: the same for the others.
                for waiter in joining {
                    self.sign_in_refused(&waiter.launch.request_id, Refusal::SignInFailed, None);
                }
            }
        }
    }

    /// How `request_id`'s launch, bound to its sign-in, stands now (I1).
    /// A delegated sender's launch by the delegated launch rules (I4'):
    /// hosting §5's fences, then the spawn boundary's check, a reason that
    /// can clear keeping it waiting, one that can't fencing it; never its
    /// control generation, nor a channel. Any other is fenced when its
    /// principal's control generation moved on, its profile is no longer
    /// approved, or a channel of its principal is open whose current
    /// authority no longer allows the profile or is revoked (a service's
    /// control state `forbidden`); a channel whose authority is only `busy`
    /// for now (the control state unchecked) counts as none, as for a
    /// created workspace's launch. Else the channel it goes on, the one it
    /// came on first (none open: it waits for one, its expiry still
    /// counting). While `runtime.toml` doesn't load, the approval is
    /// compared once it does.
    fn sign_in_standing(&mut self, request_id: &str, paused: bool) -> Standing {
        let Some(p) = self.work.pending.get(request_id) else {
            return Standing::Fenced(Refusal::SignInCanceled, None);
        };
        // A receipt database fault: hosting is off until a restart.
        if self.work.error {
            return Standing::Fenced(Refusal::SignInCanceled, None);
        }
        if p.delegated.is_some() {
            if !p.permit.load(Ordering::SeqCst) || self.delegated_launch_fenced(paused) {
                return Standing::Fenced(Refusal::SignInCanceled, None);
            }
            return match self.delegated_verdict(request_id, paused) {
                Some(delegated_launches::Handout::Fail(detail)) => delegated_fence(detail),
                _ => Standing::Free,
            };
        }
        if self.host.control_gen(&p.principal) != p.control_gen {
            return Standing::Fenced(Refusal::SignInCanceled, Some(SIGN_IN_CONTROL_CHANGED));
        }
        let (principal, came_on, profile) =
            (p.principal.clone(), p.attachment.clone(), p.profile.clone());
        let approved = paused
            || self.hosting_enabled() && self.work.config.profile(&profile.id) == Some(&profile);
        if !approved {
            return Standing::Fenced(Refusal::SignInCanceled, None);
        }
        let attachments: Vec<String> = std::iter::once(came_on)
            .chain(self.work_attachments())
            .collect();
        let mut fenced = false;
        for attachment in attachments {
            let Some(a) = self.work_authority(&attachment) else {
                continue;
            };
            if a.name() != principal {
                continue;
            }
            match self.sign_in_service_refused(&a) {
                Ok(()) if paused || self.profile_allowed(&profile, &a, true) => {
                    return Standing::On(attachment);
                }
                // Busy for now (its control state unchecked): no channel
                // yet, never a fence.
                Err(refusal) if refusal.code == "busy" => {}
                _ => fenced = true,
            }
        }
        match fenced {
            true => Standing::Fenced(Refusal::SignInCanceled, None),
            false => Standing::Away,
        }
    }

    /// `service_refused` for a launch bound to its sign-in (tests: the
    /// rig's refusals first).
    fn sign_in_service_refused(&self, a: &Sender) -> Result<(), HostWorkError> {
        #[cfg(test)]
        if let Some(code) = self.work.sign_ins.refused.get(&a.name()) {
            return Err((*code).into());
        }
        self.service_refused(a)
    }

    /// Fences a launch bound to its sign-in (`work_fence_launches`): on its
    /// principal, never the channel it came on (I1). Its permit is taken,
    /// or it is bound to the channel it would go on now.
    pub(super) fn fence_sign_in_launch(&mut self, request_id: &str, paused: bool) {
        let expired = self
            .work
            .pending
            .get(request_id)
            .is_none_or(|p| host_now().wall_ms >= p.expires_at);
        let standing = match expired {
            true => Standing::Fenced(Refusal::SignInExpired, None),
            false => self.sign_in_standing(request_id, paused),
        };
        let Some(p) = self.work.pending.get_mut(request_id) else {
            return;
        };
        match standing {
            Standing::Fenced(..) => p.permit.store(false, Ordering::SeqCst),
            Standing::Away | Standing::Free => {}
            Standing::On(attachment) => p.attachment = attachment,
        }
    }

    /// The principals of the launches bound to their sign-ins (their
    /// control states kept meanwhile: `SessionHost::keep_principals`).
    pub(super) fn sign_in_principals(&self) -> Vec<String> {
        self.work
            .pending
            .values()
            .filter(|p| p.signing_in)
            .map(|p| p.principal.clone())
            .collect()
    }

    /// Each pass: launches waiting on a sign-in (or let through and held)
    /// past their own `expires_at` are `sign_in_expired` (the fence also
    /// stops them, so this comes first; a delegated sender's only by the
    /// delegated launch rules, on the delegated clock), those whose
    /// sender's control changed `sign_in_canceled` at once ("its sender's
    /// control changed"), those otherwise fenced (`permit`)
    /// `sign_in_canceled`; a sign-in that ended lets its launches through (a
    /// login that exited 0), or refuses them; a Claude code turned down
    /// waits for a new `start`. A sign-in nobody waits on any more ends, and
    /// the next identity's starts. A launch let through is handed on to its
    /// status check again once a channel of its principal is open.
    pub(super) fn sign_in_pass(&mut self) {
        {
            let pending = &self.work.pending;
            self.work
                .sign_ins
                .verifying
                .retain(|id, _| pending.contains_key(id));
        }
        let s = &self.work.sign_ins;
        if s.active.is_empty() && s.queued.is_empty() && s.held.is_empty() {
            return;
        }
        let wall = host_now().wall_ms;
        let mut refused: Vec<(String, Refusal, Option<&'static str>)> = Vec::new();
        let mut through = Vec::new();
        // The delegated senders' launches waiting: what their check says
        // now, by the delegated launch rules (I4').
        let paused = self.work.config_problem.is_some();
        let delegated: HashMap<String, Standing> = self
            .work
            .pending
            .iter()
            .filter(|(_, p)| p.signing_in && p.delegated.is_some())
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>()
            .into_iter()
            .map(|id| {
                let standing = match self.delegated_verdict(&id, paused) {
                    Some(delegated_launches::Handout::Fail(detail)) => delegated_fence(detail),
                    _ => Standing::Free,
                };
                (id, standing)
            })
            .collect();
        {
            let host = &self.host;
            let work = &mut self.work;
            let pending = &work.pending;
            let judge = |id: &str| -> Option<Stop> {
                let Some(p) = pending.get(id) else {
                    return Some(Stop::Gone);
                };
                // A delegated sender's expires on the delegated clock only,
                // through its check (`expired before the spawn`).
                if p.delegated.is_none() && wall >= p.expires_at {
                    Some(Stop::Refused(Refusal::SignInExpired, None))
                } else if let Some(Standing::Fenced(refusal, detail)) = delegated.get(id) {
                    Some(Stop::Refused(*refusal, *detail))
                } else if p.delegated.is_none() && host.control_gen(&p.principal) != p.control_gen {
                    Some(Stop::Refused(
                        Refusal::SignInCanceled,
                        Some(SIGN_IN_CONTROL_CHANGED),
                    ))
                } else if !p.permit.load(Ordering::SeqCst) {
                    Some(Stop::Refused(Refusal::SignInCanceled, None))
                } else {
                    None
                }
            };
            let mut keep = |launch: &RemoteLaunch| match judge(&launch.request_id) {
                None => true,
                Some(Stop::Gone) => false,
                Some(Stop::Refused(refusal, detail)) => {
                    refused.push((launch.request_id.clone(), refusal, detail));
                    false
                }
            };
            let sign_ins = &mut work.sign_ins;
            for active in &mut sign_ins.active {
                active.waiters.retain(&mut keep);
            }
            sign_ins.queued.retain(|w| keep(&w.launch));
            sign_ins.held.retain(&mut keep);
            sign_ins.active.retain_mut(|active| {
                if active.waiters.is_empty() {
                    return false;
                }
                if active.code_turned_down() {
                    eprintln!(
                        "atem runtime: the claude sign-in's code didn't sign it in; it waits for \
                         a new start"
                    );
                    active.driver = None;
                    active.code_sent = false;
                    active.last_code = None;
                    active.kind = None;
                    return true;
                }
                match active.ended() {
                    None => true,
                    Some(Ok(())) => {
                        let mut view = active.wire();
                        view.state = ao::SignInState::Verifying;
                        view.kinds = None;
                        let (kind, code) = (active.kind, active.last_code);
                        let owner = active.owner.clone();
                        through.extend(active.waiters.drain(..).map(|l| {
                            let (view, owner) = (view.clone(), owner.clone());
                            let through = LetThrough {
                                view,
                                kind,
                                code,
                                owner,
                            };
                            (l, through)
                        }));
                        false
                    }
                    Some(Err(refusal)) => {
                        refused.extend(
                            active
                                .waiters
                                .drain(..)
                                .map(|l| (l.request_id, refusal, None)),
                        );
                        false
                    }
                }
            });
        }
        for (id, refusal, detail) in refused {
            self.sign_in_refused(&id, refusal, detail);
        }
        for (launch, verifying) in through {
            self.work
                .sign_ins
                .verifying
                .insert(launch.request_id.clone(), verifying);
            self.work.sign_ins.held.push(launch);
        }
        self.start_queued();
        self.hand_on_signed_in();
    }

    /// Launches a sign-in let through, handed on to their status check
    /// again over their principal's current channel; none open: they wait
    /// for one (until their expiry, `sign_in_expired`). One fenced on its
    /// principal meanwhile is `sign_in_canceled`.
    fn hand_on_signed_in(&mut self) {
        let paused = self.work.config_problem.is_some();
        let held = std::mem::take(&mut self.work.sign_ins.held);
        for mut launch in held {
            let id = launch.request_id.clone();
            let attachment = match self.sign_in_standing(&id, paused) {
                Standing::Away => {
                    self.work.sign_ins.held.push(launch);
                    continue;
                }
                Standing::Fenced(refusal, detail) => {
                    self.sign_in_refused(&id, refusal, detail);
                    continue;
                }
                Standing::On(attachment) => Some(attachment),
                Standing::Free => None,
            };
            // Handed on: from here the ordinary launch rules fence it (its
            // attachment's for a launch over a channel, the delegated ones
            // for a delegated sender's), no longer its sign-in's (m1).
            if let Some(p) = self.work.pending.get_mut(&id) {
                p.signing_in = false;
                if let Some(attachment) = attachment {
                    p.attachment = attachment;
                }
                if let Some(d) = p.delegated.as_mut() {
                    d.signed_in();
                }
            }
            // `pending` until its check runs: what a restart reads safely.
            self.update_report(&id, |r| r.checked(AuthCheck::Pending));
            launch.after_sign_in = true;
            self.work.launches.push_back(launch);
        }
    }

    /// `request_id`'s sign-in ended without signing it in: it failed,
    /// nothing started, its report says why, and its record's detail
    /// (`detail`, else "the agent's sign-in ended (<refusal>)").
    fn sign_in_refused(&mut self, request_id: &str, refusal: Refusal, detail: Option<&str>) {
        let name = refusal.as_str();
        self.work.sign_ins.verifying.remove(request_id);
        self.update_report(request_id, |r| r.refused(refusal));
        eprintln!("atem runtime: launch {request_id} failed: its agent's sign-in ended ({name})");
        let detail = detail.map_or_else(|| ended_detail(refusal), str::to_string);
        self.launch_refused(request_id, detail);
    }

    /// `f` on a pending launch's stored report (one from before reports
    /// has none: left as it is).
    fn update_report(&mut self, request_id: &str, f: impl FnOnce(&mut LaunchAuth)) {
        if !self.work.pending.contains_key(request_id) {
            return;
        }
        let Some(store) = self.work.store.as_ref() else {
            return;
        };
        let saved = (|| -> anyhow::Result<()> {
            let mut record = store
                .launch(request_id)?
                .ok_or_else(|| anyhow::anyhow!("missing launch"))?;
            let Some(report) = record.report.as_mut() else {
                return Ok(());
            };
            f(report);
            store.save_launch(&record)
        })();
        if saved.is_err() {
            self.work_fail();
        }
    }

    /// `request_id`'s launch, when `a` may query it (`host_launch_query`'s
    /// rule): its own, its profile still at that revision and allowing it.
    pub(super) fn queryable_launch(
        &self,
        a: &Sender,
        request_id: &str,
    ) -> Result<LaunchRecord, HostWorkError> {
        let store = self.work.store.as_ref().ok_or("busy")?;
        let record = store
            .launch(request_id)
            .map_err(crate::runtime::store_busy::store_busy("launch"))?
            .ok_or("forbidden")?;
        if record.principal != a.name()
            || self
                .work
                .config
                .profile(&record.profile_id)
                .is_none_or(|p| {
                    p.revision != record.profile_revision || !self.profile_allowed(p, a, true)
                })
        {
            return Err("forbidden".into());
        }
        Ok(record)
    }
}
