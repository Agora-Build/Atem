//! `host.agent_options` as the bridge serves it (designs/agent-auth.md §3,
//! §4): each profile's modes and models, a launch's report, and the
//! sign-ins `oauth` launches that found their CLI signed out wait on. One
//! sign-in per provider, shared by every launch waiting on it, its terminal
//! ([`sign_in::SignIn`]) driven on a thread of its own: its calls can block.
use super::*;
use crate::runtime::agent_auth;
use crate::runtime::host_work::LaunchAuth;
use crate::runtime::protocol::LaunchEnv;
use crate::runtime::sign_in::{self, SignInFailure, SignInKind, SignInProvider, SignInState};
use atem_client::session::agent_options::{
    self as ao, AuthCheck, Refusal, SignInAction, SignInCode,
};
use std::sync::mpsc;
use zeroize::Zeroizing;

/// How long a sign-in lasts from its start, `choose` included (§4 step 6).
const SIGN_IN_FOR: Duration = Duration::from_secs(10 * 60);
/// How often a sign-in's thread polls its terminal.
const POLL_EVERY: Duration = Duration::from_millis(200);

/// What a launch's mode decided before its spawn (`server.rs`, after
/// [`crate::runtime::agent_auth::decide`]).
pub enum Prepared {
    /// It went on to its spawn after this check.
    Checked(AuthCheck),
    /// Refused, nothing started.
    Refused(Refusal),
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
}

impl RemoteLaunch {
    /// What the runtime does before the spawn: its directory still there,
    /// its worker request and environment in its mode with its model, and
    /// what its mode decides (designs/agent-auth.md §2). Blocking: an
    /// `oauth` launch's checks run its provider's CLI, up to `timeout`.
    pub fn prepare(
        &self,
        workspace: crate::runtime::adopt::SpawnWorkspace,
        timeout: Duration,
    ) -> anyhow::Result<Ready> {
        self.workspace.present()?;
        let (mut request, env) = self.profile.launch_with(
            &self.workspace.dir,
            self.session_id.clone(),
            self.process_gen.clone(),
            self.workspace.no_repo_config,
            self.auth,
            self.model.as_deref(),
        )?;
        request.workspace = Some(workspace);
        let decision = agent_auth::decide(
            request.provider,
            &env,
            &self.workspace.dir,
            self.after_sign_in,
            timeout,
        );
        let bin = (decision == agent_auth::Decision::SignIn)
            .then(|| agent_auth::bin(request.provider, &env.env))
            .flatten();
        Ok(Ready {
            request,
            env: env.env,
            decision,
            bin,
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
    pub cwd: PathBuf,
    pub now_ms: u64,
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
        login.now_ms,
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

/// The sign-ins launches wait on, at most one per provider.
#[derive(Default)]
pub(super) struct SignIns {
    active: Vec<Active>,
    /// Launches a sign-in just let through, by request id, while their
    /// status check runs again: reported `verifying` (their record says
    /// `pending`, which a restart reads safely).
    verifying: HashMap<String, ao::SignIn>,
    /// Tests: scripted terminals in place of logins.
    #[cfg(test)]
    pub(super) starter: Option<Starter>,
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

    /// The sign-in `request_id` waits on as its report shows it.
    fn view(&self, request_id: &str) -> Option<ao::SignIn> {
        self.active
            .iter()
            .find(|a| a.waiters.iter().any(|l| l.request_id == request_id))
            .map(Active::wire)
            .or_else(|| self.verifying.get(request_id).cloned())
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.active.is_empty()
    }
}

struct Active {
    provider: SignInProvider,
    began: Instant,
    expires_at: u64,
    /// The login's binary, environment and directory: the first waiting
    /// launch's.
    bin: Option<PathBuf>,
    env: LaunchEnv,
    cwd: PathBuf,
    /// None: Claude waiting for `start` (`choose`).
    driver: Option<Driver>,
    /// The code went to the terminal: `verifying` while it still says
    /// `open`.
    code_sent: bool,
    waiters: Vec<RemoteLaunch>,
}

impl Active {
    fn start(&mut self, starter: Starter, kind: Option<SignInKind>) {
        let Some(bin) = self.bin.clone() else {
            eprintln!(
                "atem runtime: the {} sign-in didn't start: its CLI wasn't found",
                self.provider.as_str()
            );
            self.driver = Some(Driver::failed());
            return;
        };
        let login = Login {
            provider: self.provider,
            kind,
            bin,
            env: self.env.clone(),
            cwd: self.cwd.clone(),
            now_ms: host_now().wall_ms,
            expiry: SIGN_IN_FOR.saturating_sub(self.began.elapsed()),
        };
        self.driver = Some(Driver::start(starter, login));
    }

    /// Its `sign_in` (§4): `choose` until a Claude `start`; a Codex link
    /// without its user code yet is still `opening`; once the code was
    /// written or the login ended, `verifying`.
    fn wire(&self) -> ao::SignIn {
        let mut wire = ao::SignIn {
            provider: match self.provider {
                SignInProvider::Claude => ao::Provider::Claude,
                SignInProvider::Codex => ao::Provider::Codex,
            },
            state: ao::SignInState::Opening,
            kinds: None,
            url: None,
            domain: None,
            code: None,
            user_code: None,
            expires_at: self.expires_at,
        };
        let Some(driver) = &self.driver else {
            wire.state = ao::SignInState::Choose;
            wire.kinds = Some(vec![
                ao::SignInKind::Claudeai,
                ao::SignInKind::Console,
                ao::SignInKind::Sso,
            ]);
            return wire;
        };
        match driver.state() {
            SignInState::Open {
                url,
                domain,
                code_required,
                user_code,
            } => match (code_required, user_code) {
                (true, _) if self.code_sent => wire.state = ao::SignInState::Verifying,
                (true, _) => {
                    wire.state = ao::SignInState::Open;
                    wire.url = Some(url);
                    wire.domain = Some(domain.into());
                    wire.code = Some(ao::CodeEntry::Required);
                }
                (false, Some(user_code)) => {
                    wire.state = ao::SignInState::Open;
                    wire.url = Some(url);
                    wire.domain = Some(domain.into());
                    wire.code = Some(ao::CodeEntry::None);
                    wire.user_code = Some(user_code);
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

    /// How it ended, if it did: `Ok` for a login that exited 0 (its
    /// launches check their status again), else the refusal.
    fn ended(&self) -> Option<Result<(), Refusal>> {
        if self.began.elapsed() >= SIGN_IN_FOR {
            return Some(Err(Refusal::SignInExpired));
        }
        let state = self.driver.as_ref()?.state();
        match state {
            SignInState::Exited { success: true } => Some(Ok(())),
            SignInState::Exited { success: false } => Some(Err(Refusal::SignInFailed)),
            SignInState::Failed(failure) => Some(Err(match failure {
                SignInFailure::LinkRejected => Refusal::SignInLinkRejected,
                SignInFailure::NoLink => Refusal::SignInFailed,
                SignInFailure::Expired => Refusal::SignInExpired,
                SignInFailure::Canceled => Refusal::SignInCanceled,
            })),
            // A link a reader would refuse (Atem's reading of §3: printable
            // ASCII, at most 4096 bytes, its host exactly the domain) is
            // never sent.
            SignInState::Open { .. } if !self.wire().valid() => {
                Some(Err(Refusal::SignInLinkRejected))
            }
            _ => None,
        }
    }
}

pub(super) fn refusal_name(refusal: Refusal) -> &'static str {
    match refusal {
        Refusal::NoKey => "no_key",
        Refusal::SettingsKey => "settings_key",
        Refusal::SignInFailed => "sign_in_failed",
        Refusal::SignInExpired => "sign_in_expired",
        Refusal::SignInLinkRejected => "sign_in_link_rejected",
        Refusal::SignInCanceled => "sign_in_canceled",
    }
}

fn invalid(detail: &'static str) -> HostWorkError {
    HostWorkError {
        code: "invalid_request",
        detail: Some(detail.into()),
    }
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

    /// `host_launch_report`, to whoever may query the launch.
    pub(super) fn launch_report(
        &self,
        a: &Sender,
        request_id: &str,
    ) -> Result<ResultBody, HostWorkError> {
        let record = self.queryable_launch(a, request_id)?;
        self.report_result(&record)
    }

    fn report_result(&self, record: &LaunchRecord) -> Result<ResultBody, HostWorkError> {
        let id = &record.status.request_id;
        // Never past the launch's own `expires_at` (§4 step 6).
        let sign_in = (record.status.state == LaunchState::Starting)
            .then(|| self.work.sign_ins.view(id))
            .flatten()
            .map(|mut sign_in| {
                if let Some(p) = self.work.pending.get(id) {
                    sign_in.expires_at = sign_in.expires_at.min(p.expires_at);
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

    /// `host_launch_sign_in` (§3, §4): from the launching principal (as
    /// `host_launch_query` allows it) or a native manager of the account.
    /// An action the launch's sign-in can't take now, or a launch waiting
    /// for none, is `invalid_request`. Answers the launch's report.
    pub(super) fn launch_sign_in(
        &mut self,
        a: &Sender,
        request_id: &str,
        action: SignInAction,
        kind: Option<ao::SignInKind>,
        code: Option<&SignInCode>,
    ) -> Result<ResultBody, HostWorkError> {
        let launcher = self.queryable_launch(a, request_id);
        if launcher.is_err() {
            let manager = match a.remote() {
                Some(authority) => {
                    let authority = authority.clone();
                    self.r9_call(|_, parts| {
                        crate::session_protocol::r9::native_manager(parts, &authority)
                    })
                }
                None => false,
            };
            let store = self.work.store.as_ref().ok_or("busy")?;
            if !manager || store.launch(request_id).map_err(|_| "busy")?.is_none() {
                return Err("forbidden".into());
            }
        }
        const NO_SIGN_IN: &str = "the launch is not signing in";
        let starter = self.work.sign_ins.starter();
        let active = self
            .work
            .sign_ins
            .waiting(request_id)
            .ok_or(invalid(NO_SIGN_IN))?;
        match action {
            SignInAction::Start => {
                let kind = match kind {
                    Some(ao::SignInKind::Claudeai) => SignInKind::ClaudeAi,
                    Some(ao::SignInKind::Console) => SignInKind::Console,
                    Some(ao::SignInKind::Sso) => SignInKind::Sso,
                    None => return Err(invalid("start needs a kind")),
                };
                if active.provider != SignInProvider::Claude || active.driver.is_some() {
                    return Err(invalid("the sign-in is not waiting for a choice"));
                }
                active.start(starter, Some(kind));
            }
            SignInAction::Code => {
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
                let (Some(code), true) = (code, waits) else {
                    return Err(invalid("the sign-in is not waiting for a code"));
                };
                let driver = active.driver.as_ref().expect("checked above");
                if driver
                    .codes
                    .send(Zeroizing::new(code.as_str().to_owned()))
                    .is_err()
                {
                    return Err(invalid("the sign-in is not waiting for a code"));
                }
                active.code_sent = true;
            }
            SignInAction::Cancel => {
                active.waiters.retain(|l| l.request_id != request_id);
                // The last one waiting: the login ends with it.
                self.work.sign_ins.active.retain(|a| !a.waiters.is_empty());
                self.sign_in_refused(request_id, Refusal::SignInCanceled);
            }
        }
        let store = self.work.store.as_ref().ok_or("busy")?;
        let record = store
            .launch(request_id)
            .map_err(|_| "busy")?
            .ok_or("forbidden")?;
        self.report_result(&record)
    }

    /// What `request_id`'s launch decided before its spawn. `true`: it
    /// waits for a sign-in, nothing more to report of it now.
    pub fn launch_prepared(&mut self, request_id: &str, outcome: Prepared) -> bool {
        self.work.sign_ins.verifying.remove(request_id);
        match outcome {
            Prepared::Checked(check) => self.update_report(request_id, |r| r.checked(check)),
            Prepared::Refused(refusal) => {
                self.update_report(request_id, |r| r.refused(refusal));
                eprintln!(
                    "atem runtime: launch {request_id} refused before its spawn: {}",
                    refusal_name(refusal)
                );
            }
            Prepared::SignIn(wait) => {
                self.launch_signs_in(*wait);
                return true;
            }
        }
        false
    }

    /// `wait`'s launch found its CLI signed out (§4): it waits on its
    /// provider's sign-in, started now unless one is under way (Codex's
    /// login at once; Claude's once a `start` chooses its kind).
    fn launch_signs_in(&mut self, wait: SignInWait) {
        let SignInWait { launch, env, bin } = wait;
        let id = launch.request_id.clone();
        if !self.work.pending.contains_key(&id) {
            return;
        }
        self.update_report(&id, |r| r.checked(AuthCheck::SigningIn));
        if self.work.error {
            return;
        }
        let Some(provider) = SignInProvider::parse(&launch.profile.provider) else {
            self.sign_in_refused(&id, Refusal::SignInFailed);
            return;
        };
        eprintln!(
            "atem runtime: launch {id} waits for its agent's {} sign-in",
            provider.as_str()
        );
        let starter = self.work.sign_ins.starter();
        let sign_ins = &mut self.work.sign_ins;
        if let Some(active) = sign_ins.active.iter_mut().find(|a| a.provider == provider) {
            active.waiters.push(launch);
            return;
        }
        let mut active = Active {
            provider,
            began: Instant::now(),
            expires_at: host_now()
                .wall_ms
                .saturating_add(SIGN_IN_FOR.as_millis() as u64),
            bin,
            env,
            cwd: launch.workspace.dir.clone(),
            driver: None,
            code_sent: false,
            waiters: vec![launch],
        };
        if provider == SignInProvider::Codex {
            active.start(starter, None);
        }
        sign_ins.active.push(active);
    }

    /// Each pass: launches waiting on a sign-in past their own `expires_at`
    /// are `sign_in_expired` (the fence also stops them, so this comes
    /// first), those otherwise fenced (`permit`) `sign_in_canceled`; a
    /// sign-in that ended lets its launches through to
    /// their status check again (a login that exited 0), or refuses them.
    /// A sign-in nobody waits on any more ends.
    pub(super) fn sign_in_pass(&mut self) {
        let sign_ins = &mut self.work.sign_ins;
        let pending = &self.work.pending;
        sign_ins.verifying.retain(|id, _| pending.contains_key(id));
        if sign_ins.active.is_empty() {
            return;
        }
        let wall = host_now().wall_ms;
        let (mut refused, mut through) = (Vec::new(), Vec::new());
        sign_ins.active.retain_mut(|active| {
            active.waiters.retain(|launch| {
                // Gone with its store (another identity's): nothing to say.
                let Some(p) = pending.get(&launch.request_id) else {
                    return false;
                };
                let refusal = if wall >= p.expires_at {
                    Refusal::SignInExpired
                } else if !p.permit.load(Ordering::SeqCst) {
                    Refusal::SignInCanceled
                } else {
                    return true;
                };
                refused.push((launch.request_id.clone(), refusal));
                false
            });
            match active.ended() {
                _ if active.waiters.is_empty() => false,
                None => true,
                Some(Ok(())) => {
                    let mut verifying = active.wire();
                    verifying.state = ao::SignInState::Verifying;
                    verifying.kinds = None;
                    through.extend(active.waiters.drain(..).map(|l| (l, verifying.clone())));
                    false
                }
                Some(Err(refusal)) => {
                    refused.extend(active.waiters.drain(..).map(|l| (l.request_id, refusal)));
                    false
                }
            }
        });
        for (id, refusal) in refused {
            self.sign_in_refused(&id, refusal);
        }
        for (mut launch, verifying) in through {
            // `pending` until its check runs: what a restart reads safely.
            self.update_report(&launch.request_id, |r| r.checked(AuthCheck::Pending));
            self.work
                .sign_ins
                .verifying
                .insert(launch.request_id.clone(), verifying);
            launch.after_sign_in = true;
            self.work.launches.push_back(launch);
        }
    }

    /// `request_id`'s sign-in ended without signing it in: it failed,
    /// nothing started, its report says why.
    fn sign_in_refused(&mut self, request_id: &str, refusal: Refusal) {
        let name = refusal_name(refusal);
        self.update_report(request_id, |r| r.refused(refusal));
        eprintln!("atem runtime: launch {request_id} failed: its agent's sign-in ended ({name})");
        self.launch_refused(request_id, format!("the agent's sign-in ended ({name})"));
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
            .map_err(|_| "busy")?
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
