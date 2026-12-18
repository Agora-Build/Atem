//! Astation operations in the broker: `atem pair` (first pairing), `atem
//! pair verify`, `atem cred unlock|projects` and the paired-token refresh
//! run here, on the broker's own Astation link. The CLI is only the user
//! interface (`print`/`ask` out, `answer` in, `done` at the end; see
//! `op_client.rs`). One operation at a time; while one runs, the handshake
//! replies it waits for are routed to it (`app/op_route.rs`) and dropped
//! once it ended. A CLI that goes away ends its operation as a failure
//! (device verification tells Astation with `verifyAbort`); a lost link
//! ends it too, never replayed. See designs/agent-runtime.md "Astation
//! operations through the runtime".

use super::protocol::{AnswerValue, AskKind, OpKind, OpOptions, PrintLevel, RuntimeMsg};
use crate::memory::cred_agent::{CredAgentApi, LOCKED, blocking, default_agent};
use crate::memory::unlock::{AstationLink, shown};
use crate::pair_verify::{CodeAnswer, VerifyFailure};
use crate::pairing_wire::{PAIRING_V, valid_astation_id};
use crate::paths::CredPaths;
use crate::profile::Sources;
use crate::websocket_client::{AstationClient, AstationMessage};
use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::FutureExt;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};

/// A second operation while one runs is refused with this.
pub const BUSY: &str = "another pairing or unlock is in progress";
/// How long an operation waits for the runtime's link to come up.
pub const LINK_WAIT: Duration = Duration::from_secs(15);
/// The link didn't come up within `LINK_WAIT`.
pub const NO_LINK: &str =
    "The atem runtime isn't connected to Astation; open Astation and try again";
/// The CLI went away mid-operation.
pub const INTERRUPTED: &str = "atem was interrupted";
/// How long the token refresh waits for Astation's `credentialSync`.
const CREDENTIALS_WAIT: Duration = Duration::from_secs(15);

/// The operation's user interface: the CLI that asked for it.
pub(crate) trait OpUi: Send + Sync {
    fn print(&self, level: PrintLevel, text: &str);
    /// `print` at info level, as a closure (pairing lines from the client).
    fn printer(&self) -> Arc<dyn Fn(&str) + Send + Sync>;
    /// The answer; `None` once the CLI went away.
    fn ask(&self, kind: AskKind, text: &str) -> impl Future<Output = Option<AnswerValue>> + Send;
    /// Completes once the CLI went away.
    fn gone(&self) -> impl Future<Output = ()> + Send;
    /// The operation verified this host under unlock custody's gate in
    /// `host_trust_gen`: its `done` tells the CLI to wait for the runtime's
    /// first custody rotation there (the custody plan's row 12, ruling O7).
    fn custody_pending(&self, host_trust_gen: u64);
}

/// The broker's `OpUi`: messages to one client, its answers back.
pub(super) struct ClientUi {
    request_id: String,
    out: Arc<dyn Fn(RuntimeMsg) + Send + Sync>,
    answers: tokio::sync::Mutex<mpsc::UnboundedReceiver<(u64, AnswerValue)>>,
    next_question: AtomicU64,
    gone: watch::Receiver<bool>,
    /// `custody_pending`'s generation, sent with `done`.
    custody_gen: std::sync::Mutex<Option<u64>>,
}

impl ClientUi {
    pub(super) fn new(
        request_id: String,
        out: Arc<dyn Fn(RuntimeMsg) + Send + Sync>,
        answers: mpsc::UnboundedReceiver<(u64, AnswerValue)>,
        gone: watch::Receiver<bool>,
    ) -> Self {
        Self {
            request_id,
            out,
            answers: tokio::sync::Mutex::new(answers),
            next_question: AtomicU64::new(0),
            gone,
            custody_gen: std::sync::Mutex::new(None),
        }
    }

    fn done(&self, ok: bool, error: Option<String>) {
        // Only a verification that succeeded has anything to wait for.
        let custody_gen = ok
            .then(|| *self.custody_gen.lock().unwrap_or_else(|e| e.into_inner()))
            .flatten();
        (self.out)(RuntimeMsg::Done {
            request_id: self.request_id.clone(),
            ok,
            error,
            custody_gen,
        });
    }
}

impl OpUi for ClientUi {
    fn print(&self, level: PrintLevel, text: &str) {
        (self.out)(RuntimeMsg::Print {
            request_id: self.request_id.clone(),
            level,
            text: text.to_string(),
        });
    }

    fn printer(&self) -> Arc<dyn Fn(&str) + Send + Sync> {
        let (out, request_id) = (self.out.clone(), self.request_id.clone());
        Arc::new(move |text: &str| {
            out(RuntimeMsg::Print {
                request_id: request_id.clone(),
                level: PrintLevel::Info,
                text: text.to_string(),
            })
        })
    }

    async fn ask(&self, kind: AskKind, text: &str) -> Option<AnswerValue> {
        let question_id = self.next_question.fetch_add(1, Ordering::SeqCst) + 1;
        (self.out)(RuntimeMsg::Ask {
            request_id: self.request_id.clone(),
            question_id,
            kind,
            text: text.to_string(),
        });
        let mut answers = self.answers.lock().await;
        let answer = async {
            while let Some((id, value)) = answers.recv().await {
                if id == question_id {
                    return Some(value);
                }
            }
            None
        };
        tokio::select! {
            answer = answer => answer,
            _ = self.gone() => None,
        }
    }

    async fn gone(&self) {
        let mut gone = self.gone.clone();
        loop {
            if *gone.borrow_and_update() {
                return;
            }
            if gone.changed().await.is_err() {
                return;
            }
        }
    }

    fn custody_pending(&self, host_trust_gen: u64) {
        *self.custody_gen.lock().unwrap_or_else(|e| e.into_inner()) = Some(host_trust_gen);
    }
}

/// Where an operation's profile comes from (read when it starts).
type ProfileSource = Arc<dyn Fn() -> Result<Sources> + Send + Sync>;
/// Where an operation's cred agent comes from.
type AgentSource = Arc<dyn Fn() -> Result<Arc<dyn CredAgentApi>> + Send + Sync>;

/// What operations need besides the link: the profile, the cred agent and
/// how long to wait for the link. Named explicitly: this user's
/// (`for_user`, `atem runtime`), a given one (`for_profile`, tests), or
/// none (`unavailable`: every operation fails).
#[derive(Clone)]
pub struct OpEnv {
    profile: ProfileSource,
    agent: AgentSource,
    /// How long an operation waits for the link to come up.
    pub link_wait: Duration,
    /// How long a verification waits for Astation's answer to
    /// `verifyCommit` (`pair_verify::FIRST_REPLY_TIMEOUT`).
    pub first_reply_wait: Duration,
    /// Unlock custody's gate (`HostFeatures::custody`: the debug hook's
    /// `host.unlock` until the cutover): `atem cred unlock` asks every
    /// custodian at the committed head, for a v2 grant only (plan rows 10
    /// and 11).
    pub custody: bool,
    /// The unlock record `atem cred unlock` shares with the bridge's r9
    /// carrier (unlock custody, #234; `runtime::custody::unlock`).
    pub unlocks: crate::runtime::custody::unlock::Unlocks,
}

impl OpEnv {
    /// This user's profile (read when each operation starts) and cred agent.
    pub fn for_user() -> Self {
        Self {
            profile: Arc::new(Sources::current),
            agent: Arc::new(|| Ok(default_agent())),
            link_wait: LINK_WAIT,
            first_reply_wait: crate::pair_verify::FIRST_REPLY_TIMEOUT,
            custody: false,
            unlocks: crate::runtime::custody::unlock::Unlocks::new(),
        }
    }

    /// With unlock custody's gate as `custody` says.
    pub fn with_custody(mut self, custody: bool) -> Self {
        self.custody = custody;
        self
    }

    /// The profile `src` and the cred agent `agent`.
    #[cfg(test)]
    pub fn for_profile(src: Sources, agent: Arc<dyn CredAgentApi>) -> Self {
        Self {
            profile: Arc::new(move || Ok(src.clone())),
            agent: Arc::new(move || Ok(agent.clone())),
            link_wait: LINK_WAIT,
            first_reply_wait: crate::pair_verify::FIRST_REPLY_TIMEOUT,
            custody: false,
            unlocks: crate::runtime::custody::unlock::Unlocks::new(),
        }
    }

    /// Waits `wait` for the link instead.
    #[cfg(test)]
    pub fn with_link_wait(mut self, wait: Duration) -> Self {
        self.link_wait = wait;
        self
    }

    /// Waits `wait` for Astation's answer to `verifyCommit` instead.
    #[cfg(test)]
    pub fn with_first_reply_wait(mut self, wait: Duration) -> Self {
        self.first_reply_wait = wait;
        self
    }

    /// No profile: every operation fails (a runtime that runs none).
    #[cfg(test)]
    pub fn unavailable() -> Self {
        Self {
            profile: Arc::new(|| Err(anyhow!("this runtime runs no Astation operations"))),
            agent: Arc::new(|| Err(anyhow!("this runtime runs no Astation operations"))),
            link_wait: LINK_WAIT,
            first_reply_wait: crate::pair_verify::FIRST_REPLY_TIMEOUT,
            custody: false,
            unlocks: crate::runtime::custody::unlock::Unlocks::new(),
        }
    }

    fn sources(&self) -> Result<Sources> {
        (self.profile)()
    }

    fn agent(&self) -> Result<Arc<dyn CredAgentApi>> {
        (self.agent)()
    }

    /// A fresh client of the profile `src` for a first pairing.
    fn new_client(&self, src: &Sources) -> Result<AstationClient> {
        Ok(AstationClient::new()
            .with_profile(src.clone())
            .with_agent(self.agent()?))
    }
}

/// Why the link couldn't authenticate with the saved session, with what to
/// do (an operation waiting for the link fails with it).
#[derive(Debug)]
pub struct SessionAdvice(pub String);

impl std::fmt::Display for SessionAdvice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SessionAdvice {}

/// A connect error caused by the saved session (a `SessionError` the
/// connect path returned): says what to do (`atem pair` alone would only
/// show the status), unless it already did. Other errors are kept.
pub fn session_advice(error: anyhow::Error) -> anyhow::Error {
    use crate::websocket_client::{SessionError, SessionProblem};
    let Some(session) = error.downcast_ref::<SessionError>() else {
        return error;
    };
    let advise = !session.advised
        && matches!(
            session.problem,
            SessionProblem::Refused | SessionProblem::Missing | SessionProblem::PairingRequired
        );
    let text = if advise {
        format!("{error:#}. {}", crate::status::SESSION_GONE)
    } else {
        format!("{error:#}")
    };
    anyhow::Error::new(SessionAdvice(text))
}

/// What an operation asks of the broker's loop.
pub(super) enum OpCall {
    /// A handle on the authenticated link, its replies routed to it (waits
    /// for the link to come up).
    Link {
        encryption: bool,
        credentials: bool,
        /// The link, or why the saved session couldn't authenticate it.
        reply: oneshot::Sender<Result<AstationClient, String>>,
    },
    /// A first pairing's authenticated client becomes the broker's link.
    Install {
        client: Box<AstationClient>,
        reply: oneshot::Sender<()>,
    },
    /// `atem pair verify`: the link's pairing moves to the next trust
    /// generation before the ceremony (`App::rebind_for_verification`).
    Rebind {
        astation_id: String,
        reply: oneshot::Sender<
            Result<(crate::pairing::TrustState, crate::pairing::TrustState), String>,
        >,
    },
    /// The operation ended (its `done` was sent).
    Finished {
        request_id: String,
        kind: OpKind,
        ok: bool,
    },
}

/// Runs `kind` on its own task; `done` and then `Finished` follow, also when
/// it panics.
pub(super) fn start(
    request_id: String,
    kind: OpKind,
    options: OpOptions,
    ui: ClientUi,
    calls: mpsc::UnboundedSender<OpCall>,
    env: OpEnv,
) {
    tokio::spawn(async move {
        let run = std::panic::AssertUnwindSafe(run(kind, &options, &ui, &calls, &env))
            .catch_unwind()
            .await;
        let (ok, error) = match run {
            Ok(Ok(())) => (true, None),
            Ok(Err(error)) => (false, Some(format!("{error:#}"))),
            Err(_) => {
                eprintln!("atem runtime: the {} operation panicked", kind.as_str());
                (
                    false,
                    Some(format!("the {} operation failed", kind.as_str())),
                )
            }
        };
        if let Some(error) = &error {
            eprintln!("atem runtime: {} failed: {error}", kind.as_str());
        }
        ui.done(ok, error);
        let _ = calls.send(OpCall::Finished {
            request_id,
            kind,
            ok,
        });
    });
}

async fn run<U: OpUi>(
    kind: OpKind,
    options: &OpOptions,
    ui: &U,
    calls: &mpsc::UnboundedSender<OpCall>,
    env: &OpEnv,
) -> Result<()> {
    match kind {
        // Verification ends itself when the CLI goes away (`verifyAbort`).
        OpKind::Pair => pair(options.save, ui, calls, env).await,
        OpKind::PairVerify => pair_verify(ui, calls, env).await,
        OpKind::CredUnlock => guard(ui, cred_unlock(ui, calls, env)).await,
        OpKind::CredProjects => guard(ui, cred_projects(options.cwd.clone(), ui, calls, env)).await,
        OpKind::Token => guard(ui, token(options.astation_id.clone(), ui, calls, env)).await,
    }
}

/// `work`, ended as a failure when the CLI goes away first.
async fn guard<U: OpUi, T>(ui: &U, work: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::select! {
        result = work => result,
        _ = ui.gone() => Err(anyhow!(INTERRUPTED)),
    }
}

/// A handle on the broker's authenticated link (waits up to `LINK_WAIT`).
async fn link(
    calls: &mpsc::UnboundedSender<OpCall>,
    wait: Duration,
    encryption: bool,
    credentials: bool,
) -> Result<AstationClient> {
    let (reply, answer) = oneshot::channel();
    calls
        .send(OpCall::Link {
            encryption,
            credentials,
            reply,
        })
        .map_err(|_| anyhow!("the atem runtime is stopping"))?;
    tokio::time::timeout(wait, answer)
        .await
        .map_err(|_| anyhow!(NO_LINK))?
        .map_err(|_| anyhow!(NO_LINK))?
        .map_err(|advice| anyhow!(advice))
}

/// `link`, which must be authenticated with `astation_id` (`what` names it).
async fn link_to(
    calls: &mpsc::UnboundedSender<OpCall>,
    env: &OpEnv,
    astation_id: &str,
    what: &str,
    encryption: bool,
) -> Result<AstationClient> {
    link_routing(calls, env, astation_id, what, encryption, false).await
}

/// `link_to`, with `credentialSync` routed to the operation when `credentials`.
async fn link_routing(
    calls: &mpsc::UnboundedSender<OpCall>,
    env: &OpEnv,
    astation_id: &str,
    what: &str,
    encryption: bool,
    credentials: bool,
) -> Result<AstationClient> {
    let view = link(calls, env.link_wait, encryption, credentials).await?;
    match view.connected_astation_id() {
        Some(id) if id == astation_id => Ok(view),
        other => bail!(
            "The atem runtime is connected to Astation {}, not {what} ({astation_id})",
            other.unwrap_or("(unknown)")
        ),
    }
}

/// An `AstationLink` over a link handle whose output goes to the CLI.
pub(crate) struct UiLink<'a, U: OpUi> {
    pub client: &'a mut AstationClient,
    pub ui: &'a U,
}

impl<U: OpUi> AstationLink for UiLink<'_, U> {
    async fn send(&mut self, message: AstationMessage) -> Result<()> {
        self.client.send_message(message).await
    }

    async fn recv(&mut self) -> Option<AstationMessage> {
        self.client.recv_message_async().await
    }

    async fn apply_encryption(&mut self, message: &AstationMessage) -> Result<Option<String>> {
        self.client.handle_encryption_message(message).await
    }

    fn print(&mut self, level: PrintLevel, text: &str) {
        self.ui.print(level, text);
    }
}

/// Applies the encryption messages held during the operation and any still
/// queued for it (they were routed to it), against the pins it set.
async fn settle_encryption<U: OpUi>(view: &mut AstationClient, ui: &U) {
    while let Some(message) = view.recv_message() {
        view.hold_encryption(message);
    }
    for status in view.apply_held_encryption().await {
        if !status.is_empty() {
            ui.print(PrintLevel::Info, &shown(&status));
        }
    }
}

/// The end of `atem pair` and `atem pair verify` after the ceremony:
/// applies the encryption messages held meanwhile and shows what they did,
/// and only then the verdict (`verification_result`, ending a failure with
/// `failed`), so no status line lands between a failure's lines and the
/// error that ends them.
async fn conclude_verification<U: OpUi>(
    view: &mut AstationClient,
    ui: &U,
    verification: Result<()>,
    failed: &'static str,
) -> Result<()> {
    settle_encryption(view, ui).await;
    crate::pair_verify::verification_result(verification, failed, |line| {
        ui.print(PrintLevel::Warn, line)
    })
}

// ── atem pair verify ──

async fn pair_verify<U: OpUi>(
    ui: &U,
    calls: &mpsc::UnboundedSender<OpCall>,
    env: &OpEnv,
) -> Result<()> {
    let src = env.sources()?;
    let (astation_id, rerun) = match crate::status::verify_start(&src)? {
        crate::status::VerifyStart::AlreadyVerified(message) => {
            ui.print(PrintLevel::Info, &message);
            return Ok(());
        }
        crate::status::VerifyStart::Verify { astation_id, rerun } => (astation_id, rerun),
    };
    // A device verified before device lists were pinned verifies again to
    // pin one (#128): first what starting does; a failure keeps its
    // earlier verification. Under unlock custody's gate a rerun is only
    // ever the retry of a re-pair whose ceremony failed or was cancelled
    // (`atem unpair` keeps cred/state.json), which draws fresh keys like
    // any verification (plan row 12, the review's C1): no legacy note.
    let legacy_rerun = rerun && !env.custody;
    if legacy_rerun {
        for line in crate::pair_verify::RERUN_NOTE {
            ui.print(PrintLevel::Info, line);
        }
    }
    // The keys to verify with must be usable before anything moves: no
    // link asked for, no rebind (sealed keys need the cred agent unlocked;
    // a rerun never makes fresh keys; under unlock custody's gate every
    // verification draws fresh ones).
    let agent = env.agent()?;
    let custody = env.custody;
    let check_keys = || {
        let (paths, agent) = (src.paths.cred.clone(), agent.clone());
        guard(
            ui,
            blocking(move || {
                crate::memory::verification::check_keys_for_verification(
                    &paths,
                    agent.as_ref(),
                    rerun,
                    custody,
                )
            }),
        )
    };
    check_keys().await?;
    // A rerun goes on only once confirmed: nothing has moved yet. The keys
    // are checked again after the answer, which can come any time later.
    if legacy_rerun {
        let answer = ui
            .ask(AskKind::Text, crate::pair_verify::RERUN_QUESTION)
            .await;
        if !rerun_confirmed(answer)? {
            ui.print(PrintLevel::Info, crate::pair_verify::RERUN_CANCELLED);
            return Ok(());
        }
        check_keys().await?;
    }
    let had_list = crate::session_protocol::membership::has_device_list_files(&src.paths.pairing);
    let mut view = guard(
        ui,
        link_to(calls, env, &astation_id, "the paired Astation", true),
    )
    .await?;
    // A fresh ceremony is a fresh host_channel_key: it runs in the next
    // host trust generation (durable before verifyCommit), so Astation can
    // add the new key even if an earlier, aborted ceremony had an add_host
    // signed. The pairing and its session stay.
    let (reply, rebound) = oneshot::channel();
    calls
        .send(OpCall::Rebind {
            astation_id: astation_id.clone(),
            reply,
        })
        .map_err(|_| anyhow!("the atem runtime is stopping"))?;
    let (before, after) = rebound
        .await
        .map_err(|_| anyhow!("the atem runtime is stopping"))?
        .map_err(|error| anyhow!(error))?;
    view.adopt_binding(&before, &after)?;
    ui.print(
        PrintLevel::Info,
        &format!("Verifying this device with Astation {astation_id}..."),
    );
    let ceremony = Ceremony {
        rerun,
        first_reply: env.first_reply_wait,
        custody: env.custody,
    };
    let verification = verify_device(
        &mut view,
        &astation_id,
        &src.paths.cred,
        agent,
        ui,
        ceremony,
    )
    .await;
    // A rerun that failed with device-list files left behind (a pin that
    // couldn't be taken back) can't be run again (`verify_start` now finds
    // a list): only a new pairing settles it. A first verification keeps
    // its line: running it again pins over the leftovers.
    let failed = if !legacy_rerun {
        crate::pair_verify::PAIRED_NOT_VERIFIED
    } else if verification.is_err()
        && !had_list
        && crate::session_protocol::membership::has_device_list_files(&src.paths.pairing)
    {
        crate::pair_verify::PIN_LEFT
    } else {
        crate::pair_verify::VERIFIED_NO_LIST
    };
    conclude_verification(&mut view, ui, verification, failed).await
}

/// A rerun's confirmation (`RERUN_QUESTION`): `y` (or `yes`) goes on,
/// anything else cancels it; no terminal to ask on, no answer or a CLI
/// gone refuses it. Nothing has moved either way.
pub(super) fn rerun_confirmed(answer: Option<AnswerValue>) -> Result<bool> {
    match answer {
        Some(AnswerValue::Yes) => Ok(true),
        Some(AnswerValue::Text(text)) => Ok(matches!(
            text.trim().to_ascii_lowercase().as_str(),
            "y" | "yes"
        )),
        Some(AnswerValue::No) => Ok(false),
        Some(AnswerValue::NoTerminal(detail)) => bail!(
            "Verifying again needs a terminal to confirm ({detail}); run `atem pair verify` in an interactive terminal. Nothing changed."
        ),
        Some(AnswerValue::Unanswered(detail)) => {
            bail!("There was no answer to continue ({detail}). Nothing changed.")
        }
        None => bail!("{INTERRUPTED}. Nothing changed."),
    }
}

/// How a verification's ceremony runs.
#[derive(Clone, Copy)]
pub(crate) struct Ceremony {
    /// A device verified before device lists were pinned verifying again:
    /// Astation not answering `verifyCommit` is a failure (nothing pinned),
    /// never "doesn't support device verification".
    pub rerun: bool,
    /// How long Astation has to answer `verifyCommit`.
    pub first_reply: Duration,
    /// Unlock custody's gate (`OpEnv::custody`; the custody plan's row
    /// 12): the verification draws fresh device keys, a rerun included
    /// (`verification::ceremony_keys`), retiring this device's key files at
    /// the pin, and escrows nothing with the home Astation; the runtime's
    /// first custody rotation seals the storage key to the custodians
    /// once the operation ended, which its CLI waits for.
    pub custody: bool,
}

/// `verifyAbort` reason when this host's record of frozen device lists
/// can't be read (no local path; the remedy is shown locally).
pub(crate) const FROZEN_GENESIS_UNREADABLE: &str = "this host's record of frozen device lists can't be read; pairing is refused until it is restored on the host";

/// The CLI's answer to "does the code match?".
fn code_answer(answer: Option<AnswerValue>) -> CodeAnswer {
    match answer {
        Some(AnswerValue::Yes) => CodeAnswer::Match,
        Some(AnswerValue::No) => CodeAnswer::Refused,
        Some(AnswerValue::NoTerminal(detail)) => CodeAnswer::NoTerminal(detail),
        Some(AnswerValue::Unanswered(detail)) => CodeAnswer::Unanswered(detail),
        Some(AnswerValue::Text(_)) => CodeAnswer::Unanswered("the answer wasn't y or n".into()),
        None => CodeAnswer::Interrupted,
    }
}

/// Verifies this device with Astation on `client` (a handle on the
/// broker's link): commit, receive Astation's keys, reveal, compare the
/// safety code on both sides, then wait for Astation's signed certificate.
/// Nothing is trusted unless both sides confirm. Every failure after the
/// commit tells Astation (`verifyAbort`), unless Astation cancelled.
pub(crate) async fn verify_device<U: OpUi>(
    client: &mut AstationClient,
    astation_id: &str,
    paths: &CredPaths,
    raw_agent: Arc<dyn CredAgentApi>,
    ui: &U,
    ceremony: Ceremony,
) -> Result<()> {
    use crate::memory::trust::TrustStore;
    use crate::memory::verification::{AstationKeys, Handshake, ceremony_keys};
    use crate::pair_verify::{
        TOUCH_ID_TIMEOUT, abandon_verification, await_device_verified, code_failure,
        next_verify_message, request_key_after_verification,
    };

    // The pairing this verification runs under: every cred-agent request,
    // the pending pin, Astation's certificate and the escrow apply only while
    // it is current.
    let capture = client
        .capture()
        .cloned()
        .ok_or_else(|| anyhow!(crate::pairing::NO_BINDING))?;
    capture.bound_to(astation_id)?;
    // The device id is this atem's relay identity (`atem_id`): Astation checks it
    // equals the id the connection authenticated as.
    let device_id = client.device_atem_id();
    let agent: Arc<dyn CredAgentApi> = Arc::new(crate::pairing::BoundAgent::new(
        capture.clone(),
        raw_agent.clone(),
    )?);
    let keys = {
        let (paths, agent) = (paths.clone(), agent.clone());
        // Revoked keys are never set aside here (`atem unpair` does that):
        // verification never replaces the keys an Astation trusts, but
        // under unlock custody's gate, where every pairing's verification
        // draws fresh keys and retires the old ones at the pin. Outside it
        // a rerun never makes fresh keys (`ceremony_keys`).
        blocking(move || ceremony_keys(&paths, agent.as_ref(), ceremony.rerun, ceremony.custody))
            .await?
    };
    let handshake = Handshake::start(keys);
    // r9 (§R9.2): the binding's generation, captured with the commitment
    // for this attempt (the capture never changes; a new pairing voids it).
    let host_trust_gen = capture.bound_to(astation_id)?.host_trust_gen;
    if !(1..=atem_client::canonical::MAX_SAFE_INTEGER).contains(&host_trust_gen) {
        bail!(
            "the host trust generation {host_trust_gen} can't be sent; run atem unpair, then atem pair"
        );
    }
    client
        .send_message(AstationMessage::VerifyCommit {
            device_id: device_id.clone(),
            commitment: STANDARD.encode(handshake.commitment()),
            host_trust_gen,
        })
        .await?;

    let first = tokio::select! {
        first = tokio::time::timeout(ceremony.first_reply, next_verify_message(client)) => Some(first),
        _ = ui.gone() => None,
    };
    let (astation, account_id) = match first {
        None => {
            // Nothing is pinned yet; Astation is still told.
            let failure = code_failure(CodeAnswer::Interrupted).expect("a failure");
            return Err(abandon_verification(client, &paths.trust, astation_id, failure).await);
        }
        // A rerun is only for the device list: no answer pins none. Under
        // unlock custody's gate the same: the pairing's fresh keys were
        // never verified, so it isn't done (the re-review's M9).
        Some(Err(_)) if ceremony.rerun || ceremony.custody => {
            let secs = ceremony.first_reply.as_secs();
            let failure = VerifyFailure::local(
                format!("no answer from Astation within {secs} s on atem"),
                anyhow!(
                    "Astation didn't answer the verification within {secs} s, so nothing was pinned."
                ),
            );
            return Err(abandon_verification(client, &paths.trust, astation_id, failure).await);
        }
        Some(Err(_)) => {
            let text = if TrustStore::load_from(&paths.trust)?
                .verified(astation_id)
                .is_some()
            {
                "This Astation doesn't support device verification yet. Pairing is saved; this device stays verified with its existing keys."
            } else {
                "This Astation doesn't support device verification yet. Pairing is saved; encrypted sync stays off on this device."
            };
            ui.print(PrintLevel::Info, text);
            return Ok(());
        }
        Some(Ok(result)) => match result? {
            AstationMessage::VerifyKeys {
                sign_pub,
                enc_pub,
                recovery_sign_pub,
                nonce,
                genesis_hash,
                account_id,
            } => {
                // r9 (no compatibility): the ceremony pins the account's
                // device list; an Astation that names none can't pair.
                let Some(genesis_hash) = genesis_hash else {
                    let failure = VerifyFailure::local(
                        "Atem needs a device list (atem-session r9)",
                        anyhow!(
                            "This Astation doesn't send a device list yet (atem-session r9). Update Astation, then run `atem pair verify`."
                        ),
                    );
                    return Err(
                        abandon_verification(client, &paths.trust, astation_id, failure).await,
                    );
                };
                // host-work-v1 §11.5 (no compatibility): the account the
                // host's encryption key is vouched for, before the reveal.
                let account_id = match crate::pair_verify::verify_keys_account(account_id.as_ref())
                {
                    Ok(account_id) => account_id,
                    Err(failure) => {
                        return Err(abandon_verification(
                            client,
                            &paths.trust,
                            astation_id,
                            failure,
                        )
                        .await);
                    }
                };
                match AstationKeys::from_wire(
                    &sign_pub,
                    &enc_pub,
                    &recovery_sign_pub,
                    &nonce,
                    &genesis_hash,
                ) {
                    Ok(keys) => (keys, account_id),
                    Err(error) => {
                        let failure = VerifyFailure::local(
                            format!("atem refused verifyKeys: {error:#}"),
                            error,
                        );
                        return Err(abandon_verification(
                            client,
                            &paths.trust,
                            astation_id,
                            failure,
                        )
                        .await);
                    }
                }
            }
            AstationMessage::VerifyAbort { reason } => {
                bail!("Astation stopped device verification: {}", shown(&reason))
            }
            _ => bail!("unexpected message during device verification"),
        },
    };

    // r9 (§R9.4): this host's frozen device lists must be readable before
    // the codes are compared and Touch ID is asked (the certificate's list
    // is checked against them); an unreadable copy fails now, the remedy
    // shown here, a short reason without a local path sent to Astation.
    let pairing = capture.sources().paths.pairing.clone();
    let frozen = blocking(move || {
        Ok(crate::session_protocol::membership::frozen_genesis(
            &pairing,
        ))
    })
    .await?;
    if let Err(error) = frozen {
        let failure = VerifyFailure::local(FROZEN_GENESIS_UNREADABLE, anyhow!(error));
        return Err(abandon_verification(client, &paths.trust, astation_id, failure).await);
    }

    // host-work-v1 §11.5: this host's new encryption key for the
    // ceremony's trust generation, vouched for by the new host_channel_key
    // for the account and genesis verifyKeys named, its id durable in the
    // record before the reveal hands it out (only while the pairing this
    // verification runs under is current). In every build: the reveal
    // carries it (required); the key file is written only at the pin.
    let enc_key = {
        let capture = capture.clone();
        let vouch = (
            account_id.clone(),
            atem_client::encoding::Hash32(astation.genesis_hash),
            device_id.clone(),
            zeroize::Zeroizing::new(*handshake.host_channel_seed()),
        );
        blocking(move || {
            let (account_id, genesis_hash, host_id, host_seed) = vouch;
            Ok(crate::pair_verify::make_ceremony_key(
                &capture,
                &crate::session_protocol::r9::host_enc::Vouch {
                    account_id: &account_id,
                    genesis_hash: &genesis_hash,
                    host_id: &host_id,
                    host_trust_gen,
                    host_seed: &host_seed,
                },
            ))
        })
        .await
    };
    let enc_key = match enc_key {
        Ok(Ok(key)) => key,
        Ok(Err(failure)) => {
            return Err(abandon_verification(client, &paths.trust, astation_id, failure).await);
        }
        Err(error) => {
            let failure = crate::pair_verify::not_recorded(format!("{error:#}"));
            return Err(abandon_verification(client, &paths.trust, astation_id, failure).await);
        }
    };

    let reveal = handshake.reveal();
    client
        .send_message(AstationMessage::VerifyReveal {
            device_pub: STANDARD.encode(reveal.device_pub),
            device_sign_pub: STANDARD.encode(reveal.device_sign_pub),
            unlock_auth_pub: STANDARD.encode(reveal.unlock_auth_pub),
            host_channel_pub: atem_client::encoding::b64u(&reveal.host_channel_pub),
            nonce: STANDARD.encode(reveal.nonce_a),
            host_enc_key: crate::pair_verify::RevealHostEncKey::of(&enc_key),
        })
        .await?;
    let code = handshake.safety_code(&astation);
    let transcript = handshake.transcript(&astation);
    capture.apply(|| {
        TrustStore::update(&paths.trust, |trust| {
            trust.set_pending(
                astation_id,
                &device_id,
                handshake.keys(),
                &astation,
                &code,
                &transcript,
            );
            Ok(())
        })
    })?;

    // From here on every failure drops the pending pin and, unless Astation
    // cancelled, tells Astation (`abandon_verification`).
    ui.print(PrintLevel::Info, "");
    ui.print(PrintLevel::Info, &format!("Safety code:  {code}"));
    ui.print(
        PrintLevel::Info,
        "Your Mac shows a code too. They must match exactly.",
    );
    ui.print(
        PrintLevel::Info,
        "Confirm on both, in either order: type y here, and approve on your Mac with Touch ID.",
    );
    // The CLI reads it from its terminal (/dev/tty), never stdin.
    let answer = ui
        .ask(AskKind::YesNo, crate::pair_verify::CODES_QUESTION)
        .await;
    if let Some(failure) = code_failure(code_answer(answer)) {
        return Err(abandon_verification(client, &paths.trust, astation_id, failure).await);
    }

    ui.print(
        PrintLevel::Info,
        "Waiting for your Mac (approve with Touch ID if you haven't yet)…",
    );
    let reply = tokio::select! {
        reply = await_device_verified(client, TOUCH_ID_TIMEOUT) => reply,
        _ = ui.gone() => Err(code_failure(CodeAnswer::Interrupted).expect("a failure")),
    };
    let reply = match reply {
        Ok(reply) => reply,
        Err(failure) => {
            return Err(abandon_verification(client, &paths.trust, astation_id, failure).await);
        }
    };
    let applied = {
        // The raw agent: the whole apply holds the pairing lock already.
        let (paths, agent, capture) = (paths.clone(), raw_agent.clone(), capture.clone());
        let astation_id = astation_id.to_string();
        let (keys, host_seed) = handshake.into_parts();
        let (astation, host_id) = (astation.clone(), device_id.clone());
        let account_id = account_id.clone();
        blocking(move || {
            // The host encryption key this ceremony recorded and revealed
            // is kept with the pin (host-work-v1 §11.5).
            let host = crate::pair_verify::HostPinning {
                astation: &astation,
                host_id: &host_id,
                host_seed: &host_seed,
                account_id: &account_id,
                enc_key: &enc_key,
            };
            crate::pair_verify::apply_device_verified(
                &capture,
                &paths,
                agent.as_ref(),
                &astation_id,
                keys,
                &reply,
                &host,
            )
        })
        .await
    };
    let outcome = match applied {
        Ok(outcome) => outcome,
        Err(error) => {
            let failure = VerifyFailure::local(
                format!("atem could not apply the verification: {error:#}"),
                error,
            );
            return Err(abandon_verification(client, &paths.trust, astation_id, failure).await);
        }
    };

    // Verified: nothing below fails the verification.
    ui.print(
        PrintLevel::Info,
        &format!("✅ Device verified with Astation (safety code {code})."),
    );
    if let Some(warning) = &outcome.warning {
        ui.print(PrintLevel::Warn, &format!("⚠️  {warning}"));
    }
    if let Some(retired) = &outcome.retired {
        ui.print(PrintLevel::Info, retired);
    }
    if ceremony.custody {
        // No escrow (the custody plan's row 12): the runtime's first custody
        // rotation seals the storage key to the custodians once this
        // operation ended (its link never proves a route, ruling O7); the
        // plain device_keys file stays until it completes (O15).
        if let Some(line) = custody_alarm_cleared(&raw_agent, host_trust_gen).await {
            ui.print(PrintLevel::Info, &line);
        }
        ui.print(PrintLevel::Info, CUSTODY_FIRST_ROTATION);
        ui.custody_pending(host_trust_gen);
    } else {
        escrow_after_verification(client, &agent, paths, astation_id, outcome.escrow, ui).await;
    }
    if outcome.key_needed {
        match request_key_after_verification(client, STANDARD.encode(reveal.device_pub)).await {
            None => ui.print(PrintLevel::Info, "Encryption key requested from Astation"),
            Some(warning) => ui.print(PrintLevel::Warn, &format!("⚠️  {warning}")),
        }
    }
    Ok(())
}

/// What `atem pair` says after a verification under unlock custody's gate
/// (the custody plan's row 12): what happens to the storage key next.
pub(crate) const CUSTODY_FIRST_ROTATION: &str = "This device's storage key goes to its custodians with the runtime's first custody rotation; until it completes, custody is pending.";

/// The line saying the cred agent's custody alarm is cleared by this
/// pairing's generation `host_trust_gen` (an alarm-driven re-pair, the
/// custody plan's row 12): only when the agent reports an alarm of an
/// earlier generation. Nothing when it can't be asked.
async fn custody_alarm_cleared(
    agent: &Arc<dyn CredAgentApi>,
    host_trust_gen: u64,
) -> Option<String> {
    let agent = agent.clone();
    let status = blocking(move || agent.custody_status()).await.ok()?;
    let alarm = status.alarm?;
    (alarm.host_trust_gen < host_trust_gen).then(|| {
        format!(
            "The custody alarm of generation {} ({}) is cleared: this pairing is generation {host_trust_gen}, with a new host_channel_key and fresh device keys, and its copies are written again.",
            alarm.host_trust_gen, alarm.code
        )
    })
}

/// The first escrow after a verification outside unlock custody's gate, in
/// this run. Until Astation holds the storage key the plain device_keys
/// file stays on disk.
async fn escrow_after_verification<U: OpUi>(
    client: &mut AstationClient,
    agent: &Arc<dyn CredAgentApi>,
    paths: &CredPaths,
    astation_id: &str,
    escrow: Option<crate::memory::storage_key::StorageRotation>,
    ui: &U,
) {
    use crate::memory::unlock::PairEscrow;
    let escrowed = {
        let mut link = UiLink {
            client: &mut *client,
            ui,
        };
        crate::memory::unlock::pair_escrow(&mut link, agent, paths, astation_id, escrow).await
    };
    match escrowed {
        Ok(PairEscrow::Escrowed(storage_kid)) => ui.print(
            PrintLevel::Info,
            &format!("Astation holds this device's storage key ({storage_kid})."),
        ),
        Ok(PairEscrow::HeldByHome(home)) => ui.print(
            PrintLevel::Info,
            &format!(
                "This device's storage key is held via your home Astation {home}; nothing to do."
            ),
        ),
        Ok(PairEscrow::Nothing) => {}
        Err(error) => ui.print(
            PrintLevel::Warn,
            &format!(
                "⚠️  {}",
                crate::memory::unlock::escrow_failure_message(&error)
            ),
        ),
    }
}

// ── atem pair (first pairing) ──

async fn pair<U: OpUi>(
    save: bool,
    ui: &U,
    calls: &mpsc::UnboundedSender<OpCall>,
    env: &OpEnv,
) -> Result<()> {
    let src = env.sources()?;
    let already = {
        let src = src.clone();
        blocking(move || Ok(crate::status::already_paired(&src))).await?
    };
    if let Some(text) = already {
        ui.print(PrintLevel::Info, text.trim_end());
        return Ok(());
    }
    // The trust state this pairing starts from: its binding is created only
    // if nothing changed meanwhile (another atem pair or atem unpair).
    let before = {
        let src = src.clone();
        blocking(move || crate::pairing::capture(&src)).await?
    };
    let config = src.config.clone();
    ui.print(PrintLevel::Info, "Connecting to Astation...");
    let mut client = env.new_client(&src)?.with_pairing_notice(ui.printer());
    // Local first, then a relay pairing code. Returns the code (or "local").
    let result = guard(ui, client.connect_with_pairing(&config)).await?;
    if result == "local" {
        ui.print(PrintLevel::Info, "Connected to local Astation.");
    } else {
        ui.print(PrintLevel::Info, &format!("Pairing code: {result}"));
        ui.print(
            PrintLevel::Info,
            "Approve the pairing in your Astation app.",
        );
    }
    // Astation's routing id, nothing else (no credentials, no account);
    // trust comes from the verification below. Locally the authenticated
    // loopback challenge named it; over the relay the token-free bootstrap
    // asks for it.
    let (astation_id, attempt_id) = if result == "local" {
        let astation_id = client
            .connected_astation_id()
            .filter(|id| valid_astation_id(id))
            .ok_or_else(|| anyhow!("The local Astation didn't name itself; update Astation."))?
            .to_string();
        (astation_id, String::new())
    } else {
        guard(ui, async {
            tokio::time::timeout(PAIR_INTRODUCTION_WAIT, introduction_from(&mut client, ui))
                .await
                .map_err(|_| anyhow!(PAIRING_EXPIRED))?
        })
        .await?
    };
    let mut active = if result != "local" {
        ui.print(
            PrintLevel::Info,
            "Establishing an authenticated relay session...",
        );
        // The pairing-code connection never learns Astation's identity:
        // encryption messages it held are applied on the authenticated one.
        let held = client.take_held_encryption();
        drop(client);
        // The same attempt: the room's code and the hello's id, so
        // Astation attaches this link to it (never a second code).
        let mut identity = env
            .new_client(&src)?
            .with_pairing_notice(ui.printer())
            .with_pairing_attempt(&result, &attempt_id);
        guard(
            ui,
            identity.connect_relay_identity(config.astation_relay_url(), &astation_id),
        )
        .await
        .map_err(|error| {
            anyhow!("Relay room paired, but device authentication failed: {error:#}")
        })?;
        for message in held {
            identity.hold_encryption(message);
        }
        identity
    } else {
        client
    };
    // The new pairing's binding, in the next host trust generation; the
    // connection goes on under it.
    let after = crate::pairing::bind_new(&src, &before, &astation_id)?;
    active.adopt_binding(&before, &after)?;
    if save {
        // Optional service credentials are separate from pairing: this only
        // records the preference for a later `credentialSync`.
        active.apply_bound(&astation_id, || {
            crate::records::PairingRecord::set_save_credentials(&src.paths.pairing, &astation_id)
        })?;
    }
    ui.print(PrintLevel::Info, "Paired with Astation.");
    // The new connection is the runtime's link from now on; the
    // verification runs on it.
    let held = active.take_held_encryption();
    let (reply, installed) = oneshot::channel();
    calls
        .send(OpCall::Install {
            client: Box::new(active),
            reply,
        })
        .map_err(|_| anyhow!("the atem runtime is stopping"))?;
    installed
        .await
        .map_err(|_| anyhow!("the atem runtime is stopping"))?;
    let mut view = guard(
        ui,
        link_to(calls, env, &astation_id, "the paired Astation", true),
    )
    .await?;
    for message in held {
        view.hold_encryption(message);
    }
    // A failed verification is shown, then makes the result a failure; the
    // pairing stays saved.
    let ceremony = Ceremony {
        rerun: false,
        first_reply: env.first_reply_wait,
        custody: env.custody,
    };
    let verification = verify_device(
        &mut view,
        &astation_id,
        &src.paths.cred,
        env.agent()?,
        ui,
        ceremony,
    )
    .await;
    conclude_verification(
        &mut view,
        ui,
        verification,
        crate::pair_verify::PAIRED_NOT_VERIFIED,
    )
    .await
}

/// How long a first pairing waits for Astation's introduction (the relay's
/// pairing room lives 600 s).
const PAIR_INTRODUCTION_WAIT: Duration = Duration::from_secs(600);

/// The hello is sent again this often until Astation answers (Astation may
/// join the pairing room after it was first sent).
const PAIR_HELLO_EVERY: Duration = Duration::from_secs(3);

const PAIRING_EXPIRED: &str = "Pairing expired before Astation answered. Run `atem pair` again and enter the new code in Astation.";

/// What Astation said back to a pairing hello.
#[derive(Debug, PartialEq, Eq)]
enum PairingReply {
    /// Not about this attempt (another `id`): ignored.
    Other,
    Introduction(String),
    Refused(String),
}

/// Reads one `pairing` message for the attempt `hello_id`.
fn pairing_reply(
    hello_id: &str,
    v: u64,
    op: &str,
    id: &str,
    astation_id: Option<&str>,
    code: Option<&str>,
) -> PairingReply {
    if id != hello_id {
        return PairingReply::Other;
    }
    if v != PAIRING_V {
        return PairingReply::Refused(format!(
            "Astation speaks pairing v{v}; this atem needs v{PAIRING_V}. Update atem or Astation."
        ));
    }
    match (op, astation_id) {
        ("introduction", Some(a)) if code.is_none() && valid_astation_id(a) => {
            PairingReply::Introduction(a.into())
        }
        ("introduction", _) => PairingReply::Refused("Astation sent an invalid introduction.".into()),
        ("error", _) => PairingReply::Refused(match code.unwrap_or_default() {
            "not_signed_in" => {
                "Astation isn't signed in to Agora.Build. Sign in on the Mac, then run `atem pair` again.".into()
            }
            "pairing_cancelled" => "The pairing was cancelled in Astation.".into(),
            "pairing_expired" => PAIRING_EXPIRED.into(),
            "unsupported_version" => {
                "Astation doesn't support this atem's pairing. Update atem or Astation.".into()
            }
            other => format!("Astation refused the pairing ({}).", shown(other)),
        }),
        _ => PairingReply::Refused("Astation sent an unknown pairing message. Update atem.".into()),
    }
}

/// The token-free pairing bootstrap v1 on the pairing connection: sends
/// `pairing hello{id}` (again every few seconds, same `id`) until
/// Astation's `introduction{id, astation_id}`, applying (or holding)
/// encryption messages on the way; returns Astation's routing id and the
/// hello's id (the attempt the identity link continues). The relay buffers
/// nothing, so the same hello is resent until Astation is in the room. A
/// `credentialSync` (an Astation from
/// before the bootstrap) is refused with an upgrade message: no legacy
/// fallback.
async fn introduction_from<U: OpUi>(
    client: &mut AstationClient,
    ui: &U,
) -> Result<(String, String)> {
    let hello_id = uuid::Uuid::new_v4().to_string();
    let hello = || AstationMessage::Pairing {
        v: PAIRING_V,
        op: "hello".into(),
        id: hello_id.clone(),
        astation_id: None,
        code: None,
    };
    let mut every = tokio::time::interval(PAIR_HELLO_EVERY);
    loop {
        let message = tokio::select! {
            _ = every.tick() => {
                client.send_message(hello()).await?;
                continue;
            }
            message = client.recv_message_async() => message,
        };
        let Some(message) = message else {
            bail!("Astation connection closed before Astation answered the pairing.");
        };
        match client.handle_encryption_message(&message).await {
            Ok(Some(status)) => {
                if status != crate::websocket_client::HOLDING_ENCRYPTION && !status.is_empty() {
                    ui.print(PrintLevel::Info, &shown(&status));
                }
                continue;
            }
            Ok(None) => {}
            Err(error) => {
                ui.print(
                    PrintLevel::Warn,
                    &format!(
                        "Ignored an encryption message: {}",
                        shown(&format!("{error:#}"))
                    ),
                );
                continue;
            }
        }
        match message {
            AstationMessage::Pairing {
                v,
                op,
                id,
                astation_id,
                code,
            } => match pairing_reply(
                &hello_id,
                v,
                &op,
                &id,
                astation_id.as_deref(),
                code.as_deref(),
            ) {
                PairingReply::Other => {}
                PairingReply::Introduction(astation_id) => return Ok((astation_id, hello_id)),
                PairingReply::Refused(why) => bail!(why),
            },
            AstationMessage::PairingInvalid { reason } => bail!(
                "Astation sent an invalid pairing message ({}). Update atem or Astation, then run `atem pair` again.",
                shown(&reason)
            ),
            AstationMessage::CredentialSync { .. } => bail!(
                "This Astation uses the old credential-based pairing. Update Astation, then run `atem pair` again."
            ),
            _ => {}
        }
    }
}

// ── atem cred unlock | projects ──

async fn cred_unlock<U: OpUi>(
    ui: &U,
    calls: &mpsc::UnboundedSender<OpCall>,
    env: &OpEnv,
) -> Result<()> {
    use crate::memory::trust::TrustStore;
    use crate::memory::unlock::{
        already_unlocked, migration_pending, unlock_and_rotate, unlock_home,
    };
    let src = env.sources()?;
    let paths = &src.paths.cred;
    let home = unlock_home(&src)?;
    if env.custody {
        return cred_unlock_custody(ui, calls, env, &src, &home).await;
    }
    let agent = env.agent()?;
    let nothing_to_do = {
        let (agent, paths, home) = (agent.clone(), paths.clone(), home.clone());
        blocking(move || already_unlocked(agent.as_ref(), &paths, &home)).await?
    };
    if let Some(message) = nothing_to_do {
        ui.print(PrintLevel::Info, &message);
        if migration_pending(&TrustStore::load_from(&paths.trust)?, &home)? {
            ui.print(
                PrintLevel::Info,
                "Finishing the encryption migration with Astation…",
            );
            let view = link_to(calls, env, &home, "this device's home Astation", true).await?;
            match view.finish_pending_migration(&home).await {
                Ok(Some(status)) => ui.print(PrintLevel::Info, &shown(&status)),
                Ok(None) => {}
                Err(error) => ui.print(
                    PrintLevel::Warn,
                    &format!("⚠️  {}", shown(&format!("{error:#}"))),
                ),
            }
        }
        return Ok(());
    }
    let mut view = link_to(calls, env, &home, "this device's home Astation", true).await?;
    // Every cred-agent request from here on (finishing the unlock, rotation,
    // escrow) runs only while the pairing the link authenticated under is
    // current: a grant or ack arriving after `atem unpair` is dropped.
    let capture = view
        .capture()
        .cloned()
        .ok_or_else(|| anyhow!(crate::pairing::NO_BINDING))?;
    let agent: Arc<dyn CredAgentApi> = Arc::new(crate::pairing::BoundAgent::new(capture, agent)?);
    {
        let mut link = UiLink {
            client: &mut view,
            ui,
        };
        unlock_and_rotate(
            &mut link,
            &agent,
            paths,
            &home,
            crate::memory::unlock::UNLOCK_TIMEOUT,
        )
        .await?;
    }
    settle_encryption(&mut view, ui).await;
    // The report sent on connect was skipped (the keys were still locked);
    // send it now. Best effort, like on connect.
    let _ = view
        .report_credential_projects_with(None, env.agent()?)
        .await;
    Ok(())
}

/// `atem cred unlock` behind unlock custody's gate (plan rows 10 and 11;
/// e2e-encryption.md "Unlock custody (#234)", "`atem cred unlock`"): every
/// custodian at the host's committed head is asked at once
/// (`custody_unlock::unlock`): through the hints and r9 (the bridge's
/// carrier, which joins this run through `OpEnv::unlocks`), and on the
/// runtime's Astation link when the paired Astation is a custodian (asked
/// for now, used once it is up while the unlock is open). Only a
/// custodian's `atem-unlock-grant-v2` unlocks; no v1 rotation or escrow
/// follows: rotating to the custodians is the runtime's driver's. `K` is
/// asked for as today, on the link (with none, the command says to run it
/// again once Astation is connected).
async fn cred_unlock_custody<U: OpUi>(
    ui: &U,
    calls: &mpsc::UnboundedSender<OpCall>,
    env: &OpEnv,
    src: &Sources,
    home: &str,
) -> Result<()> {
    use crate::memory::custody_unlock::{LinkPath, LinkSlot, custodians_of, unlock};
    use crate::memory::trust::TrustStore;
    use crate::memory::unlock::{migration_pending, request_missing_key};
    use crate::memory::verification::key_needed;
    let paths = &src.paths.cred;
    let agent = env.agent()?;
    let nothing_to_do = {
        let (agent, paths, home) = (agent.clone(), paths.clone(), home.to_string());
        blocking(move || {
            let status = agent.status()?;
            Ok(
                (status.unlocked && !key_needed(&paths, agent.as_ref(), &home)?)
                    .then(|| status.storage_kid.unwrap_or_default()),
            )
        })
        .await?
    };
    if let Some(kid) = nothing_to_do {
        ui.print(
            PrintLevel::Info,
            &format!("Already unlocked (storage key {kid})."),
        );
        if migration_pending(&TrustStore::load_from(&paths.trust)?, home)? {
            ui.print(
                PrintLevel::Info,
                "Finishing the encryption migration with Astation…",
            );
            let view = link_to(calls, env, home, "this device's home Astation", true).await?;
            match view.finish_pending_migration(home).await {
                Ok(Some(status)) => ui.print(PrintLevel::Info, &shown(&status)),
                Ok(None) => {}
                Err(error) => ui.print(
                    PrintLevel::Warn,
                    &format!("⚠️  {}", shown(&format!("{error:#}"))),
                ),
            }
        }
        return Ok(());
    }
    // Every cred-agent request from here on runs only while the pairing
    // this command started under is current (a grant after `atem unpair`
    // is dropped), whichever path brings it.
    let captured = crate::pairing::Captured::now(src)?;
    let agent: Arc<dyn CredAgentApi> =
        Arc::new(crate::pairing::BoundAgent::new(captured.clone(), agent)?);
    let paired = crate::records::PairingRecord::load(&src.paths.pairing)?
        .map(|record| record.astation_id)
        .ok_or_else(|| anyhow!(crate::pairing::NO_BINDING))?;
    let status = {
        let agent = agent.clone();
        blocking(move || agent.status()).await?
    };
    // The link: asked for at once, used when it comes (the paired
    // Astation's, authenticated under this pairing).
    let (reply, answer) = oneshot::channel();
    let asked = calls
        .send(OpCall::Link {
            encryption: true,
            credentials: false,
            reply,
        })
        .is_ok();
    let link_of = {
        let (paired, state) = (paired.clone(), captured.state.clone());
        move |view: AstationClient| {
            (view.connected_astation_id() == Some(paired.as_str())
                && view.capture().is_some_and(|c| c.state == state))
            .then_some(OwnedUiLink { client: view, ui })
        }
    };
    let waiting = async move {
        if !asked {
            return None;
        }
        answer.await.ok()?.ok().and_then(link_of)
    };
    let link: Option<OwnedUiLink<'_, U>> = if status.unlocked {
        // Unlocked, but `K` is missing: asked for below.
        ui.print(
            PrintLevel::Info,
            &format!(
                "Already unlocked (storage key {}).",
                status.storage_kid.unwrap_or_default()
            ),
        );
        tokio::time::timeout(env.link_wait, waiting)
            .await
            .ok()
            .flatten()
    } else {
        let custodians = {
            let (paths, paired) = (paths.clone(), paired.clone());
            blocking(move || custodians_of(&paths, Some(&paired))).await?
        };
        ui.print(
            PrintLevel::Info,
            &format!(
                "Asking this host's unlock custodians ({}) to release its storage key…",
                custodians.all.join(", ")
            ),
        );
        let mut path = match &custodians.link {
            Some(device) => Some(LinkPath {
                astation_id: paired.clone(),
                device: device.clone(),
                slot: LinkSlot::Waiting(Box::pin(waiting)),
            }),
            None => {
                ui.print(
                    PrintLevel::Info,
                    &format!(
                        "Astation {paired} isn't one of them: only their notices carry this unlock."
                    ),
                );
                None
            }
        };
        let say = |level: PrintLevel, text: &str| ui.print(level, text);
        let granted = unlock(
            &env.unlocks,
            &agent,
            paths,
            &mut path,
            &say,
            crate::memory::unlock::UNLOCK_TIMEOUT,
        )
        .await?;
        let by = granted
            .signer
            .map(|signer| format!(", released by {signer}"))
            .unwrap_or_default();
        ui.print(
            PrintLevel::Info,
            &format!("✅ Unlocked (storage key {}{by}).", granted.storage_kid),
        );
        match path.map(|p| p.slot) {
            Some(LinkSlot::Up(l)) => Some(l),
            Some(LinkSlot::Waiting(waiting)) => {
                // `K` may be needed: the link a little longer.
                let needed = {
                    let (agent, paths, home) = (agent.clone(), paths.clone(), home.to_string());
                    blocking(move || key_needed(&paths, agent.as_ref(), &home)).await?
                };
                if needed {
                    tokio::time::timeout(env.link_wait, waiting)
                        .await
                        .ok()
                        .flatten()
                } else {
                    None
                }
            }
            _ => None,
        }
    };
    let Some(mut link) = link else {
        let needed = {
            let (agent, paths, home) = (agent.clone(), paths.clone(), home.to_string());
            blocking(move || key_needed(&paths, agent.as_ref(), &home)).await?
        };
        if needed {
            ui.print(
                PrintLevel::Warn,
                "⚠️  The account key wasn't asked for: Astation isn't connected. Run `atem cred unlock` again once it is.",
            );
        }
        return Ok(());
    };
    request_missing_key(&mut link, &agent, paths, &paired).await?;
    settle_encryption(&mut link.client, ui).await;
    // The report sent on connect was skipped (the keys were still locked);
    // send it now. Best effort, like on connect.
    let _ = link
        .client
        .report_credential_projects_with(None, env.agent()?)
        .await;
    Ok(())
}

/// An `AstationLink` that owns its link handle, its output to the CLI: the
/// link `atem cred unlock` gets while its unlock runs.
pub(crate) struct OwnedUiLink<'a, U: OpUi> {
    pub client: AstationClient,
    pub ui: &'a U,
}

impl<U: OpUi> AstationLink for OwnedUiLink<'_, U> {
    async fn send(&mut self, message: AstationMessage) -> Result<()> {
        self.client.send_message(message).await
    }

    async fn recv(&mut self) -> Option<AstationMessage> {
        self.client.recv_message_async().await
    }

    async fn apply_encryption(&mut self, message: &AstationMessage) -> Result<Option<String>> {
        self.client.handle_encryption_message(message).await
    }

    fn print(&mut self, level: PrintLevel, text: &str) {
        self.ui.print(level, text);
    }
}

async fn cred_projects<U: OpUi>(
    cwd: Option<std::path::PathBuf>,
    ui: &U,
    calls: &mpsc::UnboundedSender<OpCall>,
    env: &OpEnv,
) -> Result<()> {
    let src = env.sources()?;
    let trust = crate::memory::trust::TrustStore::load_from(&src.paths.cred.trust)?;
    let home = trust
        .home()
        .ok_or_else(|| anyhow!("Verify this device with Astation first"))?
        .to_string();
    let agent = env.agent()?;
    let status = agent.clone();
    if !blocking(move || status.status().map(|status| status.unlocked)).await? {
        bail!(LOCKED);
    }
    let view = link_to(calls, env, &home, "this device's home Astation", false).await?;
    view.report_credential_projects_with(cwd, agent)
        .await
        .context("Project reporting requires an updated, unlocked Atem cred agent")?;
    ui.print(PrintLevel::Info, "Sent project suggestions to Astation.");
    Ok(())
}

// ── The paired-token refresh ──

/// Fresh paired credentials for `astation_id`: Astation sends a
/// `credentialSync` on connect and whenever it refreshes its own session;
/// the link applies them. When they aren't fresh yet, waits for the next.
async fn token<U: OpUi>(
    astation_id: Option<String>,
    ui: &U,
    calls: &mpsc::UnboundedSender<OpCall>,
    env: &OpEnv,
) -> Result<()> {
    let astation_id = astation_id.ok_or_else(|| anyhow!("no Astation named for the token"))?;
    let src = env.sources()?;
    let sso_url = src.config.effective_sso_url();
    let fresh =
        || crate::sso_auth::fresh_shared(&src.paths.pairing, sso_url, &astation_id).is_some();
    if fresh() {
        return Ok(());
    }
    let mut view =
        link_routing(calls, env, &astation_id, "the paired Astation", false, true).await?;
    if fresh() {
        return Ok(());
    }
    // The link routes `credentialSync` here from now on.
    ui.print(PrintLevel::Info, "Waiting for Astation's credentials…");
    let view_recv = async {
        loop {
            match view.recv_message_async().await {
                Some(AstationMessage::CredentialSync {
                    access_token,
                    refresh_token,
                    expires_at,
                    login_id,
                    astation_id: from,
                    ..
                }) if from == astation_id => {
                    // Saved only under the pairing the link authenticated with.
                    let login = crate::records::Login::shared_by_astation(
                        login_id,
                        crate::records::Tokens {
                            access_token,
                            refresh_token,
                            expires_at,
                        },
                    );
                    view.apply_bound(&from, || {
                        crate::records::PairingRecord::receive_login(
                            &src.paths.pairing,
                            &from,
                            login,
                            None,
                        )
                    })?;
                    return Ok(());
                }
                Some(_) => continue,
                None => bail!("Astation closed the connection before sending credentials"),
            }
        }
    };
    tokio::time::timeout(CREDENTIALS_WAIT, view_recv)
        .await
        .map_err(|_| anyhow!("timed out waiting for Astation"))?
}

#[cfg(test)]
mod pairing_bootstrap_tests {
    use super::{PairingReply, pairing_reply, valid_astation_id};

    const ID: &str = "aaaaaaaa-0000-4000-8000-000000000001";

    #[test]
    fn only_a_v1_introduction_for_this_attempt_names_astation() {
        let r =
            |v, op, id, a: Option<&str>, code: Option<&str>| pairing_reply(ID, v, op, id, a, code);
        assert_eq!(
            r(1, "introduction", ID, Some("astation-46307CB4-1707"), None),
            PairingReply::Introduction("astation-46307CB4-1707".into())
        );
        // Another attempt's message is no answer.
        assert_eq!(
            r(1, "introduction", "other", Some("astation-x"), None),
            PairingReply::Other
        );
        for refused in [
            r(2, "introduction", ID, Some("astation-x"), None),
            r(1, "introduction", ID, None, None),
            r(1, "introduction", ID, Some("bad id/../x"), None),
            r(1, "introduction", ID, Some(""), None),
            r(1, "error", ID, None, Some("pairing_cancelled")),
            r(1, "error", ID, None, Some("weird")),
            r(
                1,
                "introduction",
                ID,
                Some("astation-x"),
                Some("pairing_cancelled"),
            ),
            r(1, "hello", ID, None, None),
        ] {
            assert!(matches!(refused, PairingReply::Refused(_)), "{refused:?}");
        }
    }

    #[test]
    fn a_routing_id_is_short_and_plain() {
        assert!(valid_astation_id(
            "astation-46307CB4-1707-433C-855D-8B6B27279625"
        ));
        assert!(!valid_astation_id(&"a".repeat(129)));
        assert!(!valid_astation_id("a b"));
        assert!(!valid_astation_id("a/b"));
    }
}
