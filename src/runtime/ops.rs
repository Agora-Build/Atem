//! Astation operations in the broker: `atem pair` (the first pairing, or the
//! verification of an existing one) and the unlocks of this host's keys run
//! here, on the broker's own Astation link. The CLI is only the user
//! interface (`print`/`ask` out, `answer` in, `done` at the end; see
//! `op_client.rs`). One pairing runs alone; unlocks run beside each other,
//! at most one for the whole host and one for each session, and a command
//! that needs one already open waits for it ([`Waiters`]). While one runs,
//! the handshake replies it waits for are routed to it (`app/op_route.rs`)
//! and dropped once it ended. An operation nobody waits for any more ends
//! as a failure (device verification tells Astation with `verifyAbort`),
//! but for an unlock an app asked for; a lost link ends a pairing too,
//! never replayed. See designs/agent-runtime.md "Astation operations
//! through the runtime".

use super::protocol::{AnswerValue, AskKind, OpKind, PrintLevel, RuntimeMsg};
use crate::memory::cred_agent::{CredAgentApi, Opening, blocking, default_agent};
use crate::memory::custody_unlock::OwnerDenied;
use crate::memory::unlock::shown;
use crate::pair_verify::{CodeAnswer, VerifyFailure};
use crate::pairing_wire::{PAIRING_V, valid_astation_id};
use crate::paths::CredPaths;
use crate::profile::Sources;
use crate::runtime::custody::unlock::session_of;
use crate::websocket_client::{AstationClient, AstationMessage};
use anyhow::{Result, anyhow, bail};
use atem_client::custody::unlock::AskedBy;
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

/// An operation's id in this runtime.
pub(super) type OpId = u64;

/// What an operation does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Op {
    Pair,
    /// An unlock: who asks, for the whole host or for the session named.
    Unlock(AskedBy),
}

impl Op {
    pub(super) fn kind(&self) -> OpKind {
        match self {
            Op::Pair => OpKind::Pair,
            Op::Unlock(_) => OpKind::CredUnlock,
        }
    }

    /// The session an unlock is for; none for the whole host's.
    pub(super) fn session(&self) -> Option<&str> {
        match self {
            Op::Pair => None,
            Op::Unlock(by) => session_of(by),
        }
    }

    /// Whether one that asks for `other` waits for this one instead.
    pub(super) fn serves(&self, other: &Op) -> bool {
        matches!((self, other), (Op::Unlock(_), Op::Unlock(_))) && self.session() == other.session()
    }
}

/// The operation's user interface: the CLI that asked for it.
pub(crate) trait OpUi: Send + Sync {
    fn print(&self, level: PrintLevel, text: &str);
    /// `print` at info level, as a closure (pairing lines from the client).
    fn printer(&self) -> Arc<dyn Fn(&str) + Send + Sync>;
    /// The answer; `None` once the CLI went away.
    fn ask(&self, kind: AskKind, text: &str) -> impl Future<Output = Option<AnswerValue>> + Send;
    /// Completes once the CLI went away.
    fn gone(&self) -> impl Future<Output = ()> + Send;
    /// The operation verified this host (unlock custody) in
    /// `host_trust_gen`: its `done` tells the CLI to wait for the runtime's
    /// first custody rotation there (the custody plan's row 12, ruling O7).
    fn custody_pending(&self, host_trust_gen: u64);
}

/// How a message goes to one client.
pub(super) type Out = Arc<dyn Fn(RuntimeMsg) + Send + Sync>;

/// A command waiting for an operation.
struct Waiter {
    client: u64,
    request_id: String,
    out: Out,
}

#[derive(Default)]
struct Waiting {
    /// Every line the operation printed, for a command that comes later.
    said: Vec<(PrintLevel, String)>,
    /// How it ended, for a command that comes before the broker took it off.
    done: Option<Done>,
    waiters: Vec<Waiter>,
}

#[derive(Clone)]
struct Done {
    ok: bool,
    error: Option<String>,
    custody_gen: Option<u64>,
}

impl Done {
    fn to(&self, request_id: &str) -> RuntimeMsg {
        RuntimeMsg::Done {
            request_id: request_id.to_string(),
            ok: self.ok,
            error: self.error.clone(),
            custody_gen: self.custody_gen,
        }
    }
}

fn printed(request_id: &str, level: PrintLevel, text: &str) -> RuntimeMsg {
    RuntimeMsg::Print {
        request_id: request_id.to_string(),
        level,
        text: text.to_string(),
    }
}

impl Waiting {
    fn tell(&self, message: impl Fn(&str) -> RuntimeMsg) {
        for waiter in &self.waiters {
            (waiter.out)(message(&waiter.request_id));
        }
    }
}

/// The commands that wait for one operation: each is told what it prints,
/// from its first line, and how it ends.
#[derive(Clone, Default)]
pub(super) struct Waiters(Arc<std::sync::Mutex<Waiting>>);

impl Waiters {
    fn lock(&self) -> std::sync::MutexGuard<'_, Waiting> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn join(&self, client: u64, request_id: String, out: Out) {
        let mut waiting = self.lock();
        for (level, text) in &waiting.said {
            out(printed(&request_id, *level, text));
        }
        if let Some(done) = &waiting.done {
            out(done.to(&request_id));
        }
        waiting.waiters.push(Waiter {
            client,
            request_id,
            out,
        });
    }

    /// `client` went away: whether it waited, and nobody else does.
    pub(super) fn leave(&self, client: u64) -> bool {
        let mut waiting = self.lock();
        let before = waiting.waiters.len();
        waiting.waiters.retain(|w| w.client != client);
        waiting.waiters.is_empty() && before > 0
    }

    /// No command waits.
    pub(super) fn is_empty(&self) -> bool {
        self.lock().waiters.is_empty()
    }

    /// Whether `client`'s `request_id` waits for this one.
    pub(super) fn has(&self, client: u64, request_id: &str) -> bool {
        self.lock()
            .waiters
            .iter()
            .any(|w| w.client == client && w.request_id == request_id)
    }

    fn tell(&self, message: impl Fn(&str) -> RuntimeMsg) {
        self.lock().tell(message);
    }

    fn print(&self, level: PrintLevel, text: &str) {
        let mut waiting = self.lock();
        waiting.said.push((level, text.to_string()));
        waiting.tell(|request_id| printed(request_id, level, text));
    }

    fn done(&self, done: Done) {
        let mut waiting = self.lock();
        waiting.tell(|request_id| done.to(request_id));
        waiting.done = Some(done);
    }
}

/// The broker's `OpUi`: messages to the commands that wait, their answers
/// back.
pub(super) struct ClientUi {
    waiters: Waiters,
    answers: tokio::sync::Mutex<mpsc::UnboundedReceiver<(u64, AnswerValue)>>,
    next_question: AtomicU64,
    gone: watch::Receiver<bool>,
    /// `custody_pending`'s generation, sent with `done`.
    custody_gen: std::sync::Mutex<Option<u64>>,
}

impl ClientUi {
    pub(super) fn new(
        waiters: Waiters,
        answers: mpsc::UnboundedReceiver<(u64, AnswerValue)>,
        gone: watch::Receiver<bool>,
    ) -> Self {
        Self {
            waiters,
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
        self.waiters.done(Done {
            ok,
            error,
            custody_gen,
        });
    }
}

impl OpUi for ClientUi {
    fn print(&self, level: PrintLevel, text: &str) {
        self.waiters.print(level, text);
    }

    fn printer(&self) -> Arc<dyn Fn(&str) + Send + Sync> {
        let waiters = self.waiters.clone();
        Arc::new(move |text: &str| waiters.print(PrintLevel::Info, text))
    }

    async fn ask(&self, kind: AskKind, text: &str) -> Option<AnswerValue> {
        let question_id = self.next_question.fetch_add(1, Ordering::SeqCst) + 1;
        self.waiters.tell(|request_id| RuntimeMsg::Ask {
            request_id: request_id.to_string(),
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
    /// The unlock record `atem cred unlock` shares with the bridge's r9
    /// carrier (unlock custody, #234; `runtime::custody::unlock`).
    pub unlocks: crate::runtime::custody::unlock::Unlocks,
    /// Tests: how long `atem pair` waits between installing its link and
    /// the ceremony, so broker passes run in between.
    #[cfg(test)]
    pub install_settle: Duration,
}

impl OpEnv {
    /// This user's profile (read when each operation starts) and cred agent.
    pub fn for_user() -> Self {
        Self {
            profile: Arc::new(Sources::current),
            agent: Arc::new(|| Ok(default_agent())),
            link_wait: LINK_WAIT,
            first_reply_wait: crate::pair_verify::FIRST_REPLY_TIMEOUT,
            unlocks: crate::runtime::custody::unlock::Unlocks::new(),
            #[cfg(test)]
            install_settle: Duration::ZERO,
        }
    }

    /// The profile `src` and the cred agent `agent`.
    #[cfg(test)]
    pub fn for_profile(src: Sources, agent: Arc<dyn CredAgentApi>) -> Self {
        Self {
            profile: Arc::new(move || Ok(src.clone())),
            agent: Arc::new(move || Ok(agent.clone())),
            link_wait: LINK_WAIT,
            first_reply_wait: crate::pair_verify::FIRST_REPLY_TIMEOUT,
            unlocks: crate::runtime::custody::unlock::Unlocks::new(),
            install_settle: Duration::ZERO,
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

    /// `atem pair` waits `settle` between installing its link and the
    /// ceremony (the window broker passes run in).
    #[cfg(test)]
    pub fn with_install_settle(mut self, settle: Duration) -> Self {
        self.install_settle = settle;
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
            unlocks: crate::runtime::custody::unlock::Unlocks::new(),
            install_settle: Duration::ZERO,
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
        op: OpId,
        /// The link, or why the saved session couldn't authenticate it.
        reply: oneshot::Sender<Result<AstationClient, String>>,
    },
    /// A first pairing's authenticated client becomes the broker's link,
    /// and the operation's handle on it (its replies routed to it) in the
    /// same step: no broker pass runs
    /// between the two, so a paired host's local link, which a pass drops
    /// unless an operation runs on it (relay only), carries the ceremony.
    Install {
        client: Box<AstationClient>,
        reply: oneshot::Sender<Option<AstationClient>>,
    },
    /// The verification of an existing pairing: the link's pairing moves to
    /// the next trust generation before the ceremony
    /// (`App::rebind_for_verification`).
    Rebind {
        astation_id: String,
        reply: oneshot::Sender<
            Result<(crate::pairing::TrustState, crate::pairing::TrustState), String>,
        >,
    },
    /// The operation ended (its `done` was sent).
    Finished {
        op: OpId,
        ok: bool,
        /// An unlock ended by the owner's denial.
        denied: bool,
    },
}

/// What an operation runs with: its id, and the broker's loop.
pub(super) struct OpCalls {
    pub id: OpId,
    pub tx: mpsc::UnboundedSender<OpCall>,
}

impl OpCalls {
    fn send(&self, call: OpCall) -> Result<()> {
        self.tx
            .send(call)
            .map_err(|_| anyhow!("the atem runtime is stopping"))
    }
}

/// Runs `op` on its own task; `done` and then `Finished` follow, also when
/// it panics.
pub(super) fn start(op: Op, ui: ClientUi, calls: OpCalls, env: OpEnv) {
    tokio::spawn(async move {
        let kind = op.kind();
        let run = std::panic::AssertUnwindSafe(run(op, &ui, &calls, &env))
            .catch_unwind()
            .await;
        let denied = matches!(&run, Ok(Err(error)) if error.is::<OwnerDenied>());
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
            op: calls.id,
            ok,
            denied,
        });
    });
}

async fn run<U: OpUi>(op: Op, ui: &U, calls: &OpCalls, env: &OpEnv) -> Result<()> {
    match op {
        // Verification ends itself when the CLI goes away (`verifyAbort`).
        Op::Pair => pair(ui, calls, env).await,
        Op::Unlock(by) => guard(ui, cred_unlock(ui, calls, env, &by)).await,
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
async fn link(calls: &OpCalls, wait: Duration) -> Result<AstationClient> {
    let (reply, answer) = oneshot::channel();
    calls.send(OpCall::Link {
        op: calls.id,
        reply,
    })?;
    tokio::time::timeout(wait, answer)
        .await
        .map_err(|_| anyhow!(NO_LINK))?
        .map_err(|_| anyhow!(NO_LINK))?
        .map_err(|advice| anyhow!(advice))
}

/// `link`, which must be authenticated with `astation_id` (`what` names it).
async fn link_to(
    calls: &OpCalls,
    env: &OpEnv,
    astation_id: &str,
    what: &str,
) -> Result<AstationClient> {
    let view = link(calls, env.link_wait).await?;
    linked_to(view, astation_id, what)
}

/// `view`, which must be authenticated with `astation_id` (`what` names it).
fn linked_to(view: AstationClient, astation_id: &str, what: &str) -> Result<AstationClient> {
    match view.connected_astation_id() {
        Some(id) if id == astation_id => Ok(view),
        other => bail!(
            "The atem runtime is connected to Astation {}, not {what} ({astation_id})",
            other.unwrap_or("(unknown)")
        ),
    }
}

/// The end of `atem pair`, on either path, after the ceremony: the
/// verdict (`verification_result`, ending a failure with `failed`).
async fn conclude_verification<U: OpUi>(
    ui: &U,
    verification: Result<Option<String>>,
    failed: &'static str,
) -> Result<()> {
    // The verification's closing line (a pairing during the account's
    // recovery: when this host is usable), last.
    let closing = verification.as_ref().ok().cloned().flatten();
    crate::pair_verify::verification_result(verification.map(|_| ()), failed, |line| {
        ui.print(PrintLevel::Warn, line)
    })?;
    if let Some(line) = closing {
        ui.print(PrintLevel::Info, &line);
    }
    Ok(())
}

// ── atem pair (an existing pairing's verification) ──

/// Verifies this device with `astation_id`, the paired Astation.
async fn verify_pairing<U: OpUi>(
    ui: &U,
    calls: &OpCalls,
    env: &OpEnv,
    src: &Sources,
    astation_id: String,
) -> Result<()> {
    // Every verification draws fresh keys (unlock custody, the custody
    // plan's rows 12 and 13): a device verified before device lists were
    // pinned, or a re-pair's retry after its ceremony failed or was
    // cancelled (`atem unpair` keeps cred/state.json), verifies like any
    // other, so nothing of its key files is needed first.
    let agent = env.agent()?;
    let mut view = guard(ui, link_to(calls, env, &astation_id, "the paired Astation")).await?;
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
        first_reply: env.first_reply_wait,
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
    conclude_verification(ui, verification, crate::pair_verify::PAIRED_NOT_VERIFIED).await
}

/// How a verification's ceremony runs. Every verification draws fresh
/// device keys (unlock custody, the custody plan's rows 12 and 13),
/// retiring this device's key files at the pin, and escrows nothing: the
/// runtime's first custody rotation seals the storage key to the
/// custodians once the operation ended, which its CLI waits for.
#[derive(Clone, Copy)]
pub(crate) struct Ceremony {
    /// How long Astation has to answer `verifyCommit`: none answering is a
    /// failure (nothing pinned).
    pub first_reply: Duration,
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
/// Verified, the line the command ends with, if any: a pairing during the
/// account's recovery (#234 item 2) says when this host is usable.
pub(crate) async fn verify_device<U: OpUi>(
    client: &mut AstationClient,
    astation_id: &str,
    paths: &CredPaths,
    raw_agent: Arc<dyn CredAgentApi>,
    ui: &U,
    ceremony: Ceremony,
) -> Result<Option<String>> {
    use crate::memory::device_keys::DeviceKeys;
    use crate::memory::trust::TrustStore;
    use crate::memory::verification::{AstationKeys, Handshake};
    use crate::pair_verify::{
        TOUCH_ID_TIMEOUT, abandon_verification, await_device_verified, code_failure,
        next_verify_message,
    };

    // The pairing this verification runs under: every cred-agent request,
    // the pending pin and Astation's certificate apply only while it is
    // current.
    let capture = client
        .capture()
        .cloned()
        .ok_or_else(|| anyhow!(crate::pairing::NO_BINDING))?;
    capture.bound_to(astation_id)?;
    // The device id is this atem's relay identity (`atem_id`): Astation checks it
    // equals the id the connection authenticated as.
    let device_id = client.device_atem_id();
    // Every verification draws fresh device keys (unlock custody, the
    // custody plan's rows 12 and 13: the ruling of 2026-12-17), whatever key
    // files this device has: they are retired at the pin.
    let handshake = Handshake::start(DeviceKeys::generate());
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
        // No answer pins nothing: the fresh keys were never verified, so
        // the pairing isn't done (the custody plan's row 12, the
        // re-review's M9).
        Some(Err(_)) => {
            let secs = ceremony.first_reply.as_secs();
            let failure = VerifyFailure::local(
                format!("no answer from Astation within {secs} s on atem"),
                anyhow!(
                    "Astation didn't answer the verification within {secs} s, so nothing was pinned."
                ),
            );
            return Err(abandon_verification(client, &paths.trust, astation_id, failure).await);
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
                            "This Astation doesn't send a device list yet (atem-session r9). Update Astation, then run `atem pair`."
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
    // the codes are compared and the Astation device asked to approve (the certificate's list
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

    // The first kind of machine proof this machine has; a TPM can take a
    // second.
    let machine = {
        let pairing = capture.sources().paths.pairing.clone();
        blocking(move || Ok(crate::machine_proof::register(&pairing))).await?
    };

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
            machine: machine.machine.to_json(),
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
        "Your Astation device shows a code too. They must match exactly.",
    );
    ui.print(
        PrintLevel::Info,
        "Confirm on both, in either order: type y here, and approve on that device.",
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
        "Waiting for your Astation device to approve…",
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
                machine: &machine,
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
    let (outcome, waits_until) = match applied {
        Ok(applied) => applied,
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
    // No escrow (the custody plan's rows 12 and 13): the runtime's first
    // custody rotation seals the storage key to the custodians once this
    // operation ended (its link never proves a route, ruling O7); the plain
    // device_keys file stays until it completes (O15).
    if let Some(line) = custody_alarm_cleared(&raw_agent, host_trust_gen).await {
        ui.print(PrintLevel::Info, &line);
    }
    // A pairing during the account's recovery (#234 item 2, option B; owner
    // decision 2026-12-20): this host's own add_host waits behind it, its
    // 24 h counted from now on its own clock; custody's first rotation runs
    // once it takes effect, so the CLI waits for none.
    let closing = match waits_until {
        Some(effective_at) => {
            ui.print(PrintLevel::Info, CUSTODY_AFTER_RECOVERY);
            Some(recovering_line(
                effective_at,
                crate::session_protocol::membership::host_now().wall_ms,
            ))
        }
        None => {
            ui.print(PrintLevel::Info, CUSTODY_FIRST_ROTATION);
            ui.custody_pending(host_trust_gen);
            None
        }
    };
    // K rotation v2: no `keyRequest`. A host lacking the account's key
    // asks the managers itself (the runtime's `key_needed` hint), and a
    // manager online answers over this host's channel (`host.keys`).
    if let Some(line) = outcome.key.as_ref().and_then(key_line) {
        ui.print(PrintLevel::Info, &line);
    }
    Ok(closing)
}

/// What a verification says about the account key once its items were
/// handed to the cred agent (K rotation v2), when it has something to say:
/// the key this host still lacks, or the state it waits for.
pub(crate) fn key_line(status: &atem_client::account_key::KeyStatus) -> Option<String> {
    use atem_client::account_key::KeyNeed;
    let Some(kid) = status.current_kid.as_deref() else {
        // As `atem status` says it (review 2 of PR B, M7).
        return Some(
            "The account has no key yet (no K backup in the device list); a manager creates it, and this host asks for it then."
                .into(),
        );
    };
    match status.need? {
        KeyNeed::Grant => Some(format!(
            "This host doesn't hold the account key {kid} yet; it asks the managers, and one that is online sends it."
        )),
        KeyNeed::State => Some(format!(
            "This host waits for a manager's signed state for the account key {kid}; it asks the managers, and one that is online sends it."
        )),
        KeyNeed::On => None,
    }
}

/// What `atem pair` says after a verification (unlock custody, the custody
/// plan's row 12): what happens to the storage key next.
pub(crate) const CUSTODY_FIRST_ROTATION: &str = "This device's storage key goes to its custodians with the runtime's first custody rotation; until it completes, custody is pending.";

/// [`CUSTODY_FIRST_ROTATION`] for a pairing during the account's recovery
/// (#234 item 2).
pub(crate) const CUSTODY_AFTER_RECOVERY: &str = "This device's storage key goes to its custodians with the runtime's first custody rotation, once the account's recovery takes effect on this host; until then, custody is pending.";

/// The line a pairing during the account's recovery ends with (#234 item
/// 2): when this host is usable, in whole hours of it running (the wait
/// counts on its own clock: time while it is off never counts, and across a
/// reboot only what was persisted; R9.5).
pub(crate) fn recovering_line(effective_at: u64, now_wall: u64) -> String {
    let hours = crate::session_protocol::membership::hours_until(effective_at, now_wall);
    format!(
        "This account is recovering; this host is usable after about {hours} more hour{} of running (time while it's off doesn't count), or once another manager approves the recovery.",
        if hours == 1 { "" } else { "s" }
    )
}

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

// ── atem pair ──

/// By the profile's state (`status::pair_start`): a first pairing, the
/// verification of an existing one, or only its status.
async fn pair<U: OpUi>(ui: &U, calls: &OpCalls, env: &OpEnv) -> Result<()> {
    use crate::status::PairStart;
    let src = env.sources()?;
    let start = {
        let src = src.clone();
        blocking(move || crate::status::pair_start(&src)).await?
    };
    match start {
        PairStart::Pair => {}
        PairStart::Verify { astation_id } => {
            return verify_pairing(ui, calls, env, &src, astation_id).await;
        }
        PairStart::AlreadyPaired(text) => {
            ui.print(PrintLevel::Info, text.trim_end());
            return Ok(());
        }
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
            tokio::time::timeout(PAIR_INTRODUCTION_WAIT, introduction_from(&mut client))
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
        identity
    } else {
        client
    };
    // The new pairing's binding, in the next host trust generation; the
    // connection goes on under it.
    let after = crate::pairing::bind_new(&src, &before, &astation_id)?;
    active.adopt_binding(&before, &after)?;
    ui.print(PrintLevel::Info, "Paired with Astation.");
    // The new connection is the runtime's link from now on; the
    // verification runs on it.
    let (reply, installed) = oneshot::channel();
    calls
        .send(OpCall::Install {
            client: Box::new(active),
            reply,
        })
        .map_err(|_| anyhow!("the atem runtime is stopping"))?;
    let view = installed
        .await
        .map_err(|_| anyhow!("the atem runtime is stopping"))?;
    #[cfg(test)]
    tokio::time::sleep(env.install_settle).await;
    let mut view = linked_to(
        view.ok_or_else(|| anyhow!(NO_LINK))?,
        &astation_id,
        "the paired Astation",
    )?;
    // A failed verification is shown, then makes the result a failure; the
    // pairing stays saved.
    let ceremony = Ceremony {
        first_reply: env.first_reply_wait,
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
    conclude_verification(ui, verification, crate::pair_verify::PAIRED_NOT_VERIFIED).await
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
                "Astation isn't signed in to Agora.Build. Sign in to Astation on your device, then run `atem pair` again.".into()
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
/// Astation's `introduction{id, astation_id}`; returns Astation's routing
/// id and the hello's id (the attempt the identity link continues). The
/// relay buffers nothing, so the same hello is resent until Astation is in
/// the room.
async fn introduction_from(client: &mut AstationClient) -> Result<(String, String)> {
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
            _ => {}
        }
    }
}

// ── atem cred unlock | projects ──

async fn cred_unlock<U: OpUi>(ui: &U, calls: &OpCalls, env: &OpEnv, by: &AskedBy) -> Result<()> {
    let src = env.sources()?;
    // A host paired before custody is told to pair again here, first
    // (`unlock_home`).
    {
        let src = src.clone();
        blocking(move || crate::memory::unlock::unlock_home(&src)).await?;
    }
    cred_unlock_custody(ui, calls, env, by, &src).await
}

/// An unlock, for the whole host or for `by`'s session (unlock custody, plan rows 10, 11 and 13;
/// e2e-encryption.md "Unlock custody (#234)", "`atem cred unlock`"): every
/// custodian at the host's committed head is asked at once
/// (`custody_unlock::unlock`): through the hints and r9 (the bridge's
/// carrier, which joins this run through `OpEnv::unlocks`), and on the
/// runtime's Astation link when the paired Astation is a custodian (asked
/// for now, used once it is up while the unlock is open). Only a
/// custodian's `atem-unlock-grant-v2` unlocks; no v1 rotation or escrow
/// follows: rotating to the custodians is the runtime's driver's. `K` is
/// no longer asked for on the link (K rotation v2): the agent judges the
/// grants it kept pending while locked, and a key the host still lacks it
/// asks the managers for itself (`key_needed`).
async fn cred_unlock_custody<U: OpUi>(
    ui: &U,
    calls: &OpCalls,
    env: &OpEnv,
    by: &AskedBy,
    src: &Sources,
) -> Result<()> {
    use crate::memory::custody_unlock::{LinkPath, LinkSlot, custodians_of, unlock};
    let paths = &src.paths.cred;
    let agent = env.agent()?;
    let status = {
        let agent = agent.clone();
        blocking(move || agent.status()).await?
    };
    if status.serves(session_of(by)) {
        let detail = format!("storage key {}", status.storage_kid.unwrap_or_default());
        print_open(ui, "Already unlocked", by, status.open.as_ref(), &detail);
        print_key_line(ui, &agent).await;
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
    // The link: asked for at once, used when it comes (the paired
    // Astation's, authenticated under this pairing).
    let (reply, answer) = oneshot::channel();
    let asked = calls
        .send(OpCall::Link {
            op: calls.id,
            reply,
        })
        .is_ok();
    let link_of = {
        let (paired, state) = (paired.clone(), captured.state.clone());
        move |view: AstationClient| {
            (view.connected_astation_id() == Some(paired.as_str())
                && view.capture().is_some_and(|c| c.state == state))
            .then_some(view)
        }
    };
    let waiting = async move {
        if !asked {
            return None;
        }
        answer.await.ok()?.ok().and_then(link_of)
    };
    let custodians = {
        let (paths, paired) = (paths.clone(), paired.clone());
        blocking(move || custodians_of(&paths, Some(&paired))).await?
    };
    ui.print(
        PrintLevel::Info,
        &format!(
            "Asking this host's unlock custodians ({}) to release its storage key{}…",
            custodians.all.join(", "),
            session_of(by)
                .map(|session| format!(" for session {session}"))
                .unwrap_or_default()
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
        by,
        &mut path,
        &say,
        crate::memory::unlock::UNLOCK_TIMEOUT,
    )
    .await?;
    let released = granted
        .signer
        .map(|signer| format!(", released by {signer}"))
        .unwrap_or_default();
    let open = {
        let agent = agent.clone();
        blocking(move || agent.status()).await?.open
    };
    let detail = format!("storage key {}{released}", granted.storage_kid);
    print_open(ui, "✅ Unlocked", by, open.as_ref(), &detail);
    // K rotation v2: no `keyRequest`. The agent judged the grants kept
    // pending while it was locked; a key this host still lacks it asks the
    // managers for itself (`key_needed`).
    print_key_line(ui, &agent).await;
    Ok(())
}

/// The answer of an unlock: `what`, and for whom the agent's keys are `open`
/// when that isn't the whole host, which another unlock's grant may have
/// opened meanwhile.
fn print_open<U: OpUi>(
    ui: &U,
    what: &str,
    by: &AskedBy,
    open: Option<&Opening>,
    detail: &str,
) {
    let only = session_of(by).filter(|_| !open.is_some_and(|open| open.serves(None)));
    let Some(session) = only else {
        return ui.print(PrintLevel::Info, &format!("{what} ({detail})."));
    };
    let text = format!("{what} for session {session} only ({detail}).\n{WHOLE_HOST}");
    ui.print(PrintLevel::Info, &text);
}

/// How the owner unlocks more than the one session.
const WHOLE_HOST: &str =
    "To unlock the whole host, run `atem cred unlock` in a terminal outside a session.";

/// The line about the account key after an unlock (`key_line`), if the
/// agent says anything (best effort).
async fn print_key_line<U: OpUi>(ui: &U, agent: &Arc<dyn CredAgentApi>) {
    let agent = agent.clone();
    if let Ok(report) = blocking(move || agent.key_status()).await
        && let Some(line) = key_line(&report.status)
    {
        ui.print(PrintLevel::Info, &line);
    }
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

#[cfg(test)]
mod waiters_tests {
    use super::*;

    /// Whenever a command joins, it hears every line once and how the
    /// operation ended, also after the end.
    #[test]
    fn a_command_that_joins_late_hears_it_all() {
        let waiters = Waiters::default();
        let heard = Arc::new(std::sync::Mutex::new(Vec::new()));
        let join = |client: u64| {
            let heard = heard.clone();
            let out = Arc::new(move |message: RuntimeMsg| {
                let line = match message {
                    RuntimeMsg::Print { text, .. } => text,
                    RuntimeMsg::Done { ok, .. } => format!("done {ok}"),
                    other => format!("{other:?}"),
                };
                heard.lock().unwrap().push((client, line));
            });
            waiters.join(client, format!("r-{client}"), out);
        };
        join(1);
        waiters.print(PrintLevel::Info, "asking");
        join(2);
        waiters.print(PrintLevel::Info, "granted");
        waiters.done(Done {
            ok: true,
            error: None,
            custody_gen: None,
        });
        join(3);
        for client in 1..=3 {
            let heard = heard.lock().unwrap();
            let lines = heard.iter().filter(|(to, _)| *to == client);
            let lines: Vec<&str> = lines.map(|(_, line)| line.as_str()).collect();
            assert_eq!(lines, ["asking", "granted", "done true"], "{client}");
        }
        assert!(!waiters.leave(1) && !waiters.leave(2) && !waiters.leave(9));
        assert!(waiters.leave(3), "the last one");
    }
}
