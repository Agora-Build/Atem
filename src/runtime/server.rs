//! The runtime's host loop: the agent sessions (each in an `atem worker`,
//! see broker.rs), one `App` (no TUI, the Astation connection) ticked every
//! 16 ms, and local frontends on a same-user Unix socket. Each client has a
//! reader and a writer task; sessions and the `App` stay on the host loop,
//! which they reach through channels. Launches and adoptions run on their
//! own tasks and report back, so a slow worker never stalls the loop.

use super::adopt::{Adoption, SpawnRequest, WorkerHandle};
use super::broker::{BrokerSession, Launcher, SessionState};
use super::host_bridge::{Clock, HostBridge, Prepared, Ready, RemoteLaunch, SignInWait};
use super::mcp_servers::{self, LookedUp};
use super::ops::{BUSY, ClientUi, Op, OpCall, OpCalls, OpEnv, OpId, Waiters};
use super::protocol::{
    ClientMsg, DecodeError, MAX_OUTPUT, PROTOCOL, RuntimeMsg, SessionSummary, b64, encode_runtime,
    input_bytes, paste_text,
};
use super::session_group::Place;
use super::workspaces::lifecycle::{self, InFlight, LiveSession};
use crate::app::App;
use crate::session::{EXITED_KEEP, Provider, SessionId};
use atem_client::custody::unlock::AskedBy;
use futures_util::FutureExt;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{Notify, mpsc};

/// Unsent output per frontend before its stream is dropped for a fresh restore.
pub const BACKLOG_LIMIT: usize = 256 * 1024;
/// Without sessions or clients for this long, an unpaired profile's
/// runtime exits (a paired host's never exits when idle).
pub const IDLE_EXIT: Duration = Duration::from_secs(10 * 60);
const TICK: Duration = Duration::from_millis(16);
/// Messages one client may queue before its reader waits.
const CLIENT_QUEUE: usize = 8;
/// Messages handled per client per pass, so one client can't starve others.
const PER_PASS: usize = 64;
/// The prefix of the error a runtime sends a new client while it exits for
/// a restart (`client::RESTARTING` matches it: the client waits for it to
/// go and connects to the next one).
pub const RESTARTING: &str = "This runtime is restarting";
/// The start of the error a `restart` gets while the runtime is busy: an
/// Astation operation runs or a session is starting (`client` matches it).
pub const BUSY_RESTART: &str = "Atem's runtime is busy";
/// The error new work gets once a restart was asked for: the runtime exits
/// after this pass (the next runtime takes it).
pub const RESTARTING_NOW: &str = "Atem's runtime is restarting; try again in a moment";

pub struct Options {
    /// Exit after this long with no sessions, no clients and no pairing
    /// record.
    pub idle: Duration,
    /// Peers must run as this user.
    pub uid: u32,
    /// Starts workers; its state dir holds the worker records adopted at start.
    pub launcher: Launcher,
    /// The profile whose pairing names the session host at start (`None`:
    /// unpaired until an authenticated, verified link names it).
    pub profile: Option<crate::profile::Sources>,
    /// The session host's monotonic clock.
    pub clock: Clock,
    /// What Astation operations (pairing, unlock) run with.
    pub ops: OpEnv,
}

/// A launch that finished on its task.
struct LaunchDone {
    client: u64,
    remote: Option<String>,
    no_start: bool,
    request: SpawnRequest,
    /// The worker and the session's creation time.
    result: anyhow::Result<(WorkerHandle, u64)>,
    /// A remote launch's sign-in mode before its spawn
    /// (designs/agent-auth.md §2); none when its preparation failed.
    auth: Option<Prepared>,
    /// Its registration in flight with the workspaces' holds (ended when
    /// dropped: once its session is one of the holds' sessions, or it
    /// failed).
    in_flight: Option<InFlight>,
    /// A remote launch as it was handed out: queued again when its spawn
    /// boundary says to wait (`NotSpawned::Wait`).
    again: Option<RemoteLaunch>,
    /// A line for each MCP server its agent doesn't get.
    left_out: Vec<String>,
}

/// A launch's spawn begun (`on`) or returned: while it runs, its entry in
/// flight outlives a task that panics or is dropped (`InFlight`).
fn spawning(in_flight: &mut Option<InFlight>, on: bool) {
    if let Some(in_flight) = in_flight {
        in_flight.spawning = on;
    }
}

/// Spawns `launch`, prepared as `ready`, with its MCP servers `mcp`. One that
/// read no credential, its guard refusing it then, reaches no launcher:
/// refused at the spawn boundary as any launch, or, let through by now,
/// waiting to be prepared again.
pub(crate) async fn spawn_ready(
    launcher: Launcher,
    launch: &RemoteLaunch,
    ready: Ready,
    mcp: Vec<super::worker_protocol::McpServer>,
) -> anyhow::Result<(WorkerHandle, u64)> {
    let (guard, check) = (launch.guard.clone(), launch.check.clone());
    if ready.unread {
        super::adopt::before_spawn(Some(&guard), check.as_ref())?;
        return Err(super::adopt::NotSpawned::Wait.into());
    }
    let start = super::adopt::Start {
        env: Some(ready.env),
        credential: ready.credential,
        mcp,
    };
    launcher
        .spawn_guarded(ready.request, start, guard, check)
        .await
}

/// A remote launch prepared for its spawn (`RemoteLaunch::prepare`, off the
/// async threads; a workspace being removed fails it first). A launch
/// whose guard refused at its preparation reads no credential; when the
/// guard passes again by now (it re-reads `runtime.toml`), it is prepared
/// again, twice at most, so it reaches its spawn with what it reads.
pub(crate) async fn prepare_remote(
    launch: RemoteLaunch,
    workspace: super::adopt::SpawnWorkspace,
    held_check: Option<(lifecycle::Holds, LiveSession)>,
) -> Result<anyhow::Result<Ready>, tokio::task::JoinError> {
    let mut tries = 0;
    loop {
        let (prepared, at, held) = (launch.clone(), workspace.clone(), held_check.clone());
        let ready = tokio::task::spawn_blocking(move || {
            // Its workspace being removed: nothing starts, the launch fails
            // with why.
            if let Some((holds, launching)) = &held
                && holds.holding(launching)
            {
                return Err(anyhow::Error::new(super::adopt::NotSpawned::Fail(
                    lifecycle::BEING_DELETED,
                )));
            }
            // Its directory gone or replaced meanwhile (checked first by
            // `prepare`): nothing starts, the launch fails.
            prepared.prepare(at, super::agent_auth::STATUS_TIMEOUT)
        })
        .await;
        let unread = matches!(&ready, Ok(Ok(Ready { unread: true, .. })));
        if !unread || tries >= 2 || !(launch.guard)() {
            return ready;
        }
        tries += 1;
    }
}

/// The answer to `cred_lock`: every `credentials` session's worker was
/// told to drop its credential.
pub const CREDENTIALS_DROPPED: &str = "Credentials dropped";

/// A remote launch its sign-in mode refused before its spawn (its report
/// says why).
#[derive(Debug)]
struct AuthRefused;

impl std::fmt::Display for AuthRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("refused by its sign-in mode")
    }
}

impl std::error::Error for AuthRefused {}

/// A line read from a client.
enum Incoming {
    Message(ClientMsg),
    Bad(DecodeError),
}

enum Outgoing {
    /// `cost`: raw output bytes it carries (counted against the backlog).
    /// `epoch`: dropped when the client's epoch moved past it.
    Line {
        line: String,
        cost: usize,
        epoch: Option<u64>,
    },
    Close,
}

struct Client {
    peer: Option<(u32, u64)>,
    rx: mpsc::Receiver<Incoming>,
    tx: mpsc::UnboundedSender<Outgoing>,
    /// Raw output bytes queued and not yet written.
    backlog: Arc<AtomicUsize>,
    /// Output of earlier epochs is skipped by the writer.
    epoch: Arc<AtomicU64>,
    greeted: bool,
    /// Greeted as passive: never keeps an idle runtime running.
    passive: bool,
    /// Input waiting for room in its session's PTY queue; nothing more is
    /// read from this client until it's written.
    pending: Option<ClientMsg>,
    /// A message that waits for the sessions ([`Server::waits`]); nothing
    /// more is read from this client meanwhile.
    held: Option<Incoming>,
    closing: bool,
}

impl Client {
    fn send(&self, message: &RuntimeMsg) {
        let _ = self.tx.send(Outgoing::Line {
            line: encode_runtime(message),
            cost: 0,
            epoch: None,
        });
    }

    fn close(&mut self) {
        self.closing = true;
        let _ = self.tx.send(Outgoing::Close);
    }
}

/// The local frontend attached to a session.
struct Attachment {
    client: u64,
    /// The frontend's terminal size.
    size: (u16, u16),
    /// The canonical screen's size the frontend last got.
    screen: (u16, u16),
    /// It got a restore of the current mirror (else one is due as soon as
    /// the mirror is current).
    restored: bool,
    exited_sent: bool,
    /// The summary it last got (in `attached` or `session`).
    sent: Option<SessionSummary>,
}

struct Server {
    app: App,
    options: Options,
    /// Sessions in creation (or adoption) order.
    sessions: BTreeMap<SessionId, BrokerSession>,
    order: Vec<SessionId>,
    /// Launches still starting their worker.
    launching: usize,
    /// The workers found at start are still being adopted.
    adopting: bool,
    launches: mpsc::UnboundedSender<LaunchDone>,
    clients: BTreeMap<u64, Client>,
    attached: BTreeMap<SessionId, Attachment>,
    next_client: u64,
    idle_since: Option<Instant>,
    /// Exit at the end of this pass (a restart for another protocol).
    restart: bool,
    /// The session (`setsid`) of the client that asked for it: a command from
    /// Astation may be that client's, and must not end with this runtime.
    restarter: Option<u32>,
    wake: Arc<Notify>,
    /// The session host (`None` when its journal could not be opened:
    /// remote session messages are refused then).
    bridge: Option<HostBridge>,
    /// Why there is no session host (sent in every `welcome`).
    host_error: Option<String>,
    /// Whether the clients last heard that the link to the Station is up.
    station: bool,
    /// The device list state the clients last heard.
    device_list: Option<super::protocol::DeviceListStatus>,
    /// The running Astation operations: one pairing, or unlocks (at most one
    /// for the whole host and one for each session).
    ops: Vec<ActiveOp>,
    /// How many were started: the last one's id.
    started_ops: OpId,
    op_calls: mpsc::UnboundedSender<OpCall>,
    /// Running operations that wait for the link to come up.
    op_waiting: Vec<(OpId, OpWaiting)>,
    /// Sessions whose unlock the owner denied: each opens no other
    /// (designs/credentials.md "Unlock").
    denied_unlocks: BTreeSet<String>,
}

/// How a running operation that waits for the link gets it.
type OpWaiting =
    tokio::sync::oneshot::Sender<Result<crate::websocket_client::AstationClient, String>>;

/// A running Astation operation (`ops.rs`).
struct ActiveOp {
    id: OpId,
    op: Op,
    waiters: Waiters,
    /// A manager's app asked for the unlock too (`unlock_begin`).
    by_app: bool,
    answers: mpsc::UnboundedSender<(u64, super::protocol::AnswerValue)>,
    /// Set when the client went away.
    gone: tokio::sync::watch::Sender<bool>,
}

impl ActiveOp {
    /// The unlock this host asked for by itself, and neither a command nor an
    /// app waits for: it is in no person's way.
    fn by_itself(&self) -> bool {
        self.op == Op::Unlock(AskedBy::Auto) && !self.by_app && self.waiters.is_empty()
    }

    /// It goes on with no command waiting: an app or this host itself asked
    /// for it.
    fn kept(&self) -> bool {
        self.by_app || self.op == Op::Unlock(AskedBy::Auto)
    }
}

/// Serves frontends on `listener` with `app` as the host until `shutdown`
/// completes, an unpaired profile's runtime has been idle for
/// `options.idle`, or a client of
/// another protocol asks a runtime without live sessions to restart.
pub async fn serve(
    mut app: App,
    listener: tokio::net::UnixListener,
    options: Options,
    shutdown: impl std::future::Future<Output = ()>,
) -> anyhow::Result<()> {
    let wake = Arc::new(Notify::new());
    let (accepted_tx, mut accepted) = mpsc::channel::<UnixStream>(16);
    let uid = options.uid;
    let acceptor = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    // Same user only.
                    match stream.peer_cred() {
                        Ok(cred) if cred.uid() == uid => {
                            if accepted_tx.send(stream).await.is_err() {
                                return;
                            }
                        }
                        Ok(cred) => {
                            eprintln!("atem runtime: refused a peer of uid {}", cred.uid())
                        }
                        Err(error) => eprintln!("atem runtime: peer check failed: {error}"),
                    }
                }
                Err(error) => {
                    eprintln!("atem runtime: accept failed: {error}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });
    let (launches, mut launched) = mpsc::unbounded_channel::<LaunchDone>();
    let (adoptions_tx, mut adoptions) = mpsc::unbounded_channel::<Adoption>();
    let adopting = tokio::spawn(super::broker::adopt_all(
        options.launcher.state().to_path_buf(),
        adoptions_tx,
    ));
    let journal = options.launcher.state().join("journal");
    let (bridge, host_error) =
        match HostBridge::open(&journal, options.profile.as_ref(), options.clock.clone()) {
            Ok(mut bridge) => {
                // `atem cred unlock`'s run, which the r9 carrier joins
                // (unlock custody, #234).
                bridge.set_unlocks(options.ops.unlocks.clone());
                (Some(bridge), None)
            }
            // Stopped while it waited for the journal's lock: nothing was
            // opened, so nothing closes cleanly; the loop ends at once. Any
            // other failure is logged as such, a stop pending or not.
            Err(error) if error.to_string() == crate::session_protocol::file_journal::STOPPING => {
                eprintln!(
                    "atem runtime: stopped while starting; the session journal wasn't opened"
                );
                (None, None)
            }
            Err(error) => {
                // Never repaired behind the user's back: remote sessions stay
                // off until the cause is fixed and the runtime restarts.
                let text = format!("remote sessions disabled: {error:#}");
                eprintln!("atem runtime: {text}");
                (None, Some(text))
            }
        };
    if let Some(bridge) = &bridge {
        bridge.end_left_commands().await;
    }
    app.hosted = Some(crate::app::hosted::Hosted::default());
    // §R9.7b: the relay link (already connecting) answers the relay's
    // challenge from the device list as opened, then as each pass leaves it.
    crate::session_protocol::r9::route::set(
        &app.host_route,
        match &bridge {
            Some(bridge) => bridge.route_state(),
            None => crate::session_protocol::r9::route::RouteState::Off("remote sessions disabled"),
        },
    );
    let (op_calls, mut op_called) = mpsc::unbounded_channel::<OpCall>();
    let mut server = Server {
        app,
        options,
        sessions: BTreeMap::new(),
        order: Vec::new(),
        launching: 0,
        adopting: true,
        launches,
        clients: BTreeMap::new(),
        attached: BTreeMap::new(),
        next_client: 0,
        idle_since: None,
        restart: false,
        restarter: None,
        wake: wake.clone(),
        bridge,
        host_error,
        station: false,
        device_list: None,
        ops: Vec::new(),
        started_ops: 0,
        op_calls,
        op_waiting: Vec::new(),
        denied_unlocks: BTreeSet::new(),
    };
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            _ = tick.tick() => {
                server.pump_workers();
                server.reap_exited(Instant::now());
                server.app.tick_host().await;
                server.host_pass().await;
                server.forward_status();
                server.forward_station();
                server.forward_device_list();
                server.op_tick();
                // §R9.7b: after a pin or reconciliation, once no operation
                // runs and no r9 channel is mid-admission.
                let op_running = !server.ops.is_empty();
                let admitting = server.bridge.as_ref().is_some_and(HostBridge::r9_admitting);
                server.app.route_reconnect_due(op_running, admitting);
                // §11.4 "An identity change": the host's identity moved on its
                // live link, or a relay route found another identity at a
                // fresh challenge (§R9.7b, every build), once no operation
                // runs.
                server.app.identity_reconnect_due(op_running, admitting);
            }
            Some(call) = op_called.recv() => server.op_call(call),
            Some(stream) = accepted.recv() => server.add_client(stream),
            Some(done) = launched.recv() => server.launched(done),
            adoption = adoptions.recv(), if server.adopting => match adoption {
                Some(adoption) => server.adopted(adoption),
                None => server.adopting = false,
            },
            _ = wake.notified() => {}
        }
        server.handle_clients().await;
        server.flush();
        if server.restart || server.idle_expired() {
            break;
        }
    }
    acceptor.abort();
    adopting.abort();
    // Admission has stopped: an orderly stop records it (r8 §H).
    if let Some(bridge) = server.bridge.as_mut() {
        bridge.close_cleanly();
        bridge.end_commands(server.restarter).await;
    }
    // Let writers send what's queued (a restart's error) before the
    // connections close. Workers outlive this broker: the next one adopts them.
    for client in server.clients.values_mut() {
        client.close();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    Ok(())
}

/// Refuses a peer whose process can't be verified.
const UNVERIFIED: &str =
    "the calling process could not be verified (it ended or was replaced); run the command again";

/// Refuses a command typed in Astation's CMD tab: no agent's, and no terminal's.
const IN_A_COMMAND: &str = "Atem's own commands that need to know who calls them don't run in Astation's CMD tab; run it in a terminal";

const NO_SESSION_HOST: &str = "this host's session host isn't running";

/// Refuses a session's unlock after the owner denied one.
pub(super) const UNLOCK_DENIED_HERE: &str =
    "the owner denied an unlock for this session; it can't ask for another";

/// Who calls over the local socket.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Caller {
    /// An agent of this runtime: the nearest session agent in the caller's
    /// process ancestry.
    Session(SessionId),
    /// A verified process with no agent of this runtime in its ancestry: the
    /// owner, at a terminal outside any session.
    Owner,
    /// No process to verify: no peer credentials, or the peer ended or was
    /// replaced (another start time) since it connected.
    Unverified,
}

/// Classifies a socket peer `(pid, start time when it connected)` against the
/// live agents `(session, (pid, start time))` and the pids of live agents
/// whose start time isn't known (`unverified`). A peer that can't be
/// verified is never taken for the owner, nor is one under an agent that
/// can't be. Same-user model: the owner fallback is not a security boundary
/// (a same-user process can leave an agent's process tree); it only keeps
/// an agent's commands scoped to its own session.
pub(super) fn caller_of(
    peer: Option<(u32, u64)>,
    start_time: impl Fn(u32) -> Option<u64>,
    ancestors: impl Fn(u32) -> Vec<u32>,
    agents: &[(SessionId, (u32, u64))],
    unverified: &[u32],
) -> Caller {
    let Some((pid, started)) = peer else {
        return Caller::Unverified;
    };
    if start_time(pid) != Some(started) {
        return Caller::Unverified;
    }
    // Prefer the nearest agent, and verify its launch-time process identity.
    for pid in ancestors(pid) {
        if let Some(sid) = agents.iter().find_map(|(sid, (agent, start))| {
            (pid == *agent && start_time(*agent) == Some(*start)).then(|| sid.clone())
        }) {
            return Caller::Session(sid);
        }
        if unverified.contains(&pid) {
            return Caller::Unverified;
        }
    }
    Caller::Owner
}

/// Judged by the sessions, or by which of them asks: it waits until the
/// workers found at start are adopted, and one from an agent whose launch
/// isn't finished until it is ([`Server::waits`]).
fn needs_sessions(incoming: &Incoming) -> bool {
    matches!(
        incoming,
        Incoming::Message(
            ClientMsg::List
                | ClientMsg::Attach { .. }
                | ClientMsg::Stop { .. }
                | ClientMsg::MessageSend { .. }
                | ClientMsg::MessageReply { .. }
                | ClientMsg::MessageList { .. }
                | ClientMsg::MessageStatus { .. }
                | ClientMsg::MessageDecide { .. }
                | ClientMsg::MessageDirectory
                | ClientMsg::ScheduleList
                | ClientMsg::ScheduleEnd { .. }
                | ClientMsg::Caller
                | ClientMsg::CredRequest { .. }
                | ClientMsg::AstationOp {
                    kind: super::protocol::OpKind::CredUnlock,
                    ..
                }
        ) | Incoming::Bad(DecodeError::Version(_))
    )
}

/// Runs `task`; a panic is logged with `what` and ends only that task.
fn spawn_logged(what: String, task: impl std::future::Future<Output = ()> + Send + 'static) {
    let handle = tokio::spawn(task);
    tokio::spawn(async move {
        if let Err(error) = handle.await
            && error.is_panic()
        {
            eprintln!("atem runtime: {what} panicked; that client is closed");
        }
    });
}

/// One line of at most `MAX_LINE` bytes into `line` (newline included);
/// `Ok(false)` at end of stream.
pub(crate) async fn read_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
) -> std::io::Result<bool> {
    read_line_max(reader, line, super::protocol::MAX_LINE).await
}

/// `read_line` with a bound of `max` bytes.
pub(crate) async fn read_line_max(
    reader: &mut (impl AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<bool> {
    line.clear();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(false);
        }
        match available.iter().position(|b| *b == b'\n') {
            Some(end) => {
                line.extend_from_slice(&available[..=end]);
                reader.consume(end + 1);
                return Ok(true);
            }
            None => {
                let count = available.len();
                line.extend_from_slice(available);
                reader.consume(count);
            }
        }
        if line.len() > max {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "message too long",
            ));
        }
    }
}

impl Server {
    fn add_client(&mut self, stream: UnixStream) {
        let peer = stream
            .peer_cred()
            .ok()
            .and_then(|c| c.pid())
            .and_then(|pid| {
                let pid = u32::try_from(pid).ok()?;
                Some((pid, super::adopt::process_start_time(pid)?))
            });
        let id = self.next_client;
        self.next_client += 1;
        let (read, mut write) = stream.into_split();
        let (in_tx, rx) = mpsc::channel(CLIENT_QUEUE);
        let (tx, mut out_rx) = mpsc::unbounded_channel::<Outgoing>();
        let backlog = Arc::new(AtomicUsize::new(0));
        let epoch = Arc::new(AtomicU64::new(0));
        let wake = self.wake.clone();
        spawn_logged(format!("client {id} reader"), async move {
            let mut reader = BufReader::new(read);
            let mut line = Vec::new();
            loop {
                // A read error (a line over the bound) ends the connection;
                // an invalid line is answered and reading goes on.
                let (incoming, last) = match read_line(&mut reader, &mut line).await {
                    Ok(true) => match std::str::from_utf8(&line) {
                        Ok(text) => match super::protocol::decode_client(text) {
                            Ok(message) => (Incoming::Message(message), false),
                            Err(error) => (Incoming::Bad(error), false),
                        },
                        Err(_) => (
                            Incoming::Bad(DecodeError::Invalid("message isn't UTF-8".into())),
                            false,
                        ),
                    },
                    Ok(false) => break,
                    Err(error) => (Incoming::Bad(DecodeError::Invalid(error.to_string())), true),
                };
                // Waits (stops reading the socket) while the host holds this
                // client's messages back.
                if in_tx.send(incoming).await.is_err() {
                    break;
                }
                wake.notify_one();
                if last {
                    break;
                }
            }
            drop(in_tx);
            wake.notify_one();
        });
        let (writer_backlog, writer_epoch) = (backlog.clone(), epoch.clone());
        spawn_logged(format!("client {id} writer"), async move {
            while let Some(outgoing) = out_rx.recv().await {
                match outgoing {
                    Outgoing::Line { line, cost, epoch } => {
                        let stale = epoch.is_some_and(|e| e < writer_epoch.load(Ordering::SeqCst));
                        let written = stale || write.write_all(line.as_bytes()).await.is_ok();
                        writer_backlog.fetch_sub(cost, Ordering::SeqCst);
                        if !written {
                            break;
                        }
                    }
                    Outgoing::Close => break,
                }
            }
            let _ = write.shutdown().await;
        });
        self.clients.insert(
            id,
            Client {
                peer,
                rx,
                tx,
                backlog,
                epoch,
                greeted: false,
                passive: false,
                pending: None,
                held: None,
                closing: false,
            },
        );
    }

    fn remove_client(&mut self, id: u64) {
        if let Some(mut client) = self.clients.remove(&id) {
            client.close();
        }
        // An operation nobody else waits for ends as a failure (verification
        // tells Astation).
        for op in &self.ops {
            if op.waiters.leave(id) && !op.kept() {
                let _ = op.gone.send(true);
            }
        }
        let gone: Vec<SessionId> = self
            .attached
            .iter()
            .filter(|(_, a)| a.client == id)
            .map(|(sid, _)| sid.clone())
            .collect();
        for sid in gone {
            self.detach(&sid);
        }
    }

    /// Who sent `client`'s request (`caller_of`).
    fn caller(&self, client: u64) -> Caller {
        let agents: Vec<_> = self
            .sessions
            .iter()
            .filter_map(|(sid, session)| Some((sid.clone(), session.agent_pid()?)))
            .collect();
        let mut unverified: Vec<u32> = self
            .sessions
            .values()
            .filter_map(BrokerSession::unverified_agent_pid)
            .collect();
        let peer = self.clients.get(&client).and_then(|c| c.peer);
        // A worker is a child of the runtime that started it: a process
        // under this one with no agent known on the way is under an agent
        // whose launch isn't finished, never the owner. (In unit tests the
        // peer is this process itself.)
        let own = std::process::id();
        if peer.is_some_and(|(pid, _)| pid != own) {
            unverified.push(own);
        }
        caller_of(
            peer,
            super::adopt::process_start_time,
            |pid| super::adopt::ancestors(pid, 64),
            &agents,
            &unverified,
        )
    }

    /// Whether `client`'s request waits ([`needs_sessions`]): an agent runs
    /// before its worker's `hello` names it, so its first command can come
    /// before its launch is finished here.
    fn waits(&self, client: u64, incoming: &Incoming) -> bool {
        needs_sessions(incoming)
            && (self.adopting || (self.launching > 0 && self.caller(client) == Caller::Unverified))
    }

    /// Says why `client`, which is [`Caller::Unverified`], isn't answered.
    fn refuse_unverified(&self, client: u64, op: &str) {
        let peer = self.clients.get(&client).and_then(|c| c.peer);
        let in_a_command = self.bridge.as_ref().is_some_and(|bridge| {
            peer.is_some_and(|(pid, _)| {
                let above = super::adopt::ancestors(pid, 64);
                above.iter().any(|pid| bridge.runs_command(*pid))
            })
        });
        let why = if in_a_command {
            IN_A_COMMAND
        } else {
            UNVERIFIED
        };
        self.error(client, why, op);
    }

    /// The calling session, for a command only an agent runs.
    fn calling_session(&self, client: u64, op: &str) -> Option<SessionId> {
        match self.caller(client) {
            Caller::Session(sid) => Some(sid),
            Caller::Owner => {
                self.error(client, "not inside an Atem session", op);
                None
            }
            Caller::Unverified => {
                self.refuse_unverified(client, op);
                None
            }
        }
    }

    /// The calling session, or none for the owner outside any session; an
    /// unverified peer is refused.
    fn session_or_owner(&self, client: u64, op: &str) -> Result<Option<SessionId>, ()> {
        match self.caller(client) {
            Caller::Session(sid) => Ok(Some(sid)),
            Caller::Owner => Ok(None),
            Caller::Unverified => {
                self.refuse_unverified(client, op);
                Err(())
            }
        }
    }

    /// Whether the peer is the owner outside any session; another is refused.
    fn owner_only(&self, client: u64, op: &str) -> bool {
        let caller = self.session_or_owner(client, op);
        if let Ok(Some(_)) = caller {
            self.error(
                client,
                "only the owner does this, at a terminal outside any agent's session",
                op,
            );
        }
        matches!(caller, Ok(None))
    }

    fn detach(&mut self, sid: &SessionId) {
        self.attached.remove(sid);
        if let Some(session) = self.sessions.get_mut(sid) {
            session.tap.close();
        }
    }

    fn send(&self, client: u64, message: &RuntimeMsg) {
        if let Some(client) = self.clients.get(&client) {
            client.send(message);
        }
    }

    fn error(&self, client: u64, text: impl Into<String>, op: &str) {
        self.send(client, &RuntimeMsg::error(text, Some(op)));
    }

    /// A notice for the frontend attached to `sid` only.
    fn session_notice(&self, sid: &SessionId, text: String) {
        if let Some(attachment) = self.attached.get(sid) {
            self.send(attachment.client, &RuntimeMsg::Notice { text });
        }
    }

    /// The App's Astation link messages concern every frontend.
    fn forward_status(&mut self) {
        let Some(text) = self.app.status_message.take() else {
            return;
        };
        let notice = RuntimeMsg::Notice { text };
        for client in self.clients.values().filter(|c| c.greeted && !c.passive) {
            client.send(&notice);
        }
    }

    /// The r9 device list's state, to every greeted client when it changes
    /// (the status row shows it).
    fn forward_device_list(&mut self) {
        let status = self
            .bridge
            .as_ref()
            .and_then(HostBridge::device_list_status);
        // Clients see the state, not the client count.
        let shown = |s: &Option<super::protocol::DeviceListStatus>| {
            s.as_ref()
                .map(|s| (s.state.clone(), s.label.clone(), s.text.clone()))
        };
        if shown(&status) == shown(&self.device_list) {
            self.device_list = status;
            return;
        }
        self.device_list = status.clone();
        let message = RuntimeMsg::DeviceList { status };
        for client in self.clients.values().filter(|c| c.greeted) {
            client.send(&message);
        }
    }

    /// Every greeted client hears when the link to the Station goes up or
    /// down, authenticated by an Astation or not.
    fn forward_station(&mut self) {
        let connected = self.app.r9_channels_up();
        if connected == self.station {
            return;
        }
        self.station = connected;
        let message = RuntimeMsg::Station { connected };
        for client in self.clients.values().filter(|c| c.greeted) {
            client.send(&message);
        }
    }

    /// Sessions whose agent runs.
    fn live_count(&self) -> usize {
        self.sessions.values().filter(|s| s.is_live()).count()
    }

    /// A pairing record exists (`status::profile_paired`; with no profile,
    /// the default profile's record, `App::default_pairing`).
    fn paired(&self) -> bool {
        match &self.options.profile {
            Some(profile) => crate::status::profile_paired(profile),
            None => self
                .app
                .default_pairing
                .as_ref()
                .is_some_and(|pairing| pairing.record.exists()),
        }
    }

    /// No live session, no launch under way, no client and no pairing
    /// record: the runtime may exit (workers that ended or can't be adopted
    /// stay on disk). A paired host's runtime never exits when idle,
    /// whatever `options.idle` says: the account's devices reach it at any
    /// time. The record is read last, only by a runtime with nothing else
    /// to stay for, so after `atem unpair` the idle exit applies again.
    fn idle_expired(&mut self) -> bool {
        let idle = self.live_count() == 0
            && self.launching == 0
            && !self.adopting
            && self.clients.values().all(|c| c.greeted && c.passive)
            && !self.paired();
        if !idle {
            self.idle_since = None;
            return false;
        }
        let since = *self.idle_since.get_or_insert_with(Instant::now);
        since.elapsed() >= self.options.idle
    }

    fn insert_session(&mut self, session: BrokerSession) {
        let sid = session.id.clone();
        if let Some(bridge) = self.bridge.as_mut() {
            bridge.session_added(&sid);
            // A removal of its workspace that takes its hold from now sees
            // it (designs/agent-workspaces.md §3, "Lifecycle").
            bridge.workspace_holds().add_live(LiveSession {
                workspace_id: session.workspace_id.clone(),
                cwd: session.cwd.clone(),
            });
        }
        if self.sessions.insert(sid.clone(), session).is_none() {
            self.order.push(sid);
        }
    }

    fn remove_session(&mut self, sid: &SessionId) {
        if let Some(bridge) = self.bridge.as_mut() {
            let workspace = self
                .sessions
                .get(sid)
                .and_then(|s| s.workspace_id.as_deref());
            bridge.session_removed(sid, workspace);
        }
        self.sessions.remove(sid);
        self.order.retain(|id| id != sid);
        self.denied_unlocks.remove(sid.as_str());
    }

    /// What a session's credentials are read with.
    fn cred_resolver(&self) -> super::cred_launch::Resolver {
        let bridge = self.bridge.as_ref();
        bridge.map_or_else(super::cred_launch::host_resolver, |b| b.cred_resolver())
    }

    /// A launch's worker started (or didn't).
    fn launched(&mut self, done: LaunchDone) {
        self.launching = self.launching.saturating_sub(1);
        let LaunchDone {
            client,
            remote,
            no_start,
            request,
            result,
            in_flight,
            auth,
            again,
            left_out,
        } = done;
        // Out of flight when this ends: its session, if any, is one of the
        // holds' sessions by then.
        let _in_flight = in_flight;
        if let Some(id) = &remote
            && let Some(bridge) = self.bridge.as_mut()
        {
            // Waiting for a sign-in: nothing started, nothing settled.
            if auth.is_some_and(|auth| bridge.launch_prepared(id, auth)) {
                return;
            }
            // Its spawn boundary says to wait (a delegated launch's check,
            // or a launch whose credentials its refused guard kept unread):
            // queued again, prepared again, never `outcome_unknown`.
            if let (Err(error), Some(again)) = (&result, again)
                && error.downcast_ref::<super::adopt::NotSpawned>()
                    == Some(&super::adopt::NotSpawned::Wait)
            {
                bridge.launch_again(again);
                return;
            }
            bridge.launch_finished(id, result.as_ref().map(|_| ()), no_start);
        }
        match result {
            Ok((handle, created_at_ms)) => {
                eprintln!(
                    "atem runtime: launched {} ({}) in worker pid {}",
                    request.session_id,
                    request.provider.as_str(),
                    handle.info.pid
                );
                for text in &left_out {
                    eprintln!("atem runtime: {}: {text}", request.session_id);
                }
                let mut session = BrokerSession::launched(handle, &request, created_at_ms);
                session.left_out = left_out;
                let summary = session.summary(false);
                self.insert_session(session);
                if remote.is_none() {
                    self.send(client, &RuntimeMsg::Launched { session: summary });
                }
            }
            // Refused by a delegated launch's check or by its sign-in mode
            // before the spawn: nothing started, and the bridge said why.
            Err(error)
                if remote.is_some()
                    && (error.downcast_ref::<super::adopt::NotSpawned>().is_some()
                        || error.downcast_ref::<AuthRefused>().is_some()) => {}
            Err(_) if remote.is_some() => eprintln!(
                "atem runtime: remote launch did not confirm a start; query its durable outcome"
            ),
            Err(error) => self.error(
                client,
                format!("Could not start {}: {error:#}", request.provider.product()),
                "launch",
            ),
        }
    }

    /// A worker record found at start became a session.
    fn adopted(&mut self, adoption: Adoption) {
        let sid = adoption.session_id().to_string();
        match &adoption {
            Adoption::Adopted(handle, _) => {
                eprintln!(
                    "atem runtime: adopted worker {sid} (process_gen {}, pid {})",
                    handle.info.process_gen, handle.info.pid
                );
            }
            Adoption::RecoveryRequired { reason, .. } => {
                eprintln!("atem runtime: {sid}: recovery_required ({reason})")
            }
            other => eprintln!("atem runtime: {sid}: {}", other.status()),
        }
        let exited_record = matches!(adoption, Adoption::Exited { .. });
        let Some(mut session) = BrokerSession::from_adoption(adoption) else {
            return;
        };
        if self.sessions.contains_key(&session.id) {
            return;
        }
        if let Some(bridge) = self.bridge.as_mut() {
            bridge.check_adoption(&mut session);
        }
        if exited_record {
            // The worker is gone after recording the exit; it is recorded now.
            super::broker::remove_record(self.options.launcher.state(), &sid);
        }
        self.insert_session(session);
    }

    /// What every worker sent since the last pass.
    fn pump_workers(&mut self) {
        for sid in self.order.clone() {
            let Some(session) = self.sessions.get_mut(&sid) else {
                continue;
            };
            let pumped = session.pump();
            if pumped.ended {
                eprintln!(
                    "atem runtime: {sid} {} ({})",
                    session.state.as_str(),
                    session.exit_status.as_deref().unwrap_or("")
                );
            }
            let Some(attachment) = self.attached.get_mut(&sid) else {
                for text in pumped.notices {
                    eprintln!("atem runtime: {sid}: {text}");
                }
                continue;
            };
            let client = attachment.client;
            if pumped.resync {
                // A new screen: a fresh restore.
                attachment.restored = false;
            }
            for text in pumped.failed {
                self.error(client, text, "input");
            }
            for text in pumped.notices {
                self.send(client, &RuntimeMsg::Notice { text });
            }
            if pumped.dropped_bytes > 0 {
                let text = format!(
                    "{} typed bytes were dropped when control changed",
                    pumped.dropped_bytes
                );
                self.send(client, &RuntimeMsg::Notice { text });
            }
        }
    }

    /// Removes sessions that exited `EXITED_KEEP` (10 min) before `now`.
    /// Interrupted and recovery-required ones stay until stopped.
    fn reap_exited(&mut self, now: Instant) {
        let due: Vec<SessionId> = self
            .sessions
            .values()
            .filter(|s| {
                s.state == SessionState::Exited
                    && s.exited_at
                        .is_some_and(|at| now.saturating_duration_since(at) >= EXITED_KEEP)
            })
            .map(|s| s.id.clone())
            .collect();
        for sid in due {
            self.remove_session(&sid);
        }
    }

    async fn handle_clients(&mut self) {
        let ids: Vec<u64> = self.clients.keys().copied().collect();
        for id in ids {
            for _ in 0..PER_PASS {
                let Some(client) = self.clients.get_mut(&id) else {
                    break;
                };
                if client.closing {
                    break;
                }
                if client.held.is_none()
                    && let Some(message) = client.pending.take()
                {
                    if let Some(message) = self.input(id, message) {
                        if let Some(client) = self.clients.get_mut(&id) {
                            client.pending = Some(message);
                        }
                        break;
                    }
                    continue;
                }
                let incoming = match client.held.take().map_or_else(|| client.rx.try_recv(), Ok) {
                    Ok(incoming) => incoming,
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        self.remove_client(id);
                        break;
                    }
                };
                if self.waits(id, &incoming) {
                    if let Some(client) = self.clients.get_mut(&id) {
                        client.held = Some(incoming);
                    }
                    break;
                }
                if !self.handle_caught(id, incoming).await {
                    break;
                }
            }
        }
    }

    /// `handle`, closing the client when it panics; false then.
    async fn handle_caught(&mut self, id: u64, incoming: Incoming) -> bool {
        let handled = std::panic::AssertUnwindSafe(self.handle(id, incoming))
            .catch_unwind()
            .await;
        if handled.is_err() {
            eprintln!("atem runtime: handling a message of client {id} panicked; closing it");
            self.remove_client(id);
            return false;
        }
        true
    }

    async fn handle(&mut self, id: u64, incoming: Incoming) {
        let greeted = self.clients.get(&id).is_some_and(|c| c.greeted);
        let message = match incoming {
            Incoming::Message(message) => message,
            Incoming::Bad(DecodeError::Version(version)) if !greeted => {
                self.refuse_protocol(id, version);
                return;
            }
            Incoming::Bad(error) => {
                self.send(id, &RuntimeMsg::error(error.to_string(), None));
                if !greeted {
                    self.close(id);
                }
                return;
            }
        };
        if self.restart {
            // Exiting after this pass: nothing new starts here.
            match &message {
                ClientMsg::Hello { .. } if !greeted => {
                    self.error(id, format!("{RESTARTING} for a client"), "hello");
                    return self.close(id);
                }
                ClientMsg::Launch { .. }
                | ClientMsg::MessageSend { .. }
                | ClientMsg::MessageReply { .. }
                | ClientMsg::MessageDecide { .. }
                | ClientMsg::CredRequest { .. }
                | ClientMsg::AstationOp { .. }
                | ClientMsg::Attach { .. }
                | ClientMsg::Restart => return self.error(id, RESTARTING_NOW, message.op()),
                _ => {}
            }
        }
        if !greeted {
            match message {
                ClientMsg::Hello { passive, .. } => {
                    let host_error = self
                        .host_error
                        .clone()
                        .or_else(|| self.bridge.as_ref().and_then(HostBridge::host_error));
                    if let Some(client) = self.clients.get_mut(&id) {
                        client.greeted = true;
                        client.passive = passive;
                        client.send(&RuntimeMsg::Welcome {
                            protocol: PROTOCOL,
                            build: crate::memory::cred_agent::build_id().to_string(),
                            pid: std::process::id(),
                            station: self.station,
                            host_error,
                            worker_protocol: super::worker_protocol::WORKER_PROTOCOL,
                            device_list: self.device_list.clone(),
                        });
                    }
                }
                other => {
                    self.error(id, "Send hello first", other.op());
                    self.close(id);
                }
            }
            return;
        }
        match message {
            ClientMsg::Hello { .. } => self.error(id, "Already greeted", "hello"),
            ClientMsg::Launch {
                provider,
                args,
                cwd,
                env,
                rows,
                cols,
                group,
            } => {
                let provider = match provider.as_str() {
                    "claude-code" => Some(Provider::Claude),
                    other => Provider::from_alias(other),
                };
                let Some(provider) = provider else {
                    return self.error(id, "Expected claude, claude-code or codex", "launch");
                };
                if !cwd.is_absolute() {
                    return self.error(id, "The working directory must be absolute", "launch");
                }
                if let Err(error) = crate::session::check_env(&env.to_os()) {
                    return self.error(id, error, "launch");
                }
                // Atem passes Claude Code its own `--settings` (chat and
                // approvals): a second one is refused, nothing started
                // (designs/agent-auth.md §1).
                if provider == Provider::Claude
                    && super::agent_auth::claude_args_pass_settings(&env, &args)
                {
                    return self.error(id, super::agent_auth::LOCAL_SETTINGS_ARGS, "launch");
                }
                if self.live_count() + self.launching >= crate::session::MAX_LIVE {
                    return self.error(
                        id,
                        format!(
                            "At most {} sessions can run at once",
                            crate::session::MAX_LIVE
                        ),
                        "launch",
                    );
                }
                // Debug builds: the r9 fixtures' sessions keep the ids their
                // signed grants name (`ATEM_TEST_SESSION_ID` in the launch
                // environment; refused when taken).
                #[cfg(debug_assertions)]
                let session_id = match env
                    .0
                    .iter()
                    .find(|(k, _)| k == "ATEM_TEST_SESSION_ID")
                    .and_then(|(_, v)| SessionId::parse(v))
                {
                    Some(sid) if self.sessions.contains_key(&sid) => {
                        return self.error(id, "That session id is taken", "launch");
                    }
                    Some(sid) => sid,
                    None => SessionId::new(),
                };
                #[cfg(not(debug_assertions))]
                let session_id = SessionId::new();
                let mut request = SpawnRequest {
                    group_id: None,
                    model: None,
                    models: Vec::new(),
                    session_id,
                    process_gen: uuid::Uuid::new_v4().to_string(),
                    provider,
                    args,
                    cwd,
                    rows: rows.clamp(2, 200),
                    cols: cols.clamp(2, 400),
                    repo_key: None,
                    workspace: None,
                    no_repo_config: false,
                    credentials: false,
                    cred_rows: Default::default(),
                    profile_id: None,
                };
                // What its group is judged by (designs/groups.md §4).
                let groups = self.bridge.as_ref().map(HostBridge::local_groups);
                let creds = self.cred_resolver();
                self.launching += 1;
                let launcher = self.options.launcher.clone();
                let (tx, wake) = (self.launches.clone(), self.wake.clone());
                // In flight from now, on this task: a removal of its
                // workspace that takes its hold later counts it as a
                // session there (designs/agent-workspaces.md §3,
                // "Lifecycle").
                let mut in_flight = self.bridge.as_ref().map(|bridge| {
                    InFlight::start(
                        bridge.workspace_holds(),
                        LiveSession {
                            workspace_id: None,
                            cwd: request.cwd.clone(),
                        },
                    )
                });
                let holds = in_flight.as_ref().map(|f| f.holds.clone());
                let unwound = request.clone();
                // The client's directory, the workspace it is under a root
                // (designs/agent-workspaces.md §5), if any, and, recorded or
                // not, whether an Atem clone's own agent configuration stays
                // out there.
                tokio::spawn(async move {
                    let body = async move {
                        let state = launcher.state().to_path_buf();
                        let config_dir = state.parent().unwrap_or(&state).to_path_buf();
                        let cwd = request.cwd.clone();
                        let sid = request.session_id.to_string();
                        let mut left_out = Vec::new();
                        let joined = tokio::task::spawn_blocking(move || {
                            let local =
                                super::workspace_launch::local_launch(&config_dir, &state, &cwd);
                            // Into a workspace being removed (one a removal
                            // held before this launch was in flight): read
                            // here, off the task (its identity walk reads
                            // the disk).
                            let held = holds.as_ref().is_some_and(|holds| {
                                holds.holding(&LiveSession {
                                    workspace_id: local.workspace.as_ref().map(|w| w.id.clone()),
                                    cwd: cwd.clone(),
                                })
                            });
                            // Read once: the session's worker gets it too.
                            let repo = match &local.workspace {
                                Some(workspace) => workspace.repo.clone(),
                                None => crate::memory::repo::repo_key_for(&cwd),
                            };
                            let groups = groups.unwrap_or_default();
                            // The group it names, and where its MCP servers
                            // are looked up from.
                            let named =
                                groups
                                    .launch(repo.as_deref(), group.as_deref())
                                    .map(|named| {
                                        let place = groups.groups().place_of(
                                            &sid,
                                            repo.as_deref(),
                                            named.as_deref(),
                                        );
                                        (named, repo, place)
                                    });
                            (local, held, named)
                        })
                        .await;
                        let held = joined.as_ref().is_ok_and(|(_, held, _)| *held);
                        let named = match &joined {
                            Ok((_, _, named)) => named.clone(),
                            // Nothing starts.
                            Err(_) => Ok((None, None, Ok(Place::default()))),
                        };
                        // A check that didn't end (it panicked) starts
                        // nothing: a clone's own configuration never loads
                        // for a check that failed.
                        let local = super::workspace_launch::local_launch_checked(
                            joined.map(|(local, _, _)| local),
                        );
                        let result = match (local, named) {
                            (Ok(_), Err(refused)) => Err(anyhow::anyhow!("{refused}")),
                            (Ok(local), Ok((named, repo, place))) => {
                                request.group_id = named;
                                request.repo_key = repo;
                                Ok((local, place))
                            }
                            (Err(error), _) => Err(error),
                        };
                        let result = match result {
                            Ok(_) if held => Err(anyhow::anyhow!("{}", lifecycle::BEING_DELETED)),
                            // Codex in a clone whose repo's configuration is
                            // off (owner decision 2026-12-12): refused.
                            Ok((local, _))
                                if super::workspace_launch::codex_refused(
                                    request.provider.as_str(),
                                    local.no_repo_config,
                                ) =>
                            {
                                Err(anyhow::anyhow!(
                                    "{}",
                                    super::workspace_launch::CODEX_REPO_CONFIG_OFF
                                ))
                            }
                            Ok((local, place)) => {
                                request.workspace = local
                                    .workspace
                                    .as_ref()
                                    .map(super::adopt::SpawnWorkspace::of);
                                request.no_repo_config = local.no_repo_config;
                                let mcp =
                                    mcp_servers::for_launch(creds, place, request.provider, &env)
                                        .await;
                                left_out = mcp.left_out;
                                let start = super::adopt::Start {
                                    mcp: mcp.servers,
                                    ..env.into()
                                };
                                spawning(&mut in_flight, true);
                                let spawned = launcher.spawn(request.clone(), start).await;
                                spawning(&mut in_flight, false);
                                spawned
                            }
                            Err(error) => Err(error),
                        };
                        LaunchDone {
                            client: id,
                            remote: None,
                            no_start: false,
                            request,
                            result,
                            in_flight,
                            auth: None,
                            again: None,
                            left_out,
                        }
                    };
                    // A task that panicked is still told (the launch
                    // failed; the counter of launches moves back), its
                    // entry in flight kept if its spawn had begun.
                    let done = std::panic::AssertUnwindSafe(body)
                        .catch_unwind()
                        .await
                        .unwrap_or_else(|_| LaunchDone {
                            client: id,
                            remote: None,
                            no_start: false,
                            request: unwound,
                            result: Err(anyhow::anyhow!("the launch failed unexpectedly")),
                            in_flight: None,
                            auth: None,
                            again: None,
                            left_out: Vec::new(),
                        });
                    let _ = tx.send(done);
                    wake.notify_one();
                });
            }
            ClientMsg::Attach {
                session_id,
                rows,
                cols,
            } => {
                let Some(sid) = self.find(&session_id) else {
                    return self.error(id, "Unknown session", "attach");
                };
                let session = &self.sessions[&sid];
                if !session.has_screen() {
                    let text = format!(
                        "Session {sid} is {} ({}); there is nothing to attach to. `atem agent stop {sid}` removes it",
                        session.state.as_str(),
                        session.exit_status.as_deref().unwrap_or("no worker")
                    );
                    return self.error(id, text, "attach");
                }
                let attachment = Attachment {
                    client: id,
                    size: (rows, cols),
                    screen: (0, 0),
                    restored: false,
                    exited_sent: false,
                    sent: None,
                };
                if let Some(previous) = self.attached.insert(sid.clone(), attachment)
                    && previous.client != id
                {
                    self.send(
                        previous.client,
                        &RuntimeMsg::Detached {
                            session_id: sid.to_string(),
                            reason: "attached elsewhere".into(),
                        },
                    );
                }
                self.local_size(&sid);
                if let Some(session) = self.sessions.get_mut(&sid) {
                    session.tap.open();
                }
                self.restore(&sid);
            }
            ClientMsg::Detach { session_id } => {
                let Some(sid) = self.attached_by(id, &session_id) else {
                    return self.error(id, "Not attached to that session", "detach");
                };
                self.detach(&sid);
                self.send(
                    id,
                    &RuntimeMsg::Detached {
                        session_id: sid.to_string(),
                        reason: "detached".into(),
                    },
                );
            }
            message @ (ClientMsg::Input { .. } | ClientMsg::Paste { .. }) => {
                if let Some(message) = self.input(id, message)
                    && let Some(client) = self.clients.get_mut(&id)
                {
                    client.pending = Some(message);
                }
            }
            ClientMsg::Resize {
                session_id,
                rows,
                cols,
            } => {
                let Some(sid) = self.attached_by(id, &session_id) else {
                    return self.error(id, "Attach to the session first", "resize");
                };
                // It applies in `flush`.
                if let Some(attachment) = self.attached.get_mut(&sid) {
                    attachment.size = (rows, cols);
                }
            }
            ClientMsg::Reclaim { session_id } => {
                let Some(sid) = self.attached_by(id, &session_id) else {
                    return self.error(id, "Attach to the session first", "reclaim");
                };
                let Some(session) = self.sessions.get_mut(&sid).filter(|s| s.is_live()) else {
                    return self.send(
                        id,
                        &RuntimeMsg::Notice {
                            text: "The session has ended".into(),
                        },
                    );
                };
                // Control changes: a remote lease is revoked and writes
                // queued under the old epoch are dropped at the worker.
                let reclaimed = match self.bridge.as_mut() {
                    Some(bridge) => bridge.local_input(
                        &sid,
                        Vec::new(),
                        &self.app.astation_client,
                        &mut self.sessions,
                    ),
                    None => session.raise_input_epoch().map(|_| ()),
                };
                if let Err(error) = reclaimed {
                    return self.error(id, error.to_string(), "reclaim");
                }
                self.local_size(&sid);
                self.restore(&sid);
            }
            ClientMsg::ApprovalsAnswered { session_id } => {
                let Some(sid) = self.attached_by(id, &session_id) else {
                    return self.error(id, "Attach to the session first", "approvals_answered");
                };
                let Some(session) = self.sessions.get(&sid).filter(|s| s.is_live()) else {
                    return self.send(
                        id,
                        &RuntimeMsg::Notice {
                            text: "The session has ended".into(),
                        },
                    );
                };
                if let Err(error) = session.approvals_answered() {
                    return self.error(id, error.to_string(), "approvals_answered");
                }
                eprintln!("atem runtime: {sid}: approvals marked answered at a local frontend");
            }
            ClientMsg::List => {
                let sessions = self.order.iter().map(|sid| self.summary(sid)).collect();
                self.send(id, &RuntimeMsg::Sessions { sessions });
            }
            ClientMsg::MessageSend { request } => {
                let Ok(caller) = self.session_or_owner(id, "message_send") else {
                    return;
                };
                let result = self
                    .bridge
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("session host unavailable"))
                    .and_then(|b| b.collab_send(caller.as_ref(), request, &self.sessions));
                match result {
                    Ok((item, left_out)) => {
                        self.send(id, &RuntimeMsg::MessageSent { id: item, left_out })
                    }
                    Err(e) => self.error(id, e.to_string(), "message_send"),
                }
            }
            ClientMsg::MessageReply { request } => {
                let Some(sid) = self.calling_session(id, "message_reply") else {
                    return;
                };
                let result = self
                    .bridge
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("session host unavailable"))
                    .and_then(|b| b.collab_reply(&sid, request, &self.sessions));
                match result {
                    Ok(super::collab::Replied::Message(item)) => {
                        let left_out = vec![];
                        self.send(id, &RuntimeMsg::MessageSent { id: item, left_out })
                    }
                    Ok(super::collab::Replied::Reply(row)) => self.send(
                        id,
                        &RuntimeMsg::MessageReplied {
                            task_id: row.task_id().to_string(),
                            result_id: row.result_id,
                            state: row.state,
                            detail: row.detail,
                        },
                    ),
                    Err(e) => self.error(id, e.to_string(), "message_reply"),
                }
            }
            ClientMsg::MessageList { after } => {
                // Inside a session: what it sent and what was sent to it.
                let Ok(caller) = self.session_or_owner(id, "message_list") else {
                    return;
                };
                let result = self
                    .bridge
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("session host unavailable"))
                    .and_then(|b| b.collab_list(caller.as_ref(), after));
                match result {
                    Ok((host_id, page)) => {
                        let session = caller.map(|s| s.as_str().to_owned());
                        self.send(
                            id,
                            &RuntimeMsg::MessageItems {
                                host_id,
                                session,
                                page,
                            },
                        )
                    }
                    Err(e) => self.error(id, e.to_string(), "message_list"),
                }
            }
            ClientMsg::MessageStatus { id: item } => {
                // Inside a session: what it sent and what was sent to it.
                let Ok(caller) = self.session_or_owner(id, "message_status") else {
                    return;
                };
                let result = self
                    .bridge
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("session host unavailable"))
                    .and_then(|b| b.collab_status(caller.as_ref(), &item));
                match result {
                    Ok(item) => self.send(id, &RuntimeMsg::MessageStatus { item }),
                    Err(e) => self.error(id, e.to_string(), "message_status"),
                }
            }
            ClientMsg::MessageDecide { id: item, decision } => {
                // Inside a session: what it sent only.
                let Ok(caller) = self.session_or_owner(id, "message_decide") else {
                    return;
                };
                let result = self
                    .bridge
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("session host unavailable"))
                    .and_then(|b| b.collab_decide(caller.as_ref(), &item, decision));
                match result {
                    Ok(item) => self.send(id, &RuntimeMsg::MessageDecided { item }),
                    Err(e) => self.error(id, e.to_string(), "message_decide"),
                }
            }
            ClientMsg::MessageDirectory => {
                // From a session or the owner's terminal; an unverified
                // process is refused, as for the other collaboration ops.
                if self.session_or_owner(id, "message_directory").is_err() {
                    return;
                }
                let result = self
                    .bridge
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("session host unavailable"))
                    .and_then(|b| b.collab_directory(&self.sessions));
                match result {
                    Ok(directory) => self.send(id, &RuntimeMsg::MessageDirectory { directory }),
                    Err(e) => self.error(id, e.to_string(), "message_directory"),
                }
            }
            ClientMsg::ScheduleList => {
                if !self.owner_only(id, "schedule_list") {
                    return;
                }
                let result = self
                    .bridge
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("session host unavailable"))
                    .and_then(|b| b.schedules_here(&self.sessions));
                match result {
                    Ok(schedules) => self.send(id, &RuntimeMsg::Schedules { schedules }),
                    Err(e) => self.error(id, e.to_string(), "schedule_list"),
                }
            }
            ClientMsg::ScheduleEnd { id: schedule } => {
                if !self.owner_only(id, "schedule_end") {
                    return;
                }
                let result = self
                    .bridge
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("session host unavailable"))
                    .and_then(|b| b.end_schedule(&schedule));
                match result {
                    Ok(schedule_id) => self.send(id, &RuntimeMsg::ScheduleEnded { schedule_id }),
                    Err(e) => self.error(id, e.to_string(), "schedule_end"),
                }
            }
            ClientMsg::Stop { session_id } => {
                let Some(sid) = self.find(&session_id) else {
                    return self.error(id, "No such live session", "stop");
                };
                let session = &self.sessions[&sid];
                match session.state {
                    SessionState::Running if session.is_live() => {
                        if let Err(error) = session.stop() {
                            return self.error(id, error.to_string(), "stop");
                        }
                        self.send(
                            id,
                            &RuntimeMsg::Stopped {
                                session_id: sid.to_string(),
                                removed: false,
                            },
                        );
                    }
                    SessionState::Interrupted | SessionState::RecoveryRequired => {
                        match self.forget(&sid) {
                            Ok(()) => self.send(
                                id,
                                &RuntimeMsg::Stopped {
                                    session_id: sid.to_string(),
                                    removed: true,
                                },
                            ),
                            Err(text) => self.error(id, text, "stop"),
                        }
                    }
                    _ => self.error(id, "No such live session", "stop"),
                }
            }
            ClientMsg::AstationOp { request_id, kind } => self.start_op(id, request_id, kind),
            ClientMsg::Answer {
                request_id,
                question_id,
                value,
            } => {
                if let Some(op) = self.ops.iter().find(|op| op.waiters.has(id, &request_id)) {
                    let _ = op.answers.send((question_id, value));
                }
            }
            ClientMsg::Reload => {
                if let Ok(config) = crate::config::AtemConfig::load() {
                    // `atem config set display_name`: the next welcomes
                    // name the host anew (designs/atem-identity.md).
                    if let Some(bridge) = self.bridge.as_mut() {
                        bridge.set_display_name(&config);
                    }
                    self.app.config = config;
                }
                // `atem config set commands off`.
                if let Some(bridge) = self.bridge.as_mut() {
                    bridge.commands_on();
                }
                // `atem unpair` (or a re-pair) replaced the pairing this link
                // authenticated under: drop it and its attachments. With no
                // link, try again now; a live one (Astation authenticating it
                // again included) is kept.
                self.app.reload_link();
                self.send(
                    id,
                    &RuntimeMsg::Notice {
                        text: "Reloaded".into(),
                    },
                );
            }
            // Answered once it was judged (`host_pass`).
            ClientMsg::HostLock { lock } => {
                let signed = crate::creds::lock::statement_of(&lock).map_err(|f| f.detail);
                let given = match (signed, self.bridge.as_mut()) {
                    (Ok(signed), Some(bridge)) => bridge.lock_statement(signed, id),
                    (Ok(_), None) => Err("this runtime has no session host".into()),
                    (Err(why), _) => Err(why),
                };
                if let Err(why) = given {
                    self.error(id, why, "host_lock");
                }
            }
            ClientMsg::CredLock => {
                let told = super::cred_launch::drop_all(
                    &mut self.sessions,
                    atem_client::session::agent_options::Refusal::CredLocked,
                );
                if told > 0 {
                    eprintln!("atem runtime: {}", super::cred_launch::dropped(told));
                }
                if let Some(bridge) = self.bridge.as_mut() {
                    bridge.locked_by_command();
                }
                self.send(
                    id,
                    &RuntimeMsg::Notice {
                        text: CREDENTIALS_DROPPED.into(),
                    },
                );
            }
            ClientMsg::Caller => {
                let Ok(caller) = self.session_or_owner(id, "caller") else {
                    return;
                };
                let caller = caller.map(|sid| {
                    use crate::runtime::session_group::Caller;
                    match &mut self.bridge {
                        Some(bridge) => bridge.caller_in(sid.as_str()),
                        None => Caller::in_session(sid.as_str(), Err(NO_SESSION_HOST.into())),
                    }
                });
                self.send(id, &RuntimeMsg::Caller(caller.unwrap_or_default()));
            }
            ClientMsg::CredRequest { reference, why } => {
                let Ok(from) = self.session_or_owner(id, "cred_request") else {
                    return;
                };
                let asked = match &mut self.bridge {
                    Some(bridge) => bridge.cred_request(from.as_ref(), reference, why),
                    None => Err(anyhow::anyhow!(NO_SESSION_HOST)),
                };
                match asked {
                    Ok(request_id) => self.send(id, &RuntimeMsg::CredRequested { request_id }),
                    Err(error) => self.error(id, format!("{error:#}"), "cred_request"),
                }
            }
            ClientMsg::Status => {
                let status = self.status();
                self.send(id, &RuntimeMsg::Status { status });
            }
            ClientMsg::Restart => self.restart_for(id),
        }
    }

    /// What `status` reports: the link, the device list pin, the journal, the
    /// sessions, the device list and the delegated clock.
    fn status(&self) -> super::protocol::RuntimeStatus {
        use super::protocol::RuntimeStatus;
        let app = &self.app;
        let connected = app.astation_connected && !app.astation_client.is_ws_closed();
        // Shown while Astation authenticates it too (§R9.7b).
        let routed = app.astation_routed && !connected && !app.astation_client.is_ws_closed();
        // Astation authenticates the authenticated link again over its open
        // socket (`app/reauth.rs`): the link is up (its r9 channels are
        // served, session-v1 R9.7a item 6), Astation's own traffic waits.
        let reauth = app.astation_reauth.is_some()
            && !app.astation_routed
            && !app.astation_client.is_ws_closed();
        let relay = app
            .astation_client
            .relay_label()
            .filter(|_| connected || routed || reauth)
            .map(str::to_string);
        let host_error = self
            .host_error
            .clone()
            .or_else(|| self.bridge.as_ref().and_then(HostBridge::host_error));
        RuntimeStatus {
            astation: connected && app.astation_reauth.is_none(),
            relay,
            retrying: !connected
                && !reauth
                && (app.astation_connect_rx.is_some() || app.astation_reconnect_at.is_some()),
            reauthenticating: reauth,
            routed,
            // III.5: the Station's suspension of this host's service.
            suspended: app.service_suspension.as_ref().map(|s| s.shown()),
            unknown_host: app.connect_retry.unknown_host(),
            list_pinned: self.bridge.as_ref().is_some_and(HostBridge::list_pinned),
            journal_halted: self.bridge.as_ref().is_some_and(HostBridge::journal_halted),
            host_error,
            adopting: self.adopting,
            sessions: self.order.iter().map(|sid| self.summary(sid)).collect(),
            device_list: self
                .bridge
                .as_ref()
                .and_then(HostBridge::device_list_status),
            clock: self.bridge.as_ref().and_then(HostBridge::clock_status),
            feeds: self.bridge.as_ref().and_then(HostBridge::feeds_status),
            tasks: self.bridge.as_ref().and_then(HostBridge::tasks_status),
            workspaces: self.bridge.as_ref().and_then(HostBridge::workspaces_status),
            custody: self.bridge.as_ref().and_then(HostBridge::custody_status),
            custody_progress: self.bridge.as_ref().and_then(HostBridge::custody_progress),
            locked: self.bridge.as_ref().and_then(HostBridge::locked_status),
            keys: self.bridge.as_ref().and_then(HostBridge::keys_status),
            groups: self.bridge.as_ref().and_then(HostBridge::groups_status),
            host_config: self
                .bridge
                .as_ref()
                .and_then(HostBridge::host_config_status),
        }
    }

    /// `restart`: the runtime exits after this pass so the client can start
    /// its own build (the workers keep running; the next runtime adopts
    /// them). Never while an Astation operation runs (its link would go; the
    /// host's own unlock is in no one's way) or a session is starting (its
    /// launch would be cut off; a workspace a launch creates included, whose
    /// Git would outlive the runtime). The other frontends get `restarting`
    /// too: they reattach to the next runtime.
    fn restart_for(&mut self, id: u64) {
        let busy = if !self.ops.iter().all(ActiveOp::by_itself) {
            Some("an Astation operation is running")
        } else if self.launching > 0
            || self
                .bridge
                .as_ref()
                .is_some_and(HostBridge::creating_workspaces)
        {
            Some("a session is starting")
        } else if self
            .bridge
            .as_ref()
            .is_some_and(HostBridge::removing_workspaces)
        {
            Some("a workspace is being deleted")
        } else {
            None
        };
        if let Some(why) = busy {
            return self.error(
                id,
                format!("{BUSY_RESTART}: {why}; restart it once that ends"),
                "restart",
            );
        }
        for (other, client) in &self.clients {
            if *other != id && client.greeted && !client.passive {
                client.send(&RuntimeMsg::Restarting);
            }
        }
        eprintln!("atem runtime: restarting for a client");
        self.restart_by(id);
        self.send(id, &RuntimeMsg::Restarting);
    }

    fn restart_by(&mut self, id: u64) {
        let peer = self.clients.get(&id).and_then(|client| client.peer);
        self.restarter =
            peer.and_then(|(pid, started)| super::command_session::session_of(pid, started));
        self.restart = true;
    }

    /// Starts an Astation operation for client `id`, or lets it wait for the
    /// unlock already open for the same session, or for the whole host.
    fn start_op(&mut self, id: u64, request_id: String, kind: super::protocol::OpKind) {
        // In a session an unlock is that session's.
        let session = match kind {
            super::protocol::OpKind::Pair => None,
            super::protocol::OpKind::CredUnlock => match self.session_or_owner(id, "astation_op") {
                Ok(session) => session,
                Err(()) => return,
            },
        };
        let op = match kind {
            super::protocol::OpKind::Pair => Op::Pair,
            super::protocol::OpKind::CredUnlock => Op::Unlock(match &session {
                Some(sid) => AskedBy::Session {
                    session_id: sid.to_string(),
                },
                None => AskedBy::Person,
            }),
        };
        // After a denial a session opens no other.
        let denied = |sid: SessionId| self.denied_unlocks.contains(sid.as_str());
        let refused = if session.is_some_and(denied) {
            Some(UNLOCK_DENIED_HERE)
        } else if self.op_blocked(&op) {
            Some(BUSY)
        } else {
            None
        };
        if let Some(why) = refused {
            self.send(
                id,
                &RuntimeMsg::Done {
                    request_id,
                    ok: false,
                    error: Some(why.into()),
                    custody_gen: None,
                },
            );
            return;
        }
        let Some(client) = self.clients.get(&id) else {
            return;
        };
        // Only the host's own unlock can run now. It ends for the pairing,
        // and is due again after one that made no new pairing.
        if op == Op::Pair
            && let Some(own) = self.ops.first()
        {
            let _ = own.gone.send(true);
            if let Some(bridge) = self.bridge.as_mut() {
                bridge.unlock_due();
            }
        }
        let tx = client.tx.clone();
        let out = std::sync::Arc::new(move |message: RuntimeMsg| {
            let _ = tx.send(Outgoing::Line {
                line: encode_runtime(&message),
                cost: 0,
                epoch: None,
            });
        });
        eprintln!("atem runtime: {} for client {id}", kind.as_str());
        let waiters = match self.ops.iter().find(|running| running.op.serves(&op)) {
            Some(running) => running.waiters.clone(),
            None => self.run_op(op, false),
        };
        waiters.join(id, request_id, out);
    }

    /// What the pass left of the lock state to the server: the reads whose
    /// lock statement was judged, and the whole host's unlock that a
    /// custodian or this host itself asked for, which goes on whoever waits
    /// for it.
    fn lock_requests(&mut self) {
        let Some(bridge) = self.bridge.as_mut() else {
            return;
        };
        let (heeded, wanted) = (bridge.take_heeded(), bridge.take_unlock_wanted());
        for (client, judged) in heeded {
            match judged {
                Ok(()) => self.send(
                    client,
                    &RuntimeMsg::Notice {
                        text: crate::creds::lock::HEEDED.into(),
                    },
                ),
                Err(why) => self.error(client, why, "host_lock"),
            }
        }
        let Some(by) = wanted else {
            return;
        };
        let auto = by == AskedBy::Auto;
        let op = Op::Unlock(by);
        if self.op_blocked(&op) {
            match self.bridge.as_mut() {
                Some(bridge) if auto => bridge.unlock_due(),
                _ => self.unlock_not_open(),
            }
        } else if let Some(running) = self.ops.iter_mut().find(|running| running.op.serves(&op)) {
            running.by_app |= !auto;
        } else {
            let asks = if auto {
                "this host, by itself"
            } else {
                "a manager's app"
            };
            eprintln!("atem runtime: atem cred unlock for {asks}");
            self.run_op(op, !auto);
        }
    }

    /// No unlock of the whole host is open, nor will the one asked for be.
    fn unlock_not_open(&mut self) {
        if let Some(bridge) = self.bridge.as_mut() {
            bridge.no_unlock();
        }
    }

    /// Whether `op` can't run beside the running ones: a pairing runs alone.
    /// The host's own unlock ends for it.
    fn op_blocked(&self, op: &Op) -> bool {
        self.ops
            .iter()
            .any(|running| (*op == Op::Pair && !running.by_itself()) || running.op == Op::Pair)
    }

    /// Starts `op`; `by_app`: a manager's app asked for it. The commands
    /// waiting for it (none yet).
    fn run_op(&mut self, op: Op, by_app: bool) -> Waiters {
        let waiters = Waiters::default();
        let (answers, answered) = mpsc::unbounded_channel();
        let (gone, gone_rx) = tokio::sync::watch::channel(false);
        self.started_ops += 1;
        let id = self.started_ops;
        self.ops.push(ActiveOp {
            id,
            op: op.clone(),
            waiters: waiters.clone(),
            by_app,
            answers,
            gone,
        });
        super::ops::start(
            op,
            ClientUi::new(waiters.clone(), answered, gone_rx),
            OpCalls {
                id,
                tx: self.op_calls.clone(),
            },
            self.options.ops.clone(),
        );
        waiters
    }

    fn op_call(&mut self, call: OpCall) {
        match call {
            OpCall::Link { op, reply } => {
                self.op_waiting.push((op, reply));
                // A routed link (§R9.7b) retries nothing: its last advice,
                // if Astation refused it, answers the operation.
                if !self.app.astation_connected
                    && !self.app.astation_routed
                    && self.app.astation_connect_rx.is_none()
                {
                    // Try now rather than at the next retry; only that
                    // attempt's failure answers this operation.
                    self.app.astation_connect_error = None;
                    self.app.astation_reconnect_at = Some(Instant::now());
                }
                self.op_tick();
            }
            OpCall::Rebind { astation_id, reply } => {
                let _ = reply.send(
                    self.app
                        .rebind_for_verification(&astation_id)
                        .map_err(|error| format!("{error:#}")),
                );
            }
            OpCall::Install { client, reply } => {
                self.app.install_astation_link(*client);
                // The operation's handle on it in the same step, so every
                // reply on it reaches the operation.
                if let Err(Some(_)) = reply.send(self.app.open_op_route()) {
                    self.app.op_left();
                }
            }
            OpCall::Finished { op, ok, denied } => {
                if let Some(at) = self.ops.iter().position(|running| running.id == op) {
                    let ended = self.ops.remove(at);
                    self.op_waiting.retain(|(waiting, _)| *waiting != op);
                    self.app.op_left();
                    let kind = ended.op.kind();
                    match (&ended.op, ended.op.session()) {
                        (Op::Unlock(_), None) => {
                            self.unlock_not_open();
                            if let Some(bridge) = self.bridge.as_mut().filter(|_| denied) {
                                bridge.unlock_denied();
                            }
                        }
                        (_, Some(sid)) if denied => {
                            self.denied_unlocks.insert(sid.to_string());
                        }
                        _ => {}
                    }
                    eprintln!(
                        "atem runtime: {} {}",
                        kind.as_str(),
                        if ok { "done" } else { "failed" }
                    );
                    // A verification whose certificate came holds the link's
                    // reconnect (`App::verify_hold`): ended ok, the next pass
                    // reads the list it pinned first, so the reconnect proves
                    // its route with the new host_channel_key at the new head.
                    let verified = ok && kind == super::protocol::OpKind::Pair;
                    if self.app.verification_ended(verified)
                        && let Some(bridge) = self.bridge.as_mut()
                    {
                        bridge.check_list();
                    }
                }
            }
        }
    }

    /// The running operations' link: handed over once it is up; closed
    /// when it went down or was replaced (a pairing fails, no replay).
    fn op_tick(&mut self) {
        if let Some(link_gen) = self.app.op_route_gen()
            && (!self.app.astation_connected || self.app.astation_link_gen != link_gen)
        {
            eprintln!("atem runtime: the Astation link went away during an operation");
            self.app.close_op_route();
        }
        if !self.app.astation_connected
            && !self.op_waiting.is_empty()
            && let Some(advice) = if self.app.astation_routed {
                // Kept for every operation until Astation authenticates it.
                self.app.astation_connect_error.clone()
            } else {
                self.app.astation_connect_error.take()
            }
        {
            for (_, reply) in self.op_waiting.drain(..) {
                let _ = reply.send(Err(advice.clone()));
            }
            return;
        }
        if self.app.astation_connected {
            for (_, reply) in std::mem::take(&mut self.op_waiting) {
                if let Some(view) = self.app.open_op_route()
                    && reply.send(Ok(view)).is_err()
                {
                    self.app.op_left();
                }
            }
        }
    }

    /// Removes a session without a worker and its record. Nothing is
    /// signalled: while a process the record names still runs (its pid with
    /// the recorded start time), the session and record stay and the error
    /// names it.
    fn forget(&mut self, sid: &SessionId) -> Result<(), String> {
        let state = self.options.launcher.state();
        // The record on disk: a session that ran in this broker has none in memory.
        let record = super::worker::read_record(&super::worker::record_path(state, sid.as_str()))
            .ok()
            .filter(|r| r.session_id == sid.as_str())
            .or_else(|| self.sessions.get(sid).and_then(|s| s.record()).cloned());
        let runs = |pid: Option<u32>, start: Option<u64>| {
            pid.filter(|pid| start.is_some() && super::adopt::process_start_time(*pid) == start)
        };
        let still_running = record.as_ref().and_then(|r| {
            runs(Some(r.worker_pid), Some(r.start_time))
                .map(|pid| ("worker", pid))
                .or_else(|| runs(r.agent_pid, r.agent_start_time).map(|pid| ("agent", pid)))
        });
        if let Some((what, pid)) = still_running {
            return Err(format!(
                "The {what} of {sid} (pid {pid}) still runs; it was not stopped and {sid} was kept. Stop that process, then stop {sid} again"
            ));
        }
        super::broker::remove_record(state, sid.as_str());
        if self.attached.contains_key(sid) {
            self.detach(sid);
        }
        self.remove_session(sid);
        Ok(())
    }

    /// Sends what's queued, then closes the connection.
    fn close(&mut self, id: u64) {
        self.remove_client(id);
    }

    /// Another protocol: a runtime without live sessions restarts (a client
    /// of that protocol starts its own); one with live sessions refuses.
    fn refuse_protocol(&mut self, id: u64, version: u64) {
        let live = self.live_count() + self.launching;
        let text = if live == 0 {
            self.restart_by(id);
            format!("{RESTARTING} for another protocol (protocol {PROTOCOL}, client {version})")
        } else {
            format!(
                "This runtime speaks protocol {PROTOCOL}, not {version}, and has {live} live sessions; stop your sessions (`atem agent list`) or use the atem that started them"
            )
        };
        self.error(id, text, "hello");
        self.close(id);
    }

    /// Local input always writes: through the session host, which revokes
    /// any remote lease first, to the session's worker under its current
    /// input epoch. `Some(message)` back: too many writes are in flight;
    /// keep it and read nothing more from this client meanwhile.
    fn input(&mut self, id: u64, message: ClientMsg) -> Option<ClientMsg> {
        let (session_id, op) = match &message {
            ClientMsg::Input { session_id, .. } => (session_id, "input"),
            ClientMsg::Paste { session_id, .. } => (session_id, "paste"),
            _ => return None,
        };
        let Some(sid) = self.attached_by(id, session_id) else {
            self.error(id, "Attach to the session first", op);
            return None;
        };
        let Some(bracketed) = self
            .sessions
            .get(&sid)
            .filter(|s| s.is_live())
            .map(|s| s.bracketed_paste())
        else {
            self.error(id, "The session has ended", op);
            return None;
        };
        let bytes = match &message {
            ClientMsg::Input { bytes, .. } => input_bytes(bytes),
            // One write, so nothing (no remote byte) comes between its pieces.
            ClientMsg::Paste { bytes, .. } => paste_text(bytes)
                .map(|text| crate::terminal_keys::paste(&text, bracketed).into_bytes()),
            _ => return None,
        };
        let bytes = match bytes {
            Ok(bytes) => bytes,
            Err(error) => {
                self.error(id, error.to_string(), op);
                return None;
            }
        };
        let session = self.sessions.get_mut(&sid).expect("checked above");
        if !session.can_write() {
            return Some(message);
        }
        let written = match self.bridge.as_mut() {
            Some(bridge) => {
                bridge.local_input(&sid, bytes, &self.app.astation_client, &mut self.sessions)
            }
            None => session.write(&bytes),
        };
        if let Err(error) = written {
            self.error(id, error.to_string(), op);
        }
        None
    }

    /// The session host's pass, including the shared durable work scheduler.
    async fn host_pass(&mut self) {
        match self.bridge.as_mut() {
            Some(bridge) => bridge.tick(&mut self.app, &mut self.sessions, self.adopting),
            None => {
                // No session host: the agents ask in their own prompts.
                for session in self.sessions.values_mut() {
                    session.release_untaken();
                }
            }
        }
        self.lock_requests();
        // The `credentials` sessions' refreshes their workers asked for,
        // resolved off the async threads (`cred_launch`).
        if self
            .sessions
            .values()
            .any(|s| s.cred.as_ref().is_some_and(|c| c.wants()))
        {
            let resolver = self.cred_resolver();
            // Where each session's key is looked up from now, if it is
            // still allowed one (its profile, hosting, the pinned list);
            // none is without a session host.
            let bridge = self.bridge.as_ref();
            let place = |sid: &SessionId, c: &super::cred_launch::CredSession| {
                bridge
                    .filter(|b| b.credentials_allowed(c.profile.as_deref()))
                    .map(|b| b.credential_place(sid.as_str()))
            };
            super::cred_launch::refresh_pass(&mut self.sessions, &resolver, &place);
        }
        // The route state now holds the list a verification pinned: a
        // reconnect it held goes on at the next tick.
        self.app.verify_hold_pass();
        let launches = self
            .bridge
            .as_mut()
            .map(|b| b.take_remote_launches())
            .unwrap_or_default();
        for launch in launches {
            // Refused here, nothing started: the reason goes to its tasks.
            let refused = if self.restart {
                Some("the runtime is restarting; send again once it runs".to_string())
            } else if self.live_count() + self.launching >= crate::session::MAX_LIVE {
                Some(format!(
                    "at most {} sessions can run at once",
                    crate::session::MAX_LIVE
                ))
            } else {
                None
            };
            if let Some(why) = refused {
                if let Some(bridge) = self.bridge.as_mut() {
                    bridge.launch_refused(&launch.request_id, why);
                }
                continue;
            }
            // In its workspace's directory (designs/agent-workspaces.md
            // §5), which its guard and its worker check again.
            let workspace = super::adopt::SpawnWorkspace::of(&launch.workspace);
            let provider =
                Provider::from_alias(&launch.profile.provider).expect("validated provider");
            let request = SpawnRequest {
                group_id: launch.named.clone(),
                model: None,
                models: Vec::new(),
                session_id: SessionId::parse(&launch.session_id).expect("reserved session id"),
                process_gen: launch.process_gen.clone(),
                provider,
                args: launch.profile.launch_args(launch.model.as_deref()),
                cwd: launch.workspace.dir.clone(),
                rows: 24,
                cols: 100,
                repo_key: None,
                workspace: Some(workspace.clone()),
                no_repo_config: launch.workspace.no_repo_config,
                credentials: launch.auth == super::agent_auth::AuthMode::Credentials,
                cred_rows: Default::default(),
                profile_id: Some(launch.profile.id.clone()),
            };
            self.launching += 1;
            let launcher = self.options.launcher.clone();
            let (tx, wake) = (self.launches.clone(), self.wake.clone());
            // In flight from now, on this task, as a local launch is.
            let launching = LiveSession {
                workspace_id: Some(launch.workspace.id.clone()),
                cwd: launch.workspace.dir.clone(),
            };
            let mut in_flight = self
                .bridge
                .as_ref()
                .map(|bridge| InFlight::start(bridge.workspace_holds(), launching.clone()));
            let held_check = in_flight.as_ref().map(|f| (f.holds.clone(), launching));
            let (unwound, request_id) = (request.clone(), launch.request_id.clone());
            tokio::spawn(async move {
                let prepared = launch.clone();
                let body = async move {
                    use super::agent_auth::Decision;
                    // Off the async threads: an `oauth` launch's checks run
                    // its provider's CLI (designs/agent-auth.md §2); the
                    // credentials it reads are resolved.
                    let ready = prepare_remote(prepared, workspace, held_check).await;
                    let mut left_out = Vec::new();
                    let (request, result, no_start, auth) = match ready {
                        Ok(Ok(
                            ready @ Ready {
                                decision: Decision::Spawn(check),
                                ..
                            },
                        )) => {
                            let checked = ready.request.clone();
                            // As a credential, not for a launch its guard
                            // refuses.
                            let mcp = if (launch.guard)() {
                                let (creds, place) = (launch.creds.clone(), launch.place.clone());
                                mcp_servers::for_launch(creds, place, checked.provider, &ready.env)
                                    .await
                            } else {
                                LookedUp::default()
                            };
                            left_out = mcp.left_out;
                            spawning(&mut in_flight, true);
                            let spawned = spawn_ready(launcher, &launch, ready, mcp.servers).await;
                            spawning(&mut in_flight, false);
                            (checked, spawned, false, Some(Prepared::Checked(check)))
                        }
                        Ok(Ok(Ready {
                            decision: Decision::Refuse(refusal),
                            refused,
                            ..
                        })) => {
                            // A credential that didn't resolve,
                            // `settings_args` and `codex_args` say why in
                            // the launch's `detail` too.
                            use atem_client::session::agent_options::Refusal;
                            let detail = refused.map(|r| r.detail()).or_else(|| match refusal {
                                Refusal::SettingsArgs => {
                                    Some(super::agent_auth::SETTINGS_ARGS_DETAIL.to_string())
                                }
                                Refusal::CodexArgs => {
                                    Some(super::agent_auth::CODEX_ARGS_DETAIL.to_string())
                                }
                                _ => None,
                            });
                            (
                                request,
                                Err(AuthRefused.into()),
                                true,
                                Some(Prepared::Refused(refusal, detail)),
                            )
                        }
                        Ok(Ok(Ready {
                            env,
                            decision: Decision::SignIn,
                            bin,
                            ..
                        })) => (
                            request,
                            Err(AuthRefused.into()),
                            true,
                            Some(Prepared::SignIn(Box::new(SignInWait {
                                launch: launch.clone(),
                                env,
                                bin,
                            }))),
                        ),
                        Ok(Err(error)) => (request, Err(error), true, None),
                        Err(_) => (
                            request,
                            Err(anyhow::anyhow!("profile preparation failed")),
                            true,
                            None,
                        ),
                    };
                    LaunchDone {
                        client: 0,
                        remote: Some(launch.request_id.clone()),
                        no_start,
                        request,
                        result,
                        in_flight,
                        auth,
                        again: Some(launch),
                        left_out,
                    }
                };
                // A task that panicked is still told (its outcome unknown;
                // the counter of launches moves back), its entry in flight
                // kept if its spawn had begun.
                let done = std::panic::AssertUnwindSafe(body)
                    .catch_unwind()
                    .await
                    .unwrap_or_else(|_| LaunchDone {
                        client: 0,
                        remote: Some(request_id),
                        no_start: false,
                        request: unwound,
                        result: Err(anyhow::anyhow!("the launch failed unexpectedly")),
                        in_flight: None,
                        auth: None,
                        again: None,
                        left_out: Vec::new(),
                    });
                let _ = tx.send(done);
                wake.notify_one();
            });
        }
    }

    /// The attached frontend's size for a live session's terminal, unless a
    /// remote controller owns the size: then it waits in the attachment until
    /// that lease ends. (A task's lease sets no size.)
    fn local_size(&mut self, sid: &SessionId) {
        let (rows, cols) = self.attached[sid].size;
        let bridge = self.bridge.as_ref();
        let controller = bridge.and_then(|b| b.controller(sid.as_str()));
        if controller.is_some_and(|c| c != super::host_bridge::TASK) {
            return;
        }
        if let Some(session) = self.sessions.get_mut(sid)
            && let Err(error) = session.resize(rows, cols)
        {
            self.session_notice(sid, format!("Failed to resize {sid}: {error}"));
        }
    }

    /// The session a session id names (any state).
    fn find(&self, id: &str) -> Option<SessionId> {
        SessionId::parse(id).filter(|sid| self.sessions.contains_key(sid))
    }

    /// The session `session_id` names when `client` is attached to it.
    fn attached_by(&self, client: u64, session_id: &str) -> Option<SessionId> {
        let sid = SessionId::parse(session_id)?;
        (self.attached.get(&sid)?.client == client).then_some(sid)
    }

    fn summary(&self, sid: &SessionId) -> SessionSummary {
        let mut summary = self.sessions[sid].summary(self.attached.contains_key(sid));
        summary.remote_control = self
            .bridge
            .as_ref()
            .and_then(|b| b.controller(sid.as_str()))
            .map(str::to_string);
        let bridge = self.bridge.as_ref();
        summary.waiting = bridge.map_or(0, |b| b.messages_waiting(sid.as_str()));
        summary
    }

    /// Sends the attached frontend a fresh restore: the mirror of the
    /// canonical screen now, and the stream position output continues from.
    /// Output queued for it before is dropped. Until the mirror is current
    /// (an adopted worker's screen is on its way) the restore waits.
    fn restore(&mut self, sid: &SessionId) {
        let summary = self.summary(sid);
        let Some(attachment) = self.attached.get_mut(sid) else {
            return;
        };
        let Some(session) = self.sessions.get_mut(sid) else {
            return;
        };
        let Some((restore, offset)) = session.restore() else {
            attachment.restored = false;
            return;
        };
        attachment.screen = session.size();
        attachment.restored = true;
        attachment.sent = Some(summary.clone());
        let Some(client) = self.clients.get(&attachment.client) else {
            return;
        };
        client.epoch.fetch_add(1, Ordering::SeqCst);
        client.send(&RuntimeMsg::Attached {
            session: summary,
            restore: b64(&restore),
            offset,
        });
        // What the launch left out, to the first who looks.
        for text in std::mem::take(&mut session.left_out) {
            client.send(&RuntimeMsg::Notice { text });
        }
    }

    /// Output since the last pass to each attached frontend, a fresh restore
    /// when one is due (its backlog overflowed, the screen changed size or
    /// was replaced), and the exit. The frontend's own size first: it may be
    /// new, the screen may have come with another one (an adopted worker's),
    /// or a remote controller that had set its own is gone.
    fn flush(&mut self) {
        let sids: Vec<SessionId> = self.attached.keys().cloned().collect();
        for sid in sids {
            if self.sessions.get(&sid).is_some_and(BrokerSession::synced) {
                self.local_size(&sid);
            }
            let client_id = self.attached[&sid].client;
            let Some(session) = self.sessions.get_mut(&sid) else {
                self.attached.remove(&sid);
                self.send(
                    client_id,
                    &RuntimeMsg::Detached {
                        session_id: sid.to_string(),
                        reason: "the session was removed".into(),
                    },
                );
                continue;
            };
            let chunk = session.tap.take();
            let size = session.size();
            let synced = session.synced();
            let screen_pending = session.screen_pending();
            let exited = (session.state != SessionState::Running).then(|| {
                (
                    session.process_gen.clone(),
                    session
                        .exit_status
                        .clone()
                        .unwrap_or_else(|| "exited".into()),
                )
            });
            let Some(client) = self.clients.get(&client_id) else {
                self.detach(&sid);
                continue;
            };
            let attachment = &self.attached[&sid];
            let mut resync =
                synced && (!attachment.restored || chunk.overflowed || size != attachment.screen);
            if synced && !resync {
                let epoch = client.epoch.load(Ordering::SeqCst);
                let mut offset = chunk.start;
                for piece in chunk.bytes.chunks(MAX_OUTPUT) {
                    if client.backlog.load(Ordering::SeqCst) + piece.len() > BACKLOG_LIMIT {
                        resync = true;
                        break;
                    }
                    client.backlog.fetch_add(piece.len(), Ordering::SeqCst);
                    let _ = client.tx.send(Outgoing::Line {
                        line: encode_runtime(&RuntimeMsg::Output {
                            session_id: sid.to_string(),
                            bytes: b64(piece),
                            offset,
                        }),
                        cost: piece.len(),
                        epoch: Some(epoch),
                    });
                    offset += piece.len() as u64;
                }
            }
            if resync {
                self.restore(&sid);
            }
            // A changed summary (activity, remote control, state) after the restore.
            let summary = self.summary(&sid);
            let attachment = self.attached.get_mut(&sid).expect("attached");
            if attachment.restored && attachment.sent.as_ref() != Some(&summary) {
                attachment.sent = Some(summary.clone());
                self.send(client_id, &RuntimeMsg::Session { session: summary });
            }
            let attachment = self.attached.get_mut(&sid).expect("attached");
            // The exit follows the final screen, unless none can come any more.
            if let Some((generation, status)) = exited
                && (attachment.restored || !screen_pending)
                && !attachment.exited_sent
            {
                attachment.exited_sent = true;
                self.send(
                    client_id,
                    &RuntimeMsg::Exited {
                        session_id: sid.to_string(),
                        generation,
                        status,
                    },
                );
            }
        }
    }
}
