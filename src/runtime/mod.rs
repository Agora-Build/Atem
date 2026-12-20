//! `atem runtime`: one background process per config directory, the broker:
//! every agent session runs in its own `atem worker` that the broker started
//! or adopted (`broker.rs`), and the broker serves local frontends behind a
//! same-user Unix socket and holds the Astation connection. See
//! `designs/agent-runtime.md`.
pub mod adopt;
pub mod agent_auth;
pub mod broker;
pub mod client;
pub mod collab;
pub mod collab_context;
pub mod commands;
pub mod custody;
pub mod delegated;
mod dotenv;
mod host_attachments;
pub mod host_bridge;
pub mod host_clock;
pub mod host_work;
// Wired into launches with the `credentials` sign-in mode.
#[cfg_attr(not(test), allow(dead_code))]
pub mod key_proxy;
pub mod op_client;
pub mod ops;
pub mod project_scope;
pub mod prompt_tags;
pub mod protocol;
pub mod refusal_log;
pub mod store_busy;
pub mod server;
pub mod session_log;
pub mod session_model;
pub mod sign_in;
pub mod test_hooks;
pub mod turn_results;
pub mod worker;
pub mod worker_approvals;
pub mod worker_chat;
pub mod worker_protocol;
pub mod workspace_launch;
pub mod workspaces;

#[cfg(test)]
mod ops_tests;
#[cfg(test)]
mod server_tests;
#[cfg(test)]
mod test_r9;

use crate::daemon::{self, DaemonFiles};
use anyhow::Result;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The runtime's files: socket in `$XDG_RUNTIME_DIR/atem` (else the config
/// dir); lock (`runtime.lock`, with the pid), socket record
/// (`runtime.socket`) and log (`runtime.log`) in the config dir, so there is
/// one runtime per config dir whatever the runtime dir.
pub fn files(config_dir: &Path, runtime_dir: Option<OsString>) -> DaemonFiles {
    let mut files = DaemonFiles::for_name(config_dir, runtime_dir, "runtime");
    files.lock = config_dir.join("runtime.lock");
    files.record = config_dir.join("runtime.socket");
    files
}

/// The broker's state directory (`<config>/runtime`): worker records and
/// specs under `workers/`.
pub fn state_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("runtime")
}

static IN_RUNTIME: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// This process is `atem runtime` (it holds the Astation link itself).
pub fn in_runtime() -> bool {
    IN_RUNTIME.load(std::sync::atomic::Ordering::SeqCst)
}

/// The runtime.log line a host paired before unlock custody gets at the
/// runtime's start (`custody::paired_before_custody`; the custody plan's row
/// 13): none for any other host.
pub(crate) fn before_custody_line(cred: &crate::paths::CredPaths) -> Option<&'static str> {
    crate::memory::custody::paired_before_custody(cred)
        .then_some(crate::memory::custody::BEFORE_CUSTODY_TEXT)
}

/// `ATEM_RUNTIME_IDLE_SECS` (for tests), else 10 minutes.
fn idle_timeout() -> Duration {
    std::env::var("ATEM_RUNTIME_IDLE_SECS")
        .ok()
        .and_then(|secs| secs.parse().ok())
        .map(Duration::from_secs)
        .unwrap_or(server::IDLE_EXIT)
}

/// A SIGTERM or SIGINT reached this runtime (set by the watcher
/// `shutdown_signal` starts): start-up steps that wait (the session
/// journal's lock) give up at once, so a stop during start is prompt.
static STOP_REQUESTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether this process is an `atem runtime` that was asked to stop.
pub fn stop_requested() -> bool {
    STOP_REQUESTED.load(std::sync::atomic::Ordering::SeqCst)
}

/// SIGTERM or SIGINT, handled from this call on: a task watches for them
/// on the runtime's worker threads, so one that comes while the runtime
/// starts is never the default action (which would leave no clean close).
/// It marks the stop at once (`stop_requested`, read by the waits of the
/// start) and ends the returned future, polled by the serve loop. With no
/// signal handler the future never ends, as before.
fn shutdown_signal() -> impl std::future::Future<Output = ()> {
    use tokio::signal::unix::{SignalKind, signal};
    let watched = match (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) {
        (Ok(mut term), Ok(mut int)) => {
            let (stopped, watch) = tokio::sync::watch::channel(false);
            tokio::spawn(async move {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
                STOP_REQUESTED.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = stopped.send(true);
            });
            Some(watch)
        }
        _ => None,
    };
    async move {
        if let Some(mut watch) = watched
            && watch.wait_for(|stop| *stop).await.is_ok()
        {
            return;
        }
        std::future::pending().await
    }
}

/// Foreground `atem runtime`: serves this config dir's sessions until it is
/// idle, signalled or replaced. A runtime already serving the config dir
/// makes this one exit successfully. Its sessions' workers outlive it; the
/// next runtime adopts them.
pub async fn run_runtime(config_dir: PathBuf) -> Result<()> {
    // Taken now, before a rebuild can replace the executable on disk.
    let build = crate::memory::cred_agent::build_id();
    // Before the lock: whoever sees this runtime's pid there may stop it.
    let shutdown = shutdown_signal();
    IN_RUNTIME.store(true, std::sync::atomic::Ordering::SeqCst);
    if let Some(home) = dirs::home_dir() {
        let _ = std::env::set_current_dir(home);
    }
    let files = files(&config_dir, std::env::var_os("XDG_RUNTIME_DIR"));
    let uid = unsafe { libc::getuid() };
    let listener = match daemon::bind_socket(&files, uid) {
        Ok(listener) => listener,
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            eprintln!("atem runtime: {error}; another runtime serves this config dir, exiting");
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    eprintln!(
        "atem runtime (protocol v{}, build {build}, pid {}) listening on {}",
        protocol::PROTOCOL,
        std::process::id(),
        files.socket.display()
    );
    let paths =
        adopt::WorkerPaths::new(&state_dir(&config_dir), std::env::var_os("XDG_RUNTIME_DIR"))?;
    // Chat directories of workers that are gone (a live worker's names its pid).
    crate::chat::claude::hooks::sweep_stale(&crate::chat::claude::hooks::session_dir_root());
    // This host's `atem_id` at its load: a stored one outside the rule (a
    // non-ASCII id an older build made) is replaced now, with its
    // runtime.log line (designs/atem-identity.md).
    crate::identity::atem_id(&crate::auth::get_hostname());
    // The identity the host starts under, read before the Astation connect
    // starts writing to the profile (`instance_id`, `atem_id`).
    let profile = crate::profile::Sources::current().ok();
    // A host paired before unlock custody (the custody plan's row 13: its
    // keys were never custody's) keeps working until it locks, then pairs
    // again: said once, here.
    if let Some(line) = profile
        .as_ref()
        .and_then(|p| before_custody_line(&p.paths.cred))
    {
        eprintln!("atem runtime: {line}");
    }
    let mut app = crate::app::App::new();
    let (features, mode) = host_work::startup_features(&config_dir);
    app.host_features = features;
    app.host_mode = Some(mode);
    // With the control feeds on (opted in; or not, with something kept
    // from an earlier opt-in or a store that can't be read), or for unlock
    // custody on a host with a pinned list (#234), its local
    // link answers the Station's challenge that Astation's proxy forwards
    // (design I.5.8). The broker sets it again at every pass, from the
    // list as it opened (`HostBridge::custody_list`): only this first
    // connect reads the pin file alone, and a list that then doesn't open
    // (or an unpairing's leftover) answers no proof anyway (its route
    // state is off). Set, the host is paired and connects only through the
    // relay (the owner's decision of 2026-12-20), this first connect too.
    let pinned = profile
        .as_ref()
        .is_some_and(|p| crate::session_protocol::membership::peek_pin(&p.paths.pairing).is_some());
    app.local_route_proof = crate::app::local_route_proof_for(app.host_features, pinned);
    app.spawn_astation_connect();
    let options = server::Options {
        idle: idle_timeout(),
        uid,
        launcher: broker::Launcher::Process(paths),
        profile,
        clock: host_bridge::Clock::default(),
        ops: ops::OpEnv::for_user(),
    };
    let served = server::serve(app, listener, options, shutdown).await;
    // A clean exit takes its pid out of the lock and removes its socket.
    daemon::clear_held_pids();
    daemon::remove_socket(&files);
    eprintln!("atem runtime (pid {}) exiting", std::process::id());
    served
}
