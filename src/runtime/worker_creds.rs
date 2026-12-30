//! The `credentials` launch mode in the worker (designs/agent-auth.md §2;
//! e2e-encryption.md "The `credentials` launch mode", "While the session
//! runs"): the session's key proxy ([`super::key_proxy`]) and the
//! [`KeySource`] it asks on every request, holding the account's provider
//! credential (Claude Code's Anthropic one, Codex's OpenAI key) in this
//! process's memory only.
//!
//! The first credential comes in the broker's `start`; after that the
//! worker asks the broker for it again (`credential_refresh`) about every
//! 60 s, right after an upstream 401 (the proxy invalidates at most once in
//! 10 s), and, while it holds none, at most every 10 s as requests come.
//! The broker resolves it off its async threads and answers `credential`
//! or `credential_refused`:
//! - `cred_locked`, `cred_no_grant`, `no_key` or `cred_integrity` drop the
//!   credential at once; the proxy answers the agent's requests with an
//!   error naming the code until a refresh resolves one again;
//! - `cred_unavailable` keeps the last credential for at most 10 minutes
//!   after the refresh that last resolved it, then drops it; one marked
//!   `drop` (the session may no longer hold a key: its profile, hosting or
//!   the pairing changed) drops it at once;
//! - an unasked `credential_refused` (`atem cred lock`) drops it at once,
//!   and every refresh asked before it is ignored when it comes back (a
//!   resolve that finished just after the lock never brings the key back).
//!
//! When the broker can't be asked (no runtime, a runtime restarting) or
//! leaves a refresh unanswered for 30 s, the worker asks the host's cred
//! agent itself ([`AgentState`]): locked or not running drops the
//! credential at once (`cred_locked`), so `atem cred lock` stops the proxy
//! within one refresh with no runtime at all; only an unlocked agent (or
//! one that doesn't answer) keeps it, within the 10 minutes.
//!
//! The windows run on the boot-time counter (`host_clock::os::boot_ns`),
//! which counts a suspend, as the delegated clock does. Nothing here logs a
//! value; the credential appears in no `Debug` output and is wiped when
//! dropped (its copies in hyper's and reqwest's buffers are the key
//! proxy's residuals).
use super::key_proxy::{KeyHeader, KeySource, ProxyRefusal, UpstreamKey};
use super::worker_protocol::{CredentialKind, WireCredential};
use atem_client::session::agent_options::Refusal;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How long `cred_unavailable` (or no broker) keeps the last credential
/// after the refresh that last resolved it.
pub const KEEP_UNAVAILABLE: Duration = Duration::from_secs(10 * 60);
/// How often the credential is resolved again.
pub const REFRESH_EVERY: Duration = Duration::from_secs(60);
/// The least time between two refreshes asked because a request found no
/// credential.
pub const WANTED_GAP: Duration = Duration::from_secs(10);
/// A refresh the broker hasn't answered in this long has the worker ask
/// the cred agent itself.
pub const ANSWER_WAIT: Duration = Duration::from_secs(30);

/// The boot-time counter in ns: it counts a suspend. In tests, this
/// thread's moves ([`advance_clock`]) added.
fn now_ns() -> u64 {
    let ns = super::host_clock::os::boot_ns();
    #[cfg(test)]
    let ns = ns + CLOCK_AHEAD_NS.with(std::cell::Cell::get);
    ns
}

#[cfg(test)]
thread_local! {
    /// Tests: how far [`now_ns`] runs ahead of the counter on this thread.
    /// Never reset: a later test on the same thread (the harness may reuse
    /// one, `--test-threads=1`) starts ahead by what earlier ones moved.
    /// Harmless, as the offset only grows and every time a test compares
    /// comes from `now_ns` on its own thread: no test may rely on an
    /// absolute value.
    static CLOCK_AHEAD_NS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Tests: moves this thread's [`now_ns`] on by `by`, so a window's edge is
/// crossed exactly, never by a sleep a loaded machine overshoots.
#[cfg(test)]
pub(crate) fn advance_clock(by: Duration) {
    CLOCK_AHEAD_NS.with(|ahead| ahead.set(ahead.get() + by.as_nanos() as u64));
}

/// The time since `at_ns` on [`now_ns`]'s counter.
fn since(at_ns: u64) -> Duration {
    Duration::from_nanos(now_ns().saturating_sub(at_ns))
}

/// A `credentials` session's windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredTimes {
    /// How often the credential is resolved again.
    pub every: Duration,
    /// How long a refresh may go unanswered before the cred agent is asked.
    pub answer_wait: Duration,
    /// How long a credential is kept past its last resolve while no
    /// refresh can resolve it.
    pub keep: Duration,
}

impl Default for CredTimes {
    fn default() -> Self {
        Self {
            every: REFRESH_EVERY,
            answer_wait: ANSWER_WAIT,
            keep: KEEP_UNAVAILABLE,
        }
    }
}

/// What the host's cred agent says, asked by the worker itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentState {
    /// Running, and its keys open for this session: whatever kept the
    /// refresh unanswered is the runtime's or the Station's.
    Unlocked,
    /// Locked, or not running (`atem cred lock` stops it).
    Locked,
    /// Running, but its answer didn't come.
    Unknown,
}

/// How the worker asks the cred agent (blocking; run off the async
/// threads).
pub type AgentProbe = Arc<dyn Fn() -> AgentState + Send + Sync>;

/// This user's cred agent, as `atem cred get` in session `sid` finds it,
/// never starting one and never asking one of another build to stop.
#[cfg_attr(test, allow(dead_code))]
pub fn host_agent_state(sid: &str) -> AgentState {
    use crate::memory::cred_agent::CredAgentApi;
    let client = crate::memory::agent_socket::CredAgentClient::existing();
    if !client.answers() {
        return AgentState::Locked;
    }
    match client.status() {
        Ok(status) if status.serves(Some(sid)) => AgentState::Unlocked,
        Ok(_) => AgentState::Locked,
        // Gone meanwhile: not running.
        Err(_) if !client.answers() => AgentState::Locked,
        Err(_) => AgentState::Unknown,
    }
}

/// What a worker runs its credential with.
#[derive(Clone)]
pub struct WorkerCreds {
    pub times: CredTimes,
    pub agent: AgentProbe,
}

impl WorkerCreds {
    /// The real worker's of session `sid`: the default windows (in debug builds
    /// `ATEM_TEST_CRED_REFRESH_MS` shortens the refresh and the answer
    /// wait, for the binary tests), this user's cred agent.
    #[cfg_attr(test, allow(dead_code))]
    pub fn host(sid: String) -> Self {
        #[allow(unused_mut)]
        let mut times = CredTimes::default();
        #[cfg(debug_assertions)]
        if let Some(ms) = std::env::var("ATEM_TEST_CRED_REFRESH_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|ms| *ms > 0)
        {
            times.every = Duration::from_millis(ms);
            times.answer_wait = Duration::from_millis(ms);
        }
        Self {
            times,
            agent: Arc::new(move || host_agent_state(&sid)),
        }
    }

    /// Tests: `times`, and a cred agent whose state is `file`'s content
    /// (`locked`, `unlocked`; anything else, or no file, `Unknown`).
    #[cfg(test)]
    pub fn from_file(times: CredTimes, file: Option<std::path::PathBuf>) -> Self {
        Self {
            times,
            agent: Arc::new(move || {
                match file
                    .as_ref()
                    .and_then(|f| std::fs::read_to_string(f).ok())
                    .as_deref()
                    .map(str::trim)
                {
                    Some("locked") => AgentState::Locked,
                    Some("unlocked") => AgentState::Unlocked,
                    _ => AgentState::Unknown,
                }
            }),
        }
    }
}

/// The session's credential as the key proxy reads it.
pub struct CredSource {
    held: Mutex<Held>,
    /// An upstream 401 for the credential held: refresh now.
    refresh_now: AtomicBool,
    /// A request found no credential: refresh soon.
    wanted: AtomicBool,
    keep: Duration,
}

struct Held {
    key: Option<Arc<UpstreamKey>>,
    /// Why there is none (meaningless while `key` is held).
    refusal: ProxyRefusal,
    /// When a refresh (or the launch) last resolved the credential, on
    /// the boot-time counter.
    resolved_at: u64,
}

fn upstream_key(credential: WireCredential) -> UpstreamKey {
    let WireCredential {
        kind,
        upstream,
        value,
    } = credential;
    UpstreamKey {
        base_url: upstream,
        header: match kind {
            CredentialKind::ApiKey => KeyHeader::XApiKey(value),
            CredentialKind::AuthToken | CredentialKind::OpenaiApiKey => KeyHeader::Bearer(value),
        },
    }
}

/// Whether `key` is `credential` already (its kind, upstream and value, the
/// value compared in constant time).
fn same(key: &UpstreamKey, credential: &WireCredential) -> bool {
    let value = match (&key.header, credential.kind) {
        (KeyHeader::XApiKey(v), CredentialKind::ApiKey)
        | (KeyHeader::Bearer(v), CredentialKind::AuthToken | CredentialKind::OpenaiApiKey) => v,
        _ => return false,
    };
    key.base_url == credential.upstream
        && atem_client::encoding::ct_eq(value.as_bytes(), credential.value.as_bytes())
}

/// The key proxy's answer for a refusal (the module doc of `key_proxy`).
pub fn proxy_refusal(refusal: Refusal) -> ProxyRefusal {
    match refusal {
        Refusal::CredLocked => ProxyRefusal::Locked,
        Refusal::CredNoGrant => ProxyRefusal::NoGrant,
        Refusal::CredIntegrity => ProxyRefusal::Integrity,
        Refusal::NoKey => ProxyRefusal::NoKey,
        // `cred_unavailable`, and anything a refresh never says.
        _ => ProxyRefusal::Unavailable,
    }
}

impl CredSource {
    /// Holding the launch's `first` credential, resolved just now.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(first: WireCredential) -> Arc<Self> {
        Self::keeping(first, KEEP_UNAVAILABLE)
    }

    /// [`CredSource::new`] keeping a credential `keep` past its last
    /// resolution while refreshes can't resolve it (tests).
    pub fn keeping(first: WireCredential, keep: Duration) -> Arc<Self> {
        let key = Arc::new(upstream_key(first));
        lock_key(&key);
        Arc::new(Self {
            held: Mutex::new(Held {
                key: Some(key),
                refusal: ProxyRefusal::Unavailable,
                resolved_at: now_ns(),
            }),
            refresh_now: AtomicBool::new(false),
            wanted: AtomicBool::new(false),
            keep,
        })
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A refresh resolved `credential`: held from now (the same `Arc` when
    /// it is the one held, so the proxy keeps its pooled client).
    pub fn resolved(&self, credential: WireCredential) {
        let mut held = self.held();
        held.resolved_at = now_ns();
        if held.key.as_ref().is_some_and(|k| same(k, &credential)) {
            return;
        }
        let key = Arc::new(upstream_key(credential));
        lock_key(&key);
        held.key = Some(key);
    }

    /// A refresh refused: `cred_unavailable` keeps the credential within
    /// its window ([`CredSource::expire`]); any other refusal drops it at
    /// once.
    pub fn refused(&self, refusal: Refusal) {
        let mut held = self.held();
        held.refusal = proxy_refusal(refusal);
        if refusal != Refusal::CredUnavailable {
            held.key = None;
        }
    }

    /// Drops the credential now, whatever its window (`atem cred lock`).
    pub fn drop_now(&self, refusal: Refusal) {
        let mut held = self.held();
        held.refusal = proxy_refusal(refusal);
        held.key = None;
    }

    /// [`CredSource::drop_now`] unless a refresh resolved the credential
    /// at or after `from_ns` (a probe that started before it is stale);
    /// whether it dropped.
    pub fn drop_unless_resolved_since(&self, from_ns: u64, refusal: Refusal) -> bool {
        let mut held = self.held();
        if held.resolved_at >= from_ns {
            return false;
        }
        held.refusal = proxy_refusal(refusal);
        held.key = None;
        true
    }

    /// Drops a credential no refresh resolved for `keep`.
    pub fn expire(&self) {
        let mut held = self.held();
        if held.key.is_some() && since(held.resolved_at) >= self.keep {
            held.key = None;
            held.refusal = ProxyRefusal::Unavailable;
        }
    }

    /// Whether a credential is held now.
    pub fn holds(&self) -> bool {
        self.held().key.is_some()
    }

    /// Whether a refresh is due at once (an upstream 401), or soon (a
    /// request found none); the caller clears them when it asks.
    pub fn asked(&self) -> (bool, bool) {
        (
            self.refresh_now.load(Ordering::SeqCst),
            self.wanted.load(Ordering::SeqCst),
        )
    }

    /// A refresh was sent: the flags that asked for it are spent.
    pub fn clear_asked(&self) {
        self.refresh_now.store(false, Ordering::SeqCst);
        self.wanted.store(false, Ordering::SeqCst);
    }
}

impl KeySource for CredSource {
    fn current(&self) -> Result<Arc<UpstreamKey>, ProxyRefusal> {
        self.expire();
        let held = self.held();
        match &held.key {
            Some(key) => Ok(key.clone()),
            None => {
                self.wanted.store(true, Ordering::SeqCst);
                Err(held.refusal)
            }
        }
    }

    fn invalidate(&self, key: &Arc<UpstreamKey>) {
        let held = self.held();
        if held.key.as_ref().is_some_and(|k| Arc::ptr_eq(k, key)) {
            self.refresh_now.store(true, Ordering::SeqCst);
        }
    }
}

/// What the worker does about its credential now ([`Refreshes::due`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Due {
    /// Ask the broker (`credential_refresh` with this `seq`).
    Ask(u64),
    /// Ask the cred agent itself (no broker to ask, or its answer never
    /// came); [`Refreshes::probed`] takes the answer.
    Probe,
    Nothing,
}

/// When the worker asks the broker, or the cred agent, for the credential
/// again.
pub struct Refreshes {
    pub source: Arc<CredSource>,
    times: CredTimes,
    next_seq: u64,
    /// The refresh asked and not answered yet, and when (boot-time ns).
    asked: Option<(u64, u64)>,
    /// Answers to refreshes up to this one are ignored (an unasked drop
    /// came after them).
    ignore_through: u64,
    last_asked: u64,
    /// A probe of the cred agent under way, since (boot-time ns).
    probing: Option<u64>,
    /// A `cred_unavailable` answer came: the cred agent is asked next (a
    /// locked one may lie behind a Station or setup failure).
    probe_wanted: bool,
    /// The agent's provider: a refreshed credential of another provider's
    /// kind is dropped, never held ([`Refreshes::for_provider`]).
    provider: Option<crate::session::Provider>,
}

impl Refreshes {
    pub fn new(source: Arc<CredSource>, times: CredTimes) -> Self {
        Self {
            source,
            times,
            next_seq: 0,
            asked: None,
            ignore_through: 0,
            last_asked: now_ns(),
            probing: None,
            probe_wanted: false,
            provider: None,
        }
    }

    /// Refreshes for an agent of `provider`: a refreshed credential has to
    /// be of a kind it takes (`CredentialKind::for_provider`), as its first
    /// one had to be (a broker of an older build adopting this worker could
    /// send another).
    pub fn for_provider(mut self, provider: crate::session::Provider) -> Self {
        self.provider = Some(provider);
        self
    }

    /// What to do now (`connected`: a broker can be asked): ask the broker
    /// when a refresh is due, or, with no broker or an answer that didn't
    /// come within `answer_wait`, ask the cred agent; one at a time.
    pub fn due(&mut self, connected: bool) -> Due {
        self.source.expire();
        if self.probing.is_some() {
            return Due::Nothing;
        }
        if let Some((_, at)) = self.asked
            && since(at) >= self.times.answer_wait
        {
            self.asked = None;
            self.probing = Some(now_ns());
            return Due::Probe;
        }
        if self.asked.is_some() {
            return Due::Nothing;
        }
        if std::mem::take(&mut self.probe_wanted) {
            self.probing = Some(now_ns());
            return Due::Probe;
        }
        let elapsed = since(self.last_asked);
        let (now, wanted) = self.source.asked();
        if !(now || elapsed >= self.times.every || (wanted && elapsed >= WANTED_GAP)) {
            return Due::Nothing;
        }
        self.last_asked = now_ns();
        self.source.clear_asked();
        if !connected {
            self.probing = Some(now_ns());
            return Due::Probe;
        }
        self.next_seq += 1;
        self.asked = Some((self.next_seq, now_ns()));
        Due::Ask(self.next_seq)
    }

    /// The cred agent's answer to the probe [`Refreshes::due`] asked for:
    /// locked or not running drops the credential at once (`cred_locked`)
    /// unless a refresh resolved it since the probe began, and voids every
    /// earlier ask; unlocked or no answer keeps it within its window.
    /// Whether it dropped.
    pub fn probed(&mut self, state: AgentState) -> bool {
        let Some(from) = self.probing.take() else {
            return false;
        };
        match state {
            AgentState::Locked => {
                let dropped = self
                    .source
                    .drop_unless_resolved_since(from, Refusal::CredLocked);
                if dropped {
                    self.ignore_through = self.next_seq;
                    self.asked = None;
                }
                dropped
            }
            AgentState::Unlocked | AgentState::Unknown => {
                self.source.refused(Refusal::CredUnavailable);
                false
            }
        }
    }

    /// The broker that was asked went away: its answer never comes.
    pub fn disconnected(&mut self) {
        self.asked = None;
    }

    /// Whether `seq` answers a refresh still awaited (else the answer is
    /// dropped).
    fn answers(&mut self, seq: u64) -> bool {
        if seq <= self.ignore_through || self.asked.is_none_or(|(s, _)| s != seq) {
            return false;
        }
        self.asked = None;
        true
    }

    /// `seq`'s credential: held from now, or, when it isn't of a kind the
    /// agent's provider takes, the credential held dropped at once
    /// (`cred_unavailable`, as an answer marked `drop`). Whether it was
    /// dropped so.
    pub fn credential(&mut self, seq: u64, credential: WireCredential) -> bool {
        if !self.answers(seq) {
            return false;
        }
        if self
            .provider
            .is_some_and(|provider| !credential.kind.for_provider(provider))
        {
            self.source.drop_now(Refusal::CredUnavailable);
            return true;
        }
        self.source.resolved(credential);
        false
    }

    /// `seq`'s refusal (`drop`: at once, whatever the code); unasked (no
    /// `seq`), the credential goes at once and every refresh asked so far
    /// is ignored when it comes back. Whether the credential went.
    pub fn refused(&mut self, seq: Option<u64>, refusal: Refusal, drop: bool) -> bool {
        match seq {
            Some(seq) if self.answers(seq) => {
                if drop {
                    self.source.drop_now(refusal);
                } else {
                    self.source.refused(refusal);
                    // Kept within its window only while the cred agent is
                    // unlocked: ask it (the runtime may have failed before
                    // it asked).
                    self.probe_wanted = refusal == Refusal::CredUnavailable && self.source.holds();
                }
                !self.source.holds()
            }
            Some(_) => false,
            None => {
                self.ignore_through = self.next_seq;
                self.asked = None;
                self.source.drop_now(refusal);
                true
            }
        }
    }
}

/// The agent's environment for a `credentials` session of Claude Code:
/// `vars` without Claude Code's provider key names (the runtime removed
/// them already), with the proxy's base URL and session token, and
/// `127.0.0.1` and `localhost` added to `NO_PROXY` and `no_proxy`
/// (de-duplicated, never replacing what they hold), so no HTTP proxy of the
/// host sits between the agent and its key proxy.
pub fn agent_env(
    vars: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    proxy: [(&'static str, String); 2],
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    proxied_env(
        vars,
        &|name| super::agent_auth::CLAUDE_KEY_NAMES.contains(&name),
        &proxy,
    )
}

/// Codex's environment for a `credentials` session: `vars` without what
/// could carry a key, a login or another endpoint past the proxy
/// ([`super::agent_auth::codex_credentials_strips`]: `OPENAI_*`,
/// `CODEX_API_KEY`, `CODEX_ACCESS_TOKEN`, `CODEX_OSS_*`,
/// `CODEX_EXEC_SERVER_URL` and the rest; the runtime removed them
/// already), any earlier [`super::key_proxy::CODEX_TOKEN_ENV`] replaced by
/// the session token (its custom provider's `env_key`), and `127.0.0.1` and
/// `localhost` added to `NO_PROXY` and `no_proxy` as for Claude Code. Never
/// `CODEX_API_KEY` or `forced_login_method`: on a mismatch with the user's
/// stored login Codex deletes it.
pub fn codex_env(
    vars: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    token: (&'static str, String),
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    proxied_env(
        vars,
        &|name| {
            name == super::key_proxy::CODEX_TOKEN_ENV
                || super::agent_auth::codex_credentials_strips(name)
        },
        &[token],
    )
}

/// `vars` without the names `strip` says, `NO_PROXY` and `no_proxy`
/// naming the loopback, and `proxy`'s entries added.
fn proxied_env(
    mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    strip: &dyn Fn(&str) -> bool,
    proxy: &[(&'static str, String)],
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    use std::ffi::OsString;
    vars.retain(|(name, _)| !name.to_str().is_some_and(strip));
    let mut vars = to_loopback(vars);
    for (name, value) in proxy {
        vars.push((OsString::from(name), OsString::from(value)));
    }
    vars
}

/// `vars` with `127.0.0.1` and `localhost` in `NO_PROXY` and `no_proxy`
/// beside what they hold: no HTTP proxy of the host's sits before a key
/// proxy.
pub fn to_loopback(
    mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    use std::ffi::OsString;
    for name in ["NO_PROXY", "no_proxy"] {
        let existing = vars
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut entries: Vec<String> = existing
            .split(',')
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .map(str::to_owned)
            .collect();
        for host in ["127.0.0.1", "localhost"] {
            if !entries.iter().any(|e| e.eq_ignore_ascii_case(host)) {
                entries.push(host.to_owned());
            }
        }
        vars.retain(|(k, _)| k != name);
        vars.push((OsString::from(name), OsString::from(entries.join(","))));
    }
    vars
}

/// A key proxy's limits: the defaults for `api`, and in debug builds an
/// `http://` loopback `upstream` allowed (only the debug hook
/// `ATEM_TEST_CRED_UPSTREAM` gives one: a credential's own base URL is
/// `https://` by #237's rule).
pub fn proxy_limits(api: super::key_proxy::Api, upstream: &str) -> super::key_proxy::ProxyLimits {
    let limits = super::key_proxy::ProxyLimits::for_api(api);
    #[cfg(any(test, debug_assertions))]
    let limits = super::key_proxy::ProxyLimits {
        allow_http_loopback: upstream.starts_with("http://127.0.0.1:"),
        ..limits
    };
    #[cfg(not(any(test, debug_assertions)))]
    let _ = upstream;
    limits
}

/// No core dumps and no ptrace by the same user (Linux): the worker of a
/// `credentials` session holds the credential, and one with an MCP server's
/// proxy what that needs, as the cred agent does its keys and `atem cred run`
/// its command's. The agent's (or command's) own
/// process is dumpable again after its `exec`. Memory is locked only where
/// the key is held ([`lock_key`]), never the whole process: the worker runs
/// many threads, and `mlockall` with `MCL_FUTURE` would count every later
/// mapping (thread stacks, malloc arenas) against a finite
/// `RLIMIT_MEMLOCK` until one failed mid-session (#295 review). Elsewhere a
/// no-op.
pub fn harden() {
    #[cfg(target_os = "linux")]
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong) } != 0 {
        eprintln!(
            "atem: PR_SET_DUMPABLE failed ({})",
            std::io::Error::last_os_error()
        );
    }
}

/// Keeps `key`'s values out of swap, best effort: `mlock` on each one's buffer
/// (the pages it lies on). A failure (`RLIMIT_MEMLOCK`) is logged once and
/// changes nothing else. The pages stay locked once the key is dropped (a
/// `munlock` could unlock a page a newer key shares, as locks don't nest);
/// a key changes rarely, so few pages are ever locked.
pub fn lock_key(key: &UpstreamKey) {
    static LOGGED: AtomicBool = AtomicBool::new(false);
    for value in key.header.secrets() {
        if value.is_empty() {
            continue;
        }
        // SAFETY: the range is the value's own initialized buffer.
        if unsafe { libc::mlock(value.as_ptr().cast(), value.len()) } != 0
            && !LOGGED.swap(true, Ordering::SeqCst)
        {
            eprintln!(
                "atem: the credential's memory couldn't be locked ({}); it could reach swap",
                std::io::Error::last_os_error()
            );
        }
    }
}

#[cfg(test)]
#[path = "worker_creds_tests.rs"]
mod tests;
