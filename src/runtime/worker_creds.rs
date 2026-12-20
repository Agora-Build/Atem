//! The `credentials` launch mode in the worker (designs/agent-auth.md §2;
//! e2e-encryption.md "The `credentials` launch mode", "While the session
//! runs"): the session's key proxy ([`super::key_proxy`]) and the
//! [`KeySource`] it asks on every request, holding the account's Anthropic
//! credential in this process's memory only.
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
//! - `cred_unavailable` (and a refresh nobody answers, no broker at all
//!   included) keeps the last credential for at most 10 minutes after the
//!   refresh that last resolved it, then drops it;
//! - an unasked `credential_refused` (`atem cred lock`) drops it at once,
//!   and every refresh asked before it is ignored when it comes back (a
//!   resolve that finished just after the lock never brings the key back).
//!
//! Nothing here logs; the credential appears in no `Debug` output and is
//! wiped when dropped (its copies in hyper's and reqwest's buffers are the
//! key proxy's residuals).
use super::key_proxy::{KeyHeader, KeySource, ProxyRefusal, UpstreamKey};
use super::worker_protocol::{CredentialKind, WireCredential};
use atem_client::session::agent_options::Refusal;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long `cred_unavailable` (or no broker) keeps the last credential
/// after the refresh that last resolved it.
pub const KEEP_UNAVAILABLE: Duration = Duration::from_secs(10 * 60);
/// How often the credential is resolved again.
pub const REFRESH_EVERY: Duration = Duration::from_secs(60);
/// The least time between two refreshes asked because a request found no
/// credential.
pub const WANTED_GAP: Duration = Duration::from_secs(10);
/// A refresh the broker hasn't answered in this long counts as
/// `cred_unavailable`.
pub const ANSWER_WAIT: Duration = Duration::from_secs(30);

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
    /// When a refresh (or the launch) last resolved the credential.
    resolved_at: Instant,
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
            CredentialKind::AuthToken => KeyHeader::Bearer(value),
        },
    }
}

/// Whether `key` is `credential` already (its kind, upstream and value, the
/// value compared in constant time).
fn same(key: &UpstreamKey, credential: &WireCredential) -> bool {
    let value = match (&key.header, credential.kind) {
        (KeyHeader::XApiKey(v), CredentialKind::ApiKey)
        | (KeyHeader::Bearer(v), CredentialKind::AuthToken) => v,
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
    pub fn new(first: WireCredential) -> Arc<Self> {
        Self::keeping(first, KEEP_UNAVAILABLE)
    }

    /// [`CredSource::new`] keeping a credential `keep` past its last
    /// resolution while refreshes can't resolve it (tests).
    pub fn keeping(first: WireCredential, keep: Duration) -> Arc<Self> {
        Arc::new(Self {
            held: Mutex::new(Held {
                key: Some(Arc::new(upstream_key(first))),
                refusal: ProxyRefusal::Unavailable,
                resolved_at: Instant::now(),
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
        held.resolved_at = Instant::now();
        if held.key.as_ref().is_some_and(|k| same(k, &credential)) {
            return;
        }
        held.key = Some(Arc::new(upstream_key(credential)));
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

    /// Drops a credential no refresh resolved for `keep`.
    pub fn expire(&self) {
        let mut held = self.held();
        if held.key.is_some() && held.resolved_at.elapsed() >= self.keep {
            held.key = None;
            held.refusal = ProxyRefusal::Unavailable;
        }
    }

    /// Whether a credential is held now.
    #[cfg_attr(not(test), allow(dead_code))]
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

/// When the worker asks the broker for the credential again.
pub struct Refreshes {
    pub source: Arc<CredSource>,
    every: Duration,
    next_seq: u64,
    /// The refresh asked and not answered yet, and when.
    asked: Option<(u64, Instant)>,
    /// Answers to refreshes up to this one are ignored (an unasked drop
    /// came after them).
    ignore_through: u64,
    last_asked: Instant,
}

impl Refreshes {
    pub fn new(source: Arc<CredSource>, every: Duration) -> Self {
        Self {
            source,
            every,
            next_seq: 0,
            asked: None,
            ignore_through: 0,
            last_asked: Instant::now(),
        }
    }

    /// The refresh to ask now, if one is due (`connected`: a broker can be
    /// asked). An answer that never came counts as `cred_unavailable`.
    pub fn due(&mut self, connected: bool) -> Option<u64> {
        self.source.expire();
        if let Some((_, at)) = self.asked
            && at.elapsed() >= ANSWER_WAIT
        {
            self.asked = None;
            self.source.refused(Refusal::CredUnavailable);
        }
        if self.asked.is_some() || !connected {
            return None;
        }
        let since = self.last_asked.elapsed();
        let (now, wanted) = self.source.asked();
        if !(now || since >= self.every || (wanted && since >= WANTED_GAP)) {
            return None;
        }
        self.next_seq += 1;
        self.asked = Some((self.next_seq, Instant::now()));
        self.last_asked = Instant::now();
        self.source.clear_asked();
        Some(self.next_seq)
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

    pub fn credential(&mut self, seq: u64, credential: WireCredential) {
        if self.answers(seq) {
            self.source.resolved(credential);
        }
    }

    /// `seq`'s refusal; unasked (no `seq`), the credential goes at once and
    /// every refresh asked so far is ignored when it comes back.
    pub fn refused(&mut self, seq: Option<u64>, refusal: Refusal) {
        match seq {
            Some(seq) => {
                if self.answers(seq) {
                    self.source.refused(refusal);
                }
            }
            None => {
                self.ignore_through = self.next_seq;
                self.asked = None;
                self.source.drop_now(refusal);
            }
        }
    }
}

/// The agent's environment for a `credentials` session: `vars` without
/// Claude Code's provider key names (the runtime removed them already),
/// with the proxy's base URL and session token, and `127.0.0.1` and
/// `localhost` added to `NO_PROXY` and `no_proxy` (de-duplicated, never
/// replacing what they hold), so no HTTP proxy of the host sits between the
/// agent and its key proxy.
pub fn agent_env(
    mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    proxy: [(&'static str, String); 2],
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    use std::ffi::OsString;
    vars.retain(|(name, _)| {
        !super::agent_auth::CLAUDE_KEY_NAMES
            .iter()
            .any(|key| name == key)
    });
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
    for (name, value) in proxy {
        vars.push((OsString::from(name), OsString::from(value)));
    }
    vars
}

/// The key proxy's limits for this worker: the defaults, and in debug
/// builds an `http://` loopback upstream allowed when the first
/// credential names one (only the debug hook `ATEM_TEST_CRED_UPSTREAM`
/// gives one: a credential's own base URL is `https://` by #237's rule).
pub fn proxy_limits(first: &WireCredential) -> super::key_proxy::ProxyLimits {
    let limits = super::key_proxy::ProxyLimits::default();
    #[cfg(any(test, debug_assertions))]
    let limits = super::key_proxy::ProxyLimits {
        allow_http_loopback: first.upstream.starts_with("http://127.0.0.1:"),
        ..limits
    };
    #[cfg(not(any(test, debug_assertions)))]
    let _ = first;
    limits
}

/// No core dumps and no ptrace by the same user (Linux): the worker of a
/// `credentials` session holds the credential (as the cred agent does its
/// keys). The agent's own process is dumpable again after its `exec`.
pub fn harden() {
    #[cfg(target_os = "linux")]
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong) } != 0 {
        eprintln!(
            "atem worker: PR_SET_DUMPABLE failed ({})",
            std::io::Error::last_os_error()
        );
    }
}

#[cfg(test)]
#[path = "worker_creds_tests.rs"]
mod tests;
