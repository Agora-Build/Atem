//! The `credentials` launch mode on the runtime's side
//! (designs/agent-auth.md §2; e2e-encryption.md "The `credentials` launch
//! mode"): the account's provider credential a launch resolves before its
//! spawn (`RemoteLaunch::prepare`, off the async threads; Claude Code's
//! Anthropic credential, Codex's OpenAI key), handed to its
//! worker in `start` and nowhere else; the refreshes the worker asks for
//! (`credential_refresh`), resolved off the async threads with the rows
//! kept since the last one ([`crate::creds::read::KeptRows`]) and answered
//! on its socket; and `atem cred lock`'s drop, sent to every worker that
//! holds one.
//!
//! The credential lives only in memory: the resolve, the line to the
//! worker (wiped once written), and the worker's key proxy. Nothing here
//! logs it; a refusal's words name scopes and names, never a value.
use super::broker::BrokerSession;
use super::protocol::LaunchEnv;
use super::worker_protocol::{CredentialKind, WireCredential};
use crate::creds::read::{KeptRows, KeyFamily, KeyKind, LaunchRefusal, Server};
use crate::runtime::session_group::Place;
use crate::session::{Provider, SessionId};
use atem_client::session::agent_options::Refusal;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// Why no credential resolved: the launch's refusal code (`no_key` or a
/// `cred_*` one) and words naming the scope and name (never a value).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredRefused {
    pub refusal: Refusal,
    pub text: String,
    /// A refresh drops the session's credential at once, whatever the
    /// code: the session may no longer hold one (the host is no longer
    /// paired, verified or with its device list pinned and serving).
    pub drop: bool,
}

impl CredRefused {
    pub fn new(refusal: Refusal, text: impl Into<String>) -> Self {
        Self {
            refusal,
            text: text.into(),
            drop: false,
        }
    }

    /// The failed launch's `detail` (`host_launch_query`): its code, the
    /// read's own detail word when it has one, and its words, plain and
    /// within host work's 1,024 bytes.
    pub fn detail(&self) -> String {
        let text = format!(
            "the account's credential wasn't resolved ({}): {}",
            self.refusal.as_str(),
            self.text
        );
        crate::creds::station::plain(&text, 1000)
    }

    /// Why a credential an environment names didn't resolve.
    pub fn named(failure: crate::creds::read::Failure) -> Self {
        let refusal = Refusal::parse(failure.launch_code());
        Self::new(refusal.unwrap_or(Refusal::CredUnavailable), failure.detail)
    }
}

impl From<LaunchRefusal> for CredRefused {
    fn from(r: LaunchRefusal) -> Self {
        let refusal = Refusal::parse(r.code).unwrap_or(Refusal::CredUnavailable);
        let text = match r.detail {
            Some(detail) => format!("{detail}: {}", r.text),
            None => r.text,
        };
        Self {
            refusal,
            text,
            drop: false,
        }
    }
}

/// Resolves a `credentials` session's credential (blocking: call it off the
/// async threads).
pub trait CredResolver: Send + Sync + 'static {
    /// The credential for a launch, or a session, of `provider`'s agent
    /// (Claude Code's Anthropic credential, Codex's OpenAI key), looked up
    /// from `place` (its session, repo and group), reading again only the
    /// rows whose manifest entry changed since `kept` kept them.
    fn resolve(
        &self,
        provider: Provider,
        place: &Place,
        kept: &mut KeptRows,
    ) -> Result<WireCredential, CredRefused>;

    /// The values of the credentials a launch's environment names
    /// ([`named_in`]), by variable, looked up from `place`.
    fn values(
        &self,
        place: &Place,
        named: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, Zeroizing<String>>, CredRefused>;

    /// The account's MCP servers that are for `place`, each with its members
    /// or why it can't be had (`creds::cmd::servers_at`).
    fn servers(&self, _place: &Result<Place, String>) -> Vec<Server> {
        Vec::new()
    }
}

/// The credentials a launch's environment names (`VAR=credential:REF`,
/// designs/agent-auth.md §1), by variable.
pub fn named_in(env: &LaunchEnv) -> BTreeMap<String, String> {
    let named = |(name, value): &(String, String)| {
        let word = crate::creds::agora::reference(value.trim())?;
        Some((name.clone(), word.to_string()))
    };
    env.0.iter().filter_map(named).collect()
}

/// Whose key a session of `provider` resolves.
pub fn family_of(provider: Provider) -> KeyFamily {
    match provider {
        Provider::Claude => KeyFamily::Anthropic,
        Provider::Codex => KeyFamily::OpenAi,
    }
}

/// How a resolved key of `kind` travels to the worker.
pub fn wire_kind(kind: KeyKind) -> CredentialKind {
    match kind {
        KeyKind::ApiKey => CredentialKind::ApiKey,
        KeyKind::AuthToken => CredentialKind::AuthToken,
        KeyKind::OpenAiApiKey => CredentialKind::OpenaiApiKey,
    }
}

pub type Resolver = Arc<dyn CredResolver>;

/// The refusal of a session whose place can't be told (`why`): never the
/// scopes that are known alone, which could give another key than its own.
pub fn no_place(why: &str) -> CredRefused {
    CredRefused::new(Refusal::CredUnavailable, why)
}

/// The host's own resolver: `creds::cmd::refresh_key_at` on this
/// user's profile (the selected Station over HTTP, one `HttpStation` kept
/// across refreshes; the running cred agent, never an unlock). Step 1 of
/// "Reading" (a pairing, this device verified, the pinned device list
/// serving) failing refuses `cred_unavailable` with `drop`: a session's
/// credential goes at once once the host is unpaired. In debug builds
/// `ATEM_TEST_CRED_UPSTREAM` sends a resolved credential to a loopback fake
/// with a dummy in place of its value (`atem-test-<SHA-256 of it>`: the
/// test can tell it came from the real one, never sent in clear).
#[derive(Default)]
#[cfg_attr(test, allow(dead_code))]
pub struct HostResolver {
    stations: crate::creds::cmd::StationCache,
}

impl CredResolver for HostResolver {
    fn resolve(
        &self,
        provider: Provider,
        place: &Place,
        kept: &mut KeptRows,
    ) -> Result<WireCredential, CredRefused> {
        let (src, local) = this_host()?;
        let resolved = crate::creds::cmd::refresh_key_at(
            &src,
            &local,
            family_of(provider),
            place,
            kept,
            &self.stations,
        )?;
        #[allow(unused_mut)]
        let (mut upstream, mut value) = (resolved.upstream, resolved.credential);
        #[cfg(debug_assertions)]
        to_test_upstream(&mut upstream, &mut value);
        Ok(WireCredential {
            kind: wire_kind(resolved.kind),
            upstream,
            value,
        })
    }

    fn values(
        &self,
        place: &Place,
        named: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, Zeroizing<String>>, CredRefused> {
        let (src, local) = this_host()?;
        crate::creds::cmd::values_at(&src, &local, place, named).map_err(CredRefused::named)
    }

    fn servers(&self, place: &Result<Place, String>) -> Vec<Server> {
        // Not paired: the account has none here.
        let Ok((src, local)) = this_host() else {
            return Vec::new();
        };
        #[allow(unused_mut)]
        let mut servers = crate::creds::cmd::servers_at(src, local, place);
        #[cfg(debug_assertions)]
        for members in servers.iter_mut().flat_map(|s| s.members.as_mut()) {
            test_server(members);
        }
        servers
    }
}

/// This user's profile and step 1 of "Reading".
#[cfg_attr(test, allow(dead_code))]
fn this_host() -> Result<(crate::profile::Sources, crate::creds::cmd::Local), CredRefused> {
    let src = crate::profile::Sources::current().map_err(|e| {
        CredRefused::new(
            Refusal::CredUnavailable,
            format!("the atem config can't be read: {e:#}"),
        )
    })?;
    let local = crate::creds::cmd::local(&src).map_err(|failure| CredRefused {
        drop: true,
        ..CredRefused::from(LaunchRefusal::from(failure))
    })?;
    Ok((src, local))
}

/// Sends `key` to the debug builds' fake upstream, when one is set
/// (`ATEM_TEST_CRED_UPSTREAM`), as its [`test_dummy`].
#[cfg(debug_assertions)]
pub fn to_test_upstream(upstream: &mut String, key: &mut zeroize::Zeroizing<String>) {
    if let Some(fake) = super::test_hooks::cred_upstream() {
        *upstream = fake;
        *key = test_dummy(key);
    }
}

/// [`to_test_upstream`] for an MCP server that needs a secret: its path
/// stays, and each header's value and the query are their [`test_dummy`]s.
#[cfg(debug_assertions)]
fn test_server(members: &mut crate::memory::cred_keys::ServerMembers) {
    let Some(fake) = super::test_hooks::cred_upstream() else {
        return;
    };
    if let Some(query) = members.secret.get_mut("query") {
        *query = test_dummy(query);
    }
    let headers: BTreeMap<String, String> = (members.headers().iter())
        .map(|(name, value)| (name.clone(), test_dummy(value).to_string()))
        .collect();
    if let Some(sent) = members.secret.get_mut("headers") {
        *sent = serde_json::to_string(&headers).unwrap_or_default().into();
    }
    if !members.secret.is_empty()
        && let Some(url) = members.public.get_mut("url")
        && let Ok(real) = reqwest::Url::parse(url)
    {
        *url = format!("{fake}{}", real.path());
    }
}

/// The value a debug build's fake upstream gets in place of `value`
/// (`ATEM_TEST_CRED_UPSTREAM`): `atem-test-` and its SHA-256 in hex.
#[cfg(any(test, debug_assertions))]
pub fn test_dummy(value: &str) -> zeroize::Zeroizing<String> {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(value.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    zeroize::Zeroizing::new(format!("atem-test-{hex}"))
}

/// The resolver a runtime runs with: the host's own; tests' answer
/// `cred_unavailable` unless a test sets one.
pub fn host_resolver() -> Resolver {
    #[cfg(not(test))]
    {
        Arc::new(HostResolver::default())
    }
    #[cfg(test)]
    {
        Arc::new(Unresolved)
    }
}

/// Tests: refuses every resolution `cred_unavailable`.
#[cfg(test)]
pub struct Unresolved;

#[cfg(test)]
impl CredResolver for Unresolved {
    fn resolve(
        &self,
        _: Provider,
        _: &Place,
        _: &mut KeptRows,
    ) -> Result<WireCredential, CredRefused> {
        Err(CredRefused::new(
            Refusal::CredUnavailable,
            "no resolver in this test",
        ))
    }

    fn values(
        &self,
        place: &Place,
        _: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, Zeroizing<String>>, CredRefused> {
        self.resolve(Provider::Codex, place, &mut KeptRows::default())
            .map(|_| BTreeMap::new())
    }
}

/// A `credentials` session as the broker knows it: its agent's provider
/// (whose key it holds), the rows its credential was read from, the
/// refreshes its worker asked for and not answered yet, and whether one is
/// being resolved. Where it looks up is judged at each refresh
/// (`HostBridge::credential_place`).
pub struct CredSession {
    pub provider: Provider,
    /// The profile it was launched with: each refresh checks it still
    /// lists `credentials`.
    pub profile: Option<String>,
    kept: Arc<Mutex<KeptRows>>,
    asked: Vec<u64>,
    busy: Arc<std::sync::atomic::AtomicBool>,
}

impl CredSession {
    pub fn new(provider: Provider, profile: Option<String>) -> Self {
        Self::with_rows(provider, profile, KeptRows::default())
    }

    /// A launch's session, its refreshes starting from the rows its first
    /// credential was read from.
    pub fn with_rows(provider: Provider, profile: Option<String>, rows: KeptRows) -> Self {
        Self {
            provider,
            profile,
            kept: Arc::new(Mutex::new(rows)),
            asked: Vec::new(),
            busy: Arc::default(),
        }
    }

    /// A refresh is asked and not answered yet.
    pub fn wants(&self) -> bool {
        !self.asked.is_empty()
    }

    /// The worker asked for refresh `seq`.
    pub fn ask(&mut self, seq: u64) {
        // Only the newest matters: the worker awaits one at a time.
        self.asked.clear();
        self.asked.push(seq);
    }
}

/// Where a session's key is looked up from now, or why that can't be told
/// yet; none for a session no longer allowed a key.
pub type PlaceOf<'a> = dyn Fn(&SessionId, &CredSession) -> Option<Result<Place, String>> + 'a;

/// Each `credentials` session's refresh its worker asked for, resolved by
/// `resolver` from its `place` now on a blocking thread and answered on the
/// worker's socket (`credential` or `credential_refused`, the same `seq`);
/// one at a time per session. A session with no `place` (its profile no
/// longer lists `credentials`, no device list is pinned) is answered
/// `cred_unavailable` with `drop` at once, nothing read: its credential
/// goes; one whose place can't be told yet is answered `cred_unavailable`.
/// (The launcher's own later loss of authority isn't checked: the
/// design's refresh re-checks the account's Credentials and the cred
/// agent, not who launched.) Called on every pass.
pub fn refresh_pass(
    sessions: &mut BTreeMap<SessionId, BrokerSession>,
    resolver: &Resolver,
    place: &PlaceOf<'_>,
) {
    use std::sync::atomic::Ordering;
    for (sid, session) in sessions.iter_mut() {
        let Some(sender) = session.worker_sender() else {
            continue;
        };
        let Some(cred) = session.cred.as_mut() else {
            continue;
        };
        if cred.asked.is_empty() || cred.busy.swap(true, Ordering::SeqCst) {
            continue;
        }
        let Some(seq) = cred.asked.pop() else {
            cred.busy.store(false, Ordering::SeqCst);
            continue;
        };
        let place = match place(sid, cred) {
            Some(Ok(place)) => place,
            untold => {
                sender.send(&super::worker_protocol::BrokerMsg::CredentialRefused {
                    seq: Some(seq),
                    refusal: Refusal::CredUnavailable,
                    drop: untold.is_none(),
                });
                cred.busy.store(false, Ordering::SeqCst);
                continue;
            }
        };
        let (resolver, provider, kept, busy) = (
            resolver.clone(),
            cred.provider,
            cred.kept.clone(),
            cred.busy.clone(),
        );
        tokio::task::spawn_blocking(move || {
            let answer = {
                let mut kept = kept.lock().unwrap_or_else(|e| e.into_inner());
                resolver.resolve(provider, &place, &mut kept)
            };
            let message = match answer {
                Ok(credential) => super::worker_protocol::BrokerMsg::Credential { seq, credential },
                Err(refused) => super::worker_protocol::BrokerMsg::CredentialRefused {
                    seq: Some(seq),
                    refusal: refused.refusal,
                    drop: refused.drop,
                },
            };
            sender.send(&message);
            busy.store(false, Ordering::SeqCst);
        });
    }
}

/// Every worker holding a credential drops it at once
/// (`credential_refused`, unasked, with `refusal`), until a refresh resolves
/// one again. The keys were locked (`cred_locked`: a refresh finds the cred
/// agent locked until an unlock), or this host left a group
/// (`cred_unavailable`: a refresh looks up again from where the session is
/// then). How many were told.
pub fn drop_all(sessions: &mut BTreeMap<SessionId, BrokerSession>, refusal: Refusal) -> usize {
    let mut told = 0;
    for session in sessions.values_mut() {
        if session.cred.is_none() {
            continue;
        }
        if let Some(sender) = session.worker_sender() {
            sender.send(&super::worker_protocol::BrokerMsg::CredentialRefused {
                seq: None,
                refusal,
                drop: true,
            });
            told += 1;
        }
    }
    told
}

/// What [`drop_all`] did, for runtime.log.
pub fn dropped(told: usize) -> String {
    format!("the keys were locked: {told} credentials session(s) dropped their credential")
}

/// `atem cred lock`, its keys wiped: tells a running runtime (never
/// starting one) to have every `credentials` session drop its credential,
/// waiting up to 5 s for its answer. Without a runtime, or with its
/// message lost, each worker's next refresh drops it (the cred agent is
/// locked), and none keeps one past 10 minutes without a refresh.
pub async fn tell_runtime_locked() {
    let locator = super::client::Locator::default_paths();
    let Ok(Some(mut client)) = super::client::RuntimeClient::existing_at(&locator, true).await
    else {
        return;
    };
    if client
        .send(&super::protocol::ClientMsg::CredLock)
        .await
        .is_err()
    {
        return;
    }
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Ok(Some(message)) = client.recv().await {
            match message {
                super::protocol::RuntimeMsg::Notice { ref text }
                    if text == super::server::CREDENTIALS_DROPPED =>
                {
                    break;
                }
                _ => {}
            }
        }
    })
    .await;
}

#[cfg(test)]
#[path = "cred_launch_tests.rs"]
mod tests;
