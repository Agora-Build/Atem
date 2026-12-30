//! A key proxy on 127.0.0.1: one a session for the `credentials` sign-in
//! mode (designs/agent-auth.md §2; designs/e2e-encryption.md "The
//! `credentials` launch mode", Atem #237), one a connection for a
//! command of `atem cred run` ([`Api::Connection`], designs/credentials.md
//! "Connections on the host"; `creds::run`), and one an MCP server with a
//! secret for a session ([`Api::Mcp`], "MCP servers" there;
//! `runtime::mcp_servers`). For a session it speaks its
//! agent's provider's API ([`Api`]): Claude Code gets `ANTHROPIC_BASE_URL`
//! pointing here and a random session token as `ANTHROPIC_AUTH_TOKEN`
//! ([`agent_env`]); Codex gets a custom model provider whose `base_url` is
//! `http://127.0.0.1:<port>/v1` ([`codex_base_url`]) and whose `env_key`
//! variable, [`CODEX_TOKEN_ENV`], holds the token. The proxy checks the
//! token, puts the real key from a [`KeySource`] in its place and forwards
//! to the key's upstream, streaming both bodies. The key never enters the
//! agent, or the command.
//!
//! Answers the proxy gives itself: Anthropic's error shape,
//! `{"type":"error","error":{"type":…,"message":…}}`, or OpenAI's,
//! `{"error":{"message":…,"type":…,"code":…}}` (its `code` #237's code, or
//! the proxy's own word below; a connection's and an MCP server's proxy
//! too), the message naming
//! #237's code where there is one. Every 401, 403, 404, 405, 413 and 426
//! also carries `Connection: close`.
//!
//! | Cause | Status | `error.type` (OpenAI's `code`) |
//! |---|---|---|
//! | `Host` other than `127.0.0.1:<port>` or `localhost:<port>` (or two `Host` headers) | 403 | `permission_error` (`host_not_allowed`) |
//! | missing or wrong session token | 401 | `authentication_error` (`invalid_session_token`) |
//! | a WebSocket upgrade, not for Anthropic (Codex falls back to HTTP at once) | 426 | `invalid_request_error` (`websocket_not_supported`) |
//! | path not in `allowed_paths` | 404 | `not_found_error` (`not_found`) |
//! | method not allowed for the path (`Allow` names it; nothing is forwarded) | 405 | `invalid_request_error` (`method_not_allowed`) |
//! | body over `max_body_bytes` | 413 | `request_too_large` (`request_too_large`) |
//! | [`ProxyRefusal::NoKey`] (`no_key`) | 401 | `authentication_error` |
//! | [`ProxyRefusal::NoGrant`] (`cred_no_grant`), [`ProxyRefusal::Integrity`] (`cred_integrity`) | 403 | `permission_error` |
//! | a key that isn't 1–4096 bytes of 0x21–0x7e (`no_key`, `key_invalid`), a base URL [`base_url_ok`] refuses (`no_key`, `base_url_invalid`) | 403 | `permission_error` |
//! | [`ProxyRefusal::Locked`] (`cred_locked`), [`ProxyRefusal::Unavailable`] (`cred_unavailable`) | 503 | `api_error` |
//! | upstream unreachable | 502 | `api_error` (`upstream_unreachable`) |
//! | request body stalled for `idle_timeout` | 502 | `api_error` (`upstream_unreachable`) |
//! | an MCP server's redirect | 502 | `api_error` (`redirected`) |
//! | an MCP server's connections beyond `max_connections` | 503 | `api_error` (`too_many_connections`) |
//! | no upstream response head within `idle_timeout` of the request body's last progress, while the body isn't waiting on the agent | 504 | `api_error` (`upstream_timeout`) |
//!
//! Anthropic's SDKs don't retry a 401 or 403 and do retry a 503 with backoff,
//! so a refusal that waiting can't fix ends the turn at once, while an unlock
//! during the retries recovers. Codex retries a 5xx (`request_max_retries`)
//! and surfaces a 401 or 403 as an error of the turn.
//!
//! Where a request goes: the key's base URL, then the agent's path and
//! query, whole for Anthropic (`ANTHROPIC_BASE_URL` has no `/v1`), without
//! the leading `/v1` for OpenAI (`OPENAI_BASE_URL` has it, as OpenAI's SDKs
//! take it: Codex's `/v1/responses` goes to `https://api.openai.com/v1` +
//! `/responses`), whole for a connection. An MCP server's requests all go to
//! its one address with its query, as the connection has them.
//!
//! Paths and methods ([`Api::default_paths`], [`methods_for`]): Anthropic's
//! `/v1/messages` and `/v1/messages/count_tokens` take POST only,
//! `/v1/models` and `/v1/models/*` GET only; OpenAI's (Codex) are
//! `/v1/responses` (every turn, SSE) and `/v1/memories/trace_summarize`
//! (only with Codex's memories feature on), POST only; any other path an
//! `allowed_paths` rule adds takes POST. A connection takes any path under
//! its base URL (none with a `..` in it, encoded or not) and every method
//! but `TRACE` (its answer repeats the request, the key included) and
//! `CONNECT`. An MCP server has the one path [`MCP_PATH`], with no query, for
//! what streamable HTTP uses: `POST`, `GET` and `DELETE`.
//!
//! Everything else, the upstream's own errors included, passes through as
//! sent, but for an MCP server's redirect: where it points can hold the
//! query, so the agent isn't told. An MCP server's requests and streams have
//! no time limit (`idle_timeout`). Nothing here logs; keys and the token
//! appear in no `Debug` output.
//!
//! The upstream client is rebuilt whenever the source hands out a different
//! key or refuses one, so no pooled connection outlives the key it carried
//! (idle ones close after 10 s anyway). It honours the worker's
//! `HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`; through such a proxy the request is
//! a `CONNECT` and TLS stays end to end with the upstream.
//!
//! Residuals: a key is zeroized where this module owns it ([`KeyHeader`],
//! the `Authorization` line it formats), but the header value handed to
//! hyper and reqwest, and their and the TLS stack's transient buffers, are
//! copies nobody wipes. The response head timeout is `idle_timeout`
//! since the request body last moved (a chunk handed to reqwest), not since
//! the last byte left the socket.
//!
//! Wired into the `credentials` launch mode by the session's worker
//! (`worker_creds`): the worker stops the agent's process group before the
//! proxy goes (the proxy lives as long as the worker); the agent's
//! `NO_PROXY` and `no_proxy` get `127.0.0.1,localhost` appended; the worker
//! runs with `PR_SET_DUMPABLE=0`; the token never goes into `spec.json`,
//! argv or the broker. Not done: whether Claude Code's background sessions
//! carry `ANTHROPIC_BASE_URL` into a process the worker doesn't own (one
//! that outlives the worker finds no proxy there); `ANTHROPIC_UNIX_SOCKET`
//! with a 0600 socket in place of a TCP port, keeping the token as a second
//! check.
use anyhow::{Context, bail};
use atem_client::credentials::base_url::key_ok;
use futures_util::stream;
use hyper::body::{Bytes, HttpBody};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::server::conn::Http;
use hyper::service::service_fn;
use hyper::{Body, Request, Response, StatusCode};
use rand::RngCore;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};
use zeroize::Zeroizing;

/// Where the proxy gets the real key, on every request.
pub trait KeySource: Send + Sync + 'static {
    /// The key to forward with. Called on the async runtime for each request,
    /// so it must not block: the implementer caches and refreshes. It returns
    /// the same `Arc` while the key is unchanged: the proxy compares pointers
    /// to know when to rebuild its upstream client.
    fn current(&self) -> Result<Arc<UpstreamKey>, ProxyRefusal>;
    /// The upstream answered 401 to `key`: refresh before the next
    /// `current()`. The proxy calls this at most once per 10 s, however many
    /// requests get a 401. `key` is the one that request carried, so a source
    /// that has swapped in a newer key meanwhile ignores the call
    /// (`Arc::ptr_eq` against its own).
    fn invalidate(&self, key: &Arc<UpstreamKey>);
}

/// The one key of a proxy whose key stays the same as long as it runs.
pub struct Held(pub Arc<UpstreamKey>);

impl KeySource for Held {
    fn current(&self) -> Result<Arc<UpstreamKey>, ProxyRefusal> {
        Ok(self.0.clone())
    }

    /// Whoever the proxy is for keeps what it was given.
    fn invalidate(&self, _: &Arc<UpstreamKey>) {}
}

pub struct UpstreamKey {
    /// `https://host[:port][/prefix]`; the request's path and query are
    /// appended to the prefix. An MCP server's: its address, whole.
    pub base_url: String,
    pub header: KeyHeader,
}

/// How the key travels upstream: an API key as `x-api-key`, an auth token as
/// `Authorization: Bearer`; what an MCP server's connection has, by the
/// shared core's rules (`credentials::mcp`).
pub enum KeyHeader {
    XApiKey(Zeroizing<String>),
    Bearer(Zeroizing<String>),
    Mcp {
        /// Each header by its name.
        headers: BTreeMap<String, Zeroizing<String>>,
        /// What stands after the `?` of the address.
        query: Option<Zeroizing<String>>,
    },
}

impl KeyHeader {
    /// Every secret text in it.
    pub fn secrets(&self) -> Vec<&Zeroizing<String>> {
        match self {
            KeyHeader::XApiKey(key) | KeyHeader::Bearer(key) => vec![key],
            KeyHeader::Mcp { headers, query } => headers.values().chain(query).collect(),
        }
    }
}

/// Why [`KeySource::current`] has no key (the module doc maps each to the
/// agent's error).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyRefusal {
    NoKey,
    Locked,
    NoGrant,
    Integrity,
    Unavailable,
}

pub const DEFAULT_PATHS: [&str; 4] = [
    "/v1/messages",
    "/v1/messages/count_tokens",
    "/v1/models",
    "/v1/models/*",
];

/// The paths Codex calls on its model provider (research on Codex 0.173,
/// `codex-rs`: `POST {base_url}/responses` for every turn, compaction,
/// review and sub-agent; `POST {base_url}/memories/trace_summarize` only
/// with the `memories` feature on). No `/models` (a provider with an
/// `env_key` fetches no catalog) and no WebSocket (`supports_websockets =
/// false`).
pub const OPENAI_PATHS: [&str; 2] = ["/v1/responses", "/v1/memories/trace_summarize"];

/// The `allowed_paths` rule for every path.
const ANY_PATH: &str = "/**";

/// The one path of an MCP server's proxy.
pub const MCP_PATH: &str = "/mcp";

/// Codex's custom provider's `env_key`: the variable holding the session
/// token. Never one of Codex's own key names, so nothing of the user's
/// login mixes in; and `CODEX_`-prefixed, because Codex loads
/// `$CODEX_HOME/.env` over its environment before it starts, setting every
/// name in it but those starting `CODEX_` (`arg0`'s `load_dotenv`,
/// `ILLEGAL_ENV_VAR_PREFIX`, Codex 0.173), so that file can't replace it.
pub const CODEX_TOKEN_ENV: &str = "CODEX_ATEM_PROXY_TOKEN";

/// Whose API the proxy speaks. It decides the paths and methods forwarded,
/// the error shape of the proxy's own answers and the words naming the key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Api {
    /// Claude Code: Anthropic's Messages API.
    #[default]
    Anthropic,
    /// Codex: OpenAI's Responses API, through a custom model provider.
    OpenAi,
    /// The service of a connection with a `base_url` (`atem cred run`):
    /// any path under it.
    Connection,
    /// An MCP server over streamable HTTP: its one address.
    Mcp,
}

impl Api {
    /// The paths forwarded by default.
    pub fn default_paths(self) -> Vec<String> {
        let paths: &[&str] = match self {
            Api::Anthropic => &DEFAULT_PATHS,
            Api::OpenAi => &OPENAI_PATHS,
            Api::Connection => &[ANY_PATH],
            Api::Mcp => &[MCP_PATH],
        };
        paths.iter().map(|p| p.to_string()).collect()
    }

    /// The provider's name in a refusal's words.
    fn provider(self) -> &'static str {
        match self {
            Api::Anthropic => "Anthropic",
            Api::OpenAi => "OpenAI",
            Api::Connection => "service",
            Api::Mcp => "MCP server",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProxyLimits {
    /// Whose API: the default paths and the error shape.
    pub api: Api,
    /// Largest request body in bytes; a larger one is 413.
    pub max_body_bytes: u64,
    /// Connections served at once; more wait in the listen backlog, or for an
    /// MCP server, whose streams stay open, get a 503 at once.
    pub max_connections: usize,
    /// The longest wait for the upstream's response head, and the longest gap
    /// between body chunks either way. Never a limit on a whole stream.
    pub idle_timeout: Duration,
    /// Paths forwarded: exact, ending in `/*` for exactly one more segment
    /// of `[A-Za-z0-9._:@-]`, or `/**` for every path without a `..`.
    /// Queries pass through unchecked.
    pub allowed_paths: Vec<String>,
    /// Lets the fake upstream be `http://` on loopback (tests, and the
    /// debug builds' `ATEM_TEST_CRED_UPSTREAM`).
    #[cfg(any(test, debug_assertions))]
    pub(crate) allow_http_loopback: bool,
}

impl Default for ProxyLimits {
    fn default() -> Self {
        Self::for_api(Api::Anthropic)
    }
}

impl ProxyLimits {
    /// The defaults for `api`: its paths ([`Api::default_paths`]). An MCP
    /// server may say nothing for as long as it likes: a tool runs, or a
    /// stream waits for its next event.
    pub fn for_api(api: Api) -> Self {
        ProxyLimits {
            api,
            max_body_bytes: 32 << 20,
            max_connections: match api {
                Api::Mcp => 256,
                _ => 64,
            },
            idle_timeout: match api {
                Api::Mcp => Duration::MAX,
                _ => Duration::from_secs(600),
            },
            allowed_paths: api.default_paths(),
            #[cfg(any(test, debug_assertions))]
            allow_http_loopback: false,
        }
    }
}

/// A running proxy. Dropping it, or [`KeyProxy::shutdown`], closes the
/// listener and every open connection, streams included.
pub struct KeyProxy {
    addr: SocketAddr,
    token: Zeroizing<String>,
    /// Held: dropping it stops the accept loop.
    #[cfg_attr(not(test), allow(dead_code))]
    stop: watch::Sender<()>,
    #[cfg_attr(not(test), allow(dead_code))]
    task: JoinHandle<()>,
}

impl KeyProxy {
    #[cfg(test)]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    /// Stops the proxy and waits until the listener and connections are gone.
    #[cfg(test)]
    pub async fn shutdown(self) {
        let KeyProxy { stop, task, .. } = self;
        drop(stop);
        let _ = task.await;
    }
}

/// `ANTHROPIC_BASE_URL` and `ANTHROPIC_AUTH_TOKEN` for the agent (Claude
/// Code).
pub fn agent_env(p: &KeyProxy) -> [(&'static str, String); 2] {
    [
        (
            "ANTHROPIC_BASE_URL",
            format!("http://127.0.0.1:{}", p.port()),
        ),
        ("ANTHROPIC_AUTH_TOKEN", p.token().to_owned()),
    ]
}

/// Codex's custom provider's `base_url`: Codex appends `/responses`, so its
/// requests come to `/v1/responses` (OpenAI's own local paths), which go to
/// the key's base URL + `/responses`.
pub fn codex_base_url(p: &KeyProxy) -> String {
    format!("http://127.0.0.1:{}/v1", p.port())
}

/// [`CODEX_TOKEN_ENV`] and the session token, for Codex's environment.
pub fn codex_env(p: &KeyProxy) -> (&'static str, String) {
    (CODEX_TOKEN_ENV, p.token().to_owned())
}

const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// The least time between two `invalidate` calls.
const INVALIDATE_GAP: Duration = Duration::from_secs(10);

pub async fn start(src: Arc<dyn KeySource>, limits: ProxyLimits) -> anyhow::Result<KeyProxy> {
    if limits.max_connections == 0 || limits.max_body_bytes == 0 || limits.idle_timeout.is_zero() {
        bail!("key proxy limits must be nonzero");
    }
    let paths = limits
        .allowed_paths
        .iter()
        .map(|p| PathRule::parse(p))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let client = upstream_client(&limits)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .context("binding the key proxy")?;
    let addr = listener.local_addr()?;
    let token = new_token();
    let shared = Arc::new(Shared {
        src,
        token: token.clone(),
        port: addr.port(),
        paths,
        limits,
        client: Mutex::new(Pooled { client, key: None }),
        invalidated_at: Mutex::new(None),
    });
    let (stop, stopped) = watch::channel(());
    let task = tokio::spawn(accept_loop(listener, shared, stopped));
    Ok(KeyProxy {
        addr,
        token,
        stop,
        task,
    })
}

struct Shared {
    src: Arc<dyn KeySource>,
    token: Zeroizing<String>,
    port: u16,
    paths: Vec<PathRule>,
    limits: ProxyLimits,
    client: Mutex<Pooled>,
    invalidated_at: Mutex<Option<Instant>>,
}

/// The upstream client and the key it was built for. Weak, so this never
/// keeps a dropped key's memory (and its zeroizing) waiting.
struct Pooled {
    client: reqwest::Client,
    key: Option<Weak<UpstreamKey>>,
}

impl Shared {
    /// A client that has only ever carried `key` (`None`: the source has no
    /// key, so the pool is dropped). A different key rebuilds it.
    fn client_for(&self, key: Option<&Arc<UpstreamKey>>) -> Option<reqwest::Client> {
        let same = |up: &Pooled| match (key, &up.key) {
            (Some(k), Some(w)) => Weak::ptr_eq(&Arc::downgrade(k), w),
            (None, None) => true,
            _ => false,
        };
        {
            let up = self.client.lock().unwrap_or_else(|e| e.into_inner());
            if same(&up) {
                return Some(up.client.clone());
            }
        }
        // Built outside the lock; swapped in only if nobody did meanwhile.
        let fresh = upstream_client(&self.limits).ok()?;
        let mut up = self.client.lock().unwrap_or_else(|e| e.into_inner());
        if !same(&up) {
            up.client = fresh;
            up.key = key.map(Arc::downgrade);
        }
        Some(up.client.clone())
    }

    /// True for the first 401 in `INVALIDATE_GAP`.
    fn invalidation_due(&self) -> bool {
        let mut last = self
            .invalidated_at
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let due = last.is_none_or(|t| t.elapsed() >= INVALIDATE_GAP);
        if due {
            *last = Some(Instant::now());
        }
        due
    }
}

fn new_token() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut bytes[..]);
    let mut token = Zeroizing::new(String::with_capacity(64));
    for b in bytes.iter() {
        token.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        token.push(char::from_digit((b & 0xf) as u32, 16).unwrap());
    }
    token
}

fn upstream_client(limits: &ProxyLimits) -> anyhow::Result<reqwest::Client> {
    // The no_* calls keep bodies byte-exact even if another crate turns on
    // reqwest's decompression features.
    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .connect_timeout(CONNECT_TIMEOUT)
        .pool_idle_timeout(POOL_IDLE_TIMEOUT)
        .tcp_keepalive(Some(Duration::from_secs(60)));
    #[cfg(any(test, debug_assertions))]
    let builder = if limits.allow_http_loopback {
        builder.no_proxy()
    } else {
        builder.https_only(true)
    };
    #[cfg(not(any(test, debug_assertions)))]
    let builder = {
        let _ = limits;
        builder.https_only(true)
    };
    builder.build().context("building the key proxy's client")
}

async fn accept_loop(listener: TcpListener, shared: Arc<Shared>, mut stop: watch::Receiver<()>) {
    let slots = Arc::new(Semaphore::new(shared.limits.max_connections));
    let mut conns = JoinSet::new();
    let mut http = Http::new();
    http.http1_only(true)
        .http1_keep_alive(true)
        .http1_header_read_timeout(HEADER_READ_TIMEOUT);
    let refuses = shared.limits.api == Api::Mcp;
    loop {
        while conns.try_join_next().is_some() {}
        let mut permit = None;
        if !refuses {
            permit = tokio::select! {
                _ = stop.changed() => break,
                permit = slots.clone().acquire_owned() => permit.ok(),
            };
        }
        let stream = tokio::select! {
            _ = stop.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(_) => {
                    // EMFILE and the like: back off rather than spin.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let _ = stream.set_nodelay(true);
        let permit = permit.or_else(|| slots.clone().try_acquire_owned().ok());
        let full = permit.is_none();
        let shared = shared.clone();
        let conn = http.serve_connection(
            stream,
            service_fn(move |req| {
                let shared = shared.clone();
                async move {
                    Ok::<_, Infallible>(if full {
                        too_many(shared.limits.api)
                    } else {
                        serve(&shared, req).await
                    })
                }
            }),
        );
        conns.spawn(async move {
            let _permit = permit;
            let _ = conn.await;
        });
    }
    drop(listener);
    conns.shutdown().await;
}

async fn serve(shared: &Shared, req: Request<Body>) -> Response<Body> {
    let api = shared.limits.api;
    if !host_ok(req.headers(), shared.port) {
        return error(
            api,
            StatusCode::FORBIDDEN,
            "permission_error",
            "host_not_allowed",
            "Atem key proxy: Host header not allowed",
        );
    }
    if !token_ok(req.headers(), &shared.token) {
        return error(
            api,
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "invalid_session_token",
            "Atem key proxy: invalid session token",
        );
    }
    // Codex's Responses over a WebSocket: never proxied (its provider sets
    // `supports_websockets = false`); a 426 has Codex fall back to HTTP at
    // once.
    if api != Api::Anthropic && websocket_upgrade(req.headers()) {
        return error(
            api,
            StatusCode::UPGRADE_REQUIRED,
            "invalid_request_error",
            "websocket_not_supported",
            "Atem key proxy: WebSockets are not supported; use HTTP",
        );
    }
    let uri = req.uri();
    let origin_form = uri.scheme().is_none() && uri.authority().is_none();
    // An MCP server's query is the connection's, never the agent's.
    let bare = api != Api::Mcp || uri.query().is_none();
    if !origin_form || !bare || !shared.paths.iter().any(|r| r.allows(uri.path())) {
        return error(
            api,
            StatusCode::NOT_FOUND,
            "not_found_error",
            "not_found",
            "Atem key proxy: path not forwarded",
        );
    }
    if !methods_for(api, uri.path()).contains(&req.method().as_str()) {
        let mut resp = error(
            api,
            StatusCode::METHOD_NOT_ALLOWED,
            "invalid_request_error",
            "method_not_allowed",
            "Atem key proxy: method not allowed for this path",
        );
        let allow = methods_for(api, uri.path()).join(", ");
        if let Ok(allow) = HeaderValue::from_str(&allow) {
            resp.headers_mut().insert(header::ALLOW, allow);
        }
        return resp;
    }
    let limits = &shared.limits;
    if declared_length(req.headers()).is_some_and(|n| n > limits.max_body_bytes) {
        return too_large(api);
    }
    let key = match shared.src.current() {
        Ok(key) => key,
        Err(refusal) => {
            // Nothing pooled may outlive a key the source took back.
            let _ = shared.client_for(None);
            return refused(api, refusal);
        }
    };
    let url = match &key.header {
        KeyHeader::Mcp { query, .. } => mcp_url(&key.base_url, query, http_loopback(limits)),
        _ => {
            let target = uri.path_and_query().map_or("/", |pq| pq.as_str());
            let target = upstream_target(api, target);
            upstream_url(&key.base_url, target, http_loopback(limits))
        }
    };
    let Some(url) = url else {
        return no_key(api, "base_url_invalid", "the key's base URL is not allowed");
    };
    let Some(put_in) = key_headers(&key.header) else {
        return no_key(api, "key_invalid", "the key is not usable as a header");
    };
    let Some(client) = shared.client_for(Some(&key)) else {
        return error(
            api,
            StatusCode::BAD_GATEWAY,
            "api_error",
            "upstream_unreachable",
            "Atem key proxy: the upstream client could not be built",
        );
    };
    let (parts, body) = req.into_parts();
    let mut headers = forwardable(&parts.headers);
    for name in [header::AUTHORIZATION, header::HOST, header::EXPECT] {
        headers.remove(name);
    }
    headers.remove("x-api-key");
    for (name, value) in put_in {
        headers.insert(name, value);
    }

    let mut upstream = client.request(parts.method, url).headers(headers);
    let over = Arc::new(AtomicBool::new(false));
    let progress = Arc::new(Notify::new());
    let awaiting = Arc::new(AtomicBool::new(false));
    let has_body = !body.is_end_stream();
    if has_body {
        upstream = upstream.body(capped(
            body,
            limits.max_body_bytes,
            limits.idle_timeout,
            over.clone(),
            progress.clone(),
            awaiting.clone(),
        ));
    }
    let send = upstream.send();
    tokio::pin!(send);
    // `idle_timeout` with no progress: the request body moving (its own
    // gaps are bounded in `capped`) counts, so a slow upload isn't cut as an
    // unanswered request, but an upstream that stops reading a body, which
    // stops hyper polling it, is. While the body waits on the agent, its own
    // gap in `capped` ends the request (502): the two timers are equal, so
    // the head timer waits rather than race it.
    let sent = loop {
        tokio::select! {
            sent = &mut send => break Ok(sent),
            _ = progress.notified() => continue,
            _ = tokio::time::sleep(limits.idle_timeout) => {
                if awaiting.load(Ordering::SeqCst) {
                    continue;
                }
                break Err(());
            }
        }
    };
    let resp = match sent {
        Ok(Ok(resp)) => resp,
        Ok(Err(_)) if over.load(Ordering::SeqCst) => return too_large(api),
        Ok(Err(_)) => {
            return error(
                api,
                StatusCode::BAD_GATEWAY,
                "api_error",
                "upstream_unreachable",
                "Atem key proxy: the upstream could not be reached",
            );
        }
        Err(()) => {
            return error(
                api,
                StatusCode::GATEWAY_TIMEOUT,
                "api_error",
                "upstream_timeout",
                "Atem key proxy: the upstream did not answer in time",
            );
        }
    };
    // Only a 401 for the key the source holds now spends the 10 s gap.
    if resp.status() == StatusCode::UNAUTHORIZED
        && shared
            .src
            .current()
            .is_ok_and(|current| Arc::ptr_eq(&current, &key))
        && shared.invalidation_due()
    {
        shared.src.invalidate(&key);
    }
    if api == Api::Mcp && resp.status().is_redirection() {
        return error(
            api,
            StatusCode::BAD_GATEWAY,
            "api_error",
            "redirected",
            "Atem key proxy: the MCP server's address points to another one, which Atem doesn't follow; correct the address in Astation",
        );
    }
    let mut out = Response::new(Body::empty());
    *out.status_mut() = resp.status();
    *out.headers_mut() = forwardable(resp.headers());
    *out.body_mut() = Body::wrap_stream(streamed(resp, limits.idle_timeout));
    out
}

/// The agent's path and query as they go after the key's base URL: whole
/// for a connection and for Anthropic (`ANTHROPIC_BASE_URL` has no `/v1`),
/// without its leading `/v1` for OpenAI (`OPENAI_BASE_URL` has it, as
/// OpenAI's SDKs take it: `/v1/responses` goes to `<base>/responses`).
fn upstream_target(api: Api, target: &str) -> &str {
    match api {
        Api::Anthropic | Api::Connection | Api::Mcp => target,
        Api::OpenAi => target
            .strip_prefix("/v1")
            .filter(|rest| rest.starts_with('/'))
            .unwrap_or(target),
    }
}

/// The methods a path takes (see the module doc): Anthropic's models
/// paths GET, a connection's any but `TRACE` and `CONNECT`, an MCP server's
/// those of streamable HTTP, every other path POST.
fn methods_for(api: Api, path: &str) -> &'static [&'static str] {
    match api {
        Api::Anthropic if path == "/v1/models" || path.starts_with("/v1/models/") => &["GET"],
        Api::Connection => &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        Api::Mcp => &["GET", "POST", "DELETE"],
        _ => &["POST"],
    }
}

/// A request to upgrade the connection to a WebSocket.
fn websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::UPGRADE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|p| p.trim().eq_ignore_ascii_case("websocket"))
}

fn host_ok(headers: &HeaderMap, port: u16) -> bool {
    let mut hosts = headers.get_all(header::HOST).iter();
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return false;
    };
    let Some((name, p)) = host.to_str().ok().and_then(|h| h.rsplit_once(':')) else {
        return false;
    };
    p == port.to_string() && (name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost"))
}

fn token_ok(headers: &HeaderMap, token: &str) -> bool {
    let bearer = headers
        .get_all(header::AUTHORIZATION)
        .iter()
        .filter_map(|v| {
            let v = v.as_bytes();
            (v.len() > 7 && v[..7].eq_ignore_ascii_case(b"bearer ")).then(|| &v[7..])
        });
    let api_key = headers.get_all("x-api-key").iter().map(|v| v.as_bytes());
    bearer
        .chain(api_key)
        .any(|presented| atem_client::encoding::ct_eq(presented, token.as_bytes()))
}

fn declared_length(headers: &HeaderMap) -> Option<u64> {
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return None;
    }
    headers
        .get(header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

/// Never forwarded either way (RFC 9110 §7.6.1), besides any `proxy-*`
/// header and those the `Connection` header names.
const HOP_BY_HOP: [&str; 6] = [
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn forwardable(headers: &HeaderMap) -> HeaderMap {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    // A length beside a transfer coding is smuggling's other half: drop it.
    let chunked = headers.contains_key(header::TRANSFER_ENCODING);
    let mut out = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers {
        let n = name.as_str();
        if HOP_BY_HOP.contains(&n)
            || n.starts_with("proxy-")
            || listed.contains(name)
            || (chunked && name == header::CONTENT_LENGTH)
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

/// The headers `key` goes in. Their values are copies hyper and reqwest own,
/// so they aren't zeroized.
fn key_headers(key: &KeyHeader) -> Option<Vec<(HeaderName, HeaderValue)>> {
    let mut headers = match key {
        KeyHeader::XApiKey(k) if key_ok(k) => vec![(
            HeaderName::from_static("x-api-key"),
            HeaderValue::from_str(k).ok()?,
        )],
        KeyHeader::Bearer(t) if key_ok(t) => {
            let line = Zeroizing::new(format!("Bearer {}", t.as_str()));
            vec![(header::AUTHORIZATION, HeaderValue::from_str(&line).ok()?)]
        }
        KeyHeader::Mcp { headers, .. } => headers
            .iter()
            .map(|(name, value)| {
                let name = HeaderName::from_bytes(name.as_bytes()).ok()?;
                Some((name, HeaderValue::from_str(value).ok()?))
            })
            .collect::<Option<_>>()?,
        _ => return None,
    };
    for (_, value) in &mut headers {
        value.set_sensitive(true);
    }
    Some(headers)
}

#[cfg(any(test, debug_assertions))]
fn http_loopback(limits: &ProxyLimits) -> bool {
    limits.allow_http_loopback
}

#[cfg(not(any(test, debug_assertions)))]
fn http_loopback(_: &ProxyLimits) -> bool {
    false
}

/// #237's rule for a key's `ANTHROPIC_BASE_URL`: `https://`, a DNS name
/// (labels of 1 to 63 letters, digits and hyphens, none starting or ending
/// with one, no empty label or trailing dot, at most 253 bytes, the last
/// label holding a letter: so no IP literal), an optional `:port` of 1 to
/// 65535, an optional path; visible ASCII only, no user info, `?` or `#`, at
/// most 2,048 bytes. The shared core's validator replaces this once
/// `resolve_anthropic` lands.
fn base_url_ok(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if url.len() > 2048 || !url.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return false;
    }
    if rest.contains(['?', '#', '@', '\\']) {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or("");
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if let Some(port) = port
        && !(port.bytes().all(|b| b.is_ascii_digit())
            && !port.starts_with('0')
            && port.parse::<u16>().is_ok())
    {
        return false;
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && host
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// The key's base URL with `target` (an allowed path and its query)
/// appended, or `None` if the base isn't one to send a key to.
fn upstream_url(base_url: &str, target: &str, http_loopback: bool) -> Option<reqwest::Url> {
    let base = checked_base(base_url, http_loopback)?;
    let mut url = base.as_str().trim_end_matches('/').to_owned();
    url.push_str(target);
    reqwest::Url::parse(&url).ok()
}

/// An MCP server's address as its connection has it, with its `query`, or
/// `None` if it isn't one to send a key to.
fn mcp_url(
    address: &str,
    query: &Option<Zeroizing<String>>,
    http_loopback: bool,
) -> Option<reqwest::Url> {
    let mut url = checked_base(address, http_loopback)?;
    url.set_query(query.as_ref().map(|query| query.as_str()));
    Some(url)
}

/// `base_url` read, or `None` if it isn't one to send a key to.
fn checked_base(base_url: &str, http_loopback: bool) -> Option<reqwest::Url> {
    let loopback_http = http_loopback && base_url.starts_with("http://");
    if !base_url_ok(base_url) && !loopback_http {
        return None;
    }
    let base = reqwest::Url::parse(base_url).ok()?;
    if loopback_http && !matches!(base.host_str(), Some("127.0.0.1" | "[::1]" | "localhost")) {
        return None;
    }
    // `url` reads `0x7f000001` and the like as IPv4: only a domain will do.
    if !loopback_http && base.domain().is_none() {
        return None;
    }
    if base.cannot_be_a_base()
        || base.host_str().is_none_or(str::is_empty)
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return None;
    }
    Some(base)
}

enum PathRule {
    /// `/**`: every path that can't leave the base URL ([`climbs`]).
    Any,
    Exact(String),
    /// The prefix, ending in `/`, and one more segment.
    OneSegment(String),
}

impl PathRule {
    fn parse(rule: &str) -> anyhow::Result<PathRule> {
        if rule == ANY_PATH {
            return Ok(PathRule::Any);
        }
        let (path, wildcard) = match rule.strip_suffix("/*") {
            Some(prefix) => (prefix, true),
            None => (rule, false),
        };
        let segments_ok = path
            .strip_prefix('/')
            .is_some_and(|rest| rest.split('/').all(safe_segment));
        if !segments_ok {
            bail!("key proxy path rule {rule:?}: expected /segment[/segment…][/*] or /**");
        }
        Ok(if wildcard {
            PathRule::OneSegment(format!("{path}/"))
        } else {
            PathRule::Exact(path.to_owned())
        })
    }

    fn allows(&self, path: &str) -> bool {
        match self {
            PathRule::Any => path.starts_with('/') && !climbs(path),
            PathRule::Exact(p) => path == p,
            PathRule::OneSegment(prefix) => {
                path.strip_prefix(prefix.as_str()).is_some_and(safe_segment)
            }
        }
    }
}

/// No `/`, `%`, `\`, `.` or `..`: nothing the upstream could resolve outside
/// the rule.
fn safe_segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:@-".contains(&b))
}

/// Whether `path` has a `..` between `/` or `\`, any of them written as it
/// is or percent-encoded: `url` resolves only a whole encoded segment, and
/// a server may decode before it resolves.
fn climbs(path: &str) -> bool {
    urlencoding::decode_binary(path.as_bytes())
        .split(|b| matches!(b, b'/' | b'\\'))
        .any(|segment| segment == b"..")
}

/// The agent's body, chunk by chunk, failing once past `max` bytes (with
/// `over` set) or after an `idle` gap; `done` is notified on every chunk
/// handed on and at the end. `awaiting` is set while hyper waits for the
/// agent's next bytes, and stays set once that wait timed out: the stall is
/// then this body's to report (502), never the head timeout's.
fn capped(
    body: Body,
    max: u64,
    idle: Duration,
    over: Arc<AtomicBool>,
    done: Arc<Notify>,
    awaiting: Arc<AtomicBool>,
) -> reqwest::Body {
    let chunks = stream::unfold(Some((body, 0u64)), move |state| {
        let over = over.clone();
        let done = done.clone();
        let awaiting = awaiting.clone();
        async move {
            let (mut body, seen) = state?;
            awaiting.store(true, Ordering::SeqCst);
            let next = tokio::time::timeout(idle, body.data()).await;
            if next.is_ok() {
                awaiting.store(false, Ordering::SeqCst);
            }
            match next {
                Ok(None) => {
                    done.notify_one();
                    None
                }
                Ok(Some(Ok(chunk))) => {
                    done.notify_one();
                    let seen = seen + chunk.len() as u64;
                    if seen > max {
                        over.store(true, Ordering::SeqCst);
                        return Some((Err(io::Error::other("request body over the limit")), None));
                    }
                    Some((Ok(chunk), Some((body, seen))))
                }
                Ok(Some(Err(e))) => Some((Err(io::Error::other(e)), None)),
                Err(_) => Some((
                    Err(io::Error::new(io::ErrorKind::TimedOut, "request body idle")),
                    None,
                )),
            }
        }
    });
    reqwest::Body::from(Body::wrap_stream(chunks))
}

/// The upstream's body as it arrives; an error or an `idle` gap cuts the
/// agent's response short.
fn streamed(
    resp: reqwest::Response,
    idle: Duration,
) -> impl futures_util::Stream<Item = io::Result<Bytes>> + Send + 'static {
    stream::unfold(Some(resp), move |state| async move {
        let mut resp = state?;
        match tokio::time::timeout(idle, resp.chunk()).await {
            Ok(Ok(Some(chunk))) => Some((Ok(chunk), Some(resp))),
            Ok(Ok(None)) => None,
            Ok(Err(_)) => Some((Err(io::Error::other("upstream body failed")), None)),
            Err(_) => Some((
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upstream body idle",
                )),
                None,
            )),
        }
    })
}

fn refused(api: Api, refusal: ProxyRefusal) -> Response<Body> {
    let provider = api.provider();
    let (status, kind, code, message) = match refusal {
        ProxyRefusal::NoKey => (
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "no_key",
            format!("no_key: No {provider} key in Atem Credentials for this session"),
        ),
        ProxyRefusal::NoGrant => (
            StatusCode::FORBIDDEN,
            "permission_error",
            "cred_no_grant",
            format!(
                "cred_no_grant: This host has no grant to read the {provider} key in Atem Credentials"
            ),
        ),
        ProxyRefusal::Integrity => (
            StatusCode::FORBIDDEN,
            "permission_error",
            "cred_integrity",
            "cred_integrity: Atem Credentials failed verification; the key was not used".into(),
        ),
        ProxyRefusal::Locked => (
            StatusCode::SERVICE_UNAVAILABLE,
            "api_error",
            "cred_locked",
            "cred_locked: Atem's credential agent is locked; unlock it on the host".into(),
        ),
        ProxyRefusal::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "api_error",
            "cred_unavailable",
            "cred_unavailable: Atem Credentials are unavailable right now".into(),
        ),
    };
    error(api, status, kind, code, &message)
}

/// A key whose form can't be used: #237's `no_key` with `detail`, never a
/// request upstream.
fn no_key(api: Api, detail: &str, why: &str) -> Response<Body> {
    error(
        api,
        StatusCode::FORBIDDEN,
        "permission_error",
        "no_key",
        &format!("no_key: {detail}: {why}"),
    )
}

fn too_large(api: Api) -> Response<Body> {
    error(
        api,
        StatusCode::PAYLOAD_TOO_LARGE,
        "request_too_large",
        "request_too_large",
        "Atem key proxy: request body too large",
    )
}

fn too_many(api: Api) -> Response<Body> {
    let mut resp = error(
        api,
        StatusCode::SERVICE_UNAVAILABLE,
        "api_error",
        "too_many_connections",
        "Atem key proxy: too many calls are open; try again when one has ended",
    );
    resp.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    resp
}

/// The proxy's own answer in `api`'s error shape: Anthropic's
/// `{"type":"error","error":{"type","message"}}`, or OpenAI's (a
/// connection's and an MCP server's too) `{"error":{"message","type","code"}}`.
fn error(api: Api, status: StatusCode, kind: &str, code: &str, message: &str) -> Response<Body> {
    let body = match api {
        Api::Anthropic => serde_json::json!({
            "type": "error",
            "error": {"type": kind, "message": message},
        }),
        Api::OpenAi | Api::Connection | Api::Mcp => serde_json::json!({
            "error": {"message": message, "type": kind, "code": code},
        }),
    };
    let mut resp = Response::new(Body::from(body.to_string()));
    *resp.status_mut() = status;
    if matches!(status.as_u16(), 401 | 403 | 404 | 405 | 413 | 426) {
        resp.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

impl fmt::Debug for KeyHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyHeader::XApiKey(_) => "XApiKey(<redacted>)",
            KeyHeader::Bearer(_) => "Bearer(<redacted>)",
            KeyHeader::Mcp { .. } => "Mcp(<redacted>)",
        })
    }
}

impl fmt::Debug for UpstreamKey {
    /// The scheme and host only: a path or user info may name a secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let base_url = match reqwest::Url::parse(&self.base_url) {
            Ok(url) => format!("{}://{}", url.scheme(), url.host_str().unwrap_or("")),
            Err(_) => "<unparsable>".to_owned(),
        };
        f.debug_struct("UpstreamKey")
            .field("base_url", &base_url)
            .field("header", &self.header)
            .finish()
    }
}

impl fmt::Debug for KeyProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyProxy")
            .field("addr", &self.addr)
            .field("token", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
#[path = "key_proxy_tests.rs"]
mod tests;
