//! A per-session key proxy on 127.0.0.1, for the `credentials` sign-in mode
//! (designs/agent-auth.md §2). The agent gets `ANTHROPIC_BASE_URL` pointing
//! here and a random session token as `ANTHROPIC_AUTH_TOKEN` ([`agent_env`]);
//! the proxy checks the token, puts the real key from a [`KeySource`] in its
//! place and forwards to the key's upstream, streaming both bodies. The key
//! never enters the agent.
//!
//! Answers the proxy gives itself, all `{"type":"error","error":{"type":…,
//! "message":…}}`:
//!
//! | Cause | Status | `error.type` |
//! |---|---|---|
//! | `Host` other than `127.0.0.1:<port>` or `localhost:<port>` | 403 | `permission_error` |
//! | missing or wrong session token | 401 | `authentication_error` |
//! | path not in `allowed_paths` | 404 | `not_found_error` |
//! | body over `max_body_bytes` | 413 | `request_too_large` |
//! | [`ProxyRefusal::NoKey`] | 401 | `authentication_error` |
//! | [`ProxyRefusal::NoGrant`], [`ProxyRefusal::Integrity`], a key that isn't a valid header value | 403 | `permission_error` |
//! | [`ProxyRefusal::Locked`], [`ProxyRefusal::Unavailable`] | 503 | `api_error` |
//! | the key's `base_url` isn't `https` (or has userinfo, a query or fragment) | 502 | `api_error` |
//! | upstream unreachable | 502 | `api_error` |
//! | no upstream response head within `idle_timeout` | 504 | `api_error` |
//!
//! Anthropic's SDKs don't retry a 401 or 403 and do retry a 503 with backoff,
//! so a refusal that waiting can't fix ends the turn at once, while an unlock
//! during the retries recovers.
//!
//! Everything else, the upstream's own errors included, passes through as
//! sent. Nothing here logs; keys and the token appear in no `Debug` output.
use anyhow::{Context, bail};
use futures_util::stream;
use hyper::body::{Bytes, HttpBody};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::server::conn::Http;
use hyper::service::service_fn;
use hyper::{Body, Request, Response, StatusCode};
use rand::RngCore;
use std::convert::Infallible;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};
use zeroize::Zeroizing;

/// Where the proxy gets the real key, on every request.
pub trait KeySource: Send + Sync + 'static {
    /// The key to forward with. Called on the async runtime for each request,
    /// so it must not block: the implementer caches and refreshes.
    fn current(&self) -> Result<Arc<UpstreamKey>, ProxyRefusal>;
    /// The upstream answered 401 to the current key: refresh before the next
    /// `current()`.
    fn invalidate(&self);
}

pub struct UpstreamKey {
    /// `https://host[:port][/prefix]`; the request's path and query are
    /// appended to the prefix.
    pub base_url: String,
    pub header: KeyHeader,
}

/// How the key travels upstream: an API key as `x-api-key`, an auth token as
/// `Authorization: Bearer`.
pub enum KeyHeader {
    XApiKey(Zeroizing<String>),
    Bearer(Zeroizing<String>),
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

#[derive(Clone, Debug)]
pub struct ProxyLimits {
    /// Largest request body in bytes; a larger one is 413.
    pub max_body_bytes: u64,
    /// Connections served at once; more wait in the listen backlog.
    pub max_connections: usize,
    /// The longest wait for the upstream's response head, and the longest gap
    /// between body chunks either way. Never a limit on a whole stream.
    pub idle_timeout: Duration,
    /// Paths forwarded: exact, or ending in `/*` for exactly one more segment
    /// of `[A-Za-z0-9._:@-]`. Queries pass through unchecked.
    pub allowed_paths: Vec<String>,
    /// Lets the fake upstream be `http://` on loopback.
    #[cfg(test)]
    pub(crate) allow_http_loopback: bool,
}

impl Default for ProxyLimits {
    fn default() -> Self {
        ProxyLimits {
            max_body_bytes: 32 << 20,
            max_connections: 64,
            idle_timeout: Duration::from_secs(600),
            allowed_paths: DEFAULT_PATHS.iter().map(|p| p.to_string()).collect(),
            #[cfg(test)]
            allow_http_loopback: false,
        }
    }
}

/// A running proxy. Dropping it, or [`KeyProxy::shutdown`], closes the
/// listener and every open connection, streams included.
pub struct KeyProxy {
    addr: SocketAddr,
    token: Zeroizing<String>,
    stop: watch::Sender<()>,
    task: JoinHandle<()>,
}

impl KeyProxy {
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
    pub async fn shutdown(self) {
        let KeyProxy { stop, task, .. } = self;
        drop(stop);
        let _ = task.await;
    }
}

/// `ANTHROPIC_BASE_URL` and `ANTHROPIC_AUTH_TOKEN` for the agent.
pub fn agent_env(p: &KeyProxy) -> [(&'static str, String); 2] {
    [
        (
            "ANTHROPIC_BASE_URL",
            format!("http://127.0.0.1:{}", p.port()),
        ),
        ("ANTHROPIC_AUTH_TOKEN", p.token().to_owned()),
    ]
}

const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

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
        client,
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
    client: reqwest::Client,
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
        .tcp_keepalive(Some(Duration::from_secs(60)));
    #[cfg(test)]
    let builder = if limits.allow_http_loopback {
        builder.no_proxy()
    } else {
        builder.https_only(true)
    };
    #[cfg(not(test))]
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
    loop {
        while conns.try_join_next().is_some() {}
        let permit = tokio::select! {
            _ = stop.changed() => break,
            permit = slots.clone().acquire_owned() => permit.expect("the semaphore is never closed"),
        };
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
        let shared = shared.clone();
        let conn = http.serve_connection(
            stream,
            service_fn(move |req| {
                let shared = shared.clone();
                async move { Ok::<_, Infallible>(serve(&shared, req).await) }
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
    if !host_ok(req.headers(), shared.port) {
        return error(
            StatusCode::FORBIDDEN,
            "permission_error",
            "Atem key proxy: Host header not allowed",
        );
    }
    if !token_ok(req.headers(), &shared.token) {
        return error(
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "Atem key proxy: invalid session token",
        );
    }
    let uri = req.uri();
    let origin_form = uri.scheme().is_none() && uri.authority().is_none();
    if !origin_form || !shared.paths.iter().any(|r| r.allows(uri.path())) {
        return error(
            StatusCode::NOT_FOUND,
            "not_found_error",
            "Atem key proxy: path not forwarded",
        );
    }
    let limits = &shared.limits;
    if declared_length(req.headers()).is_some_and(|n| n > limits.max_body_bytes) {
        return too_large();
    }
    let key = match shared.src.current() {
        Ok(key) => key,
        Err(refusal) => return refused(refusal),
    };
    let target = uri.path_and_query().map_or("/", |pq| pq.as_str());
    let Some(url) = upstream_url(&key.base_url, target, http_loopback(limits)) else {
        return error(
            StatusCode::BAD_GATEWAY,
            "api_error",
            "Atem key proxy: the key's base URL is not allowed (https only)",
        );
    };
    let (parts, body) = req.into_parts();
    let mut headers = forwardable(&parts.headers);
    for name in [header::AUTHORIZATION, header::HOST, header::EXPECT] {
        headers.remove(name);
    }
    headers.remove("x-api-key");
    let Some((name, value)) = key_header(&key.header) else {
        return refused(ProxyRefusal::Integrity);
    };
    headers.insert(name, value);

    let mut upstream = shared.client.request(parts.method, url).headers(headers);
    let over = Arc::new(AtomicBool::new(false));
    if !body.is_end_stream() {
        upstream = upstream.body(capped(
            body,
            limits.max_body_bytes,
            limits.idle_timeout,
            over.clone(),
        ));
    }
    let resp = match tokio::time::timeout(limits.idle_timeout, upstream.send()).await {
        Ok(Ok(resp)) => resp,
        Ok(Err(_)) if over.load(Ordering::SeqCst) => return too_large(),
        Ok(Err(_)) => {
            return error(
                StatusCode::BAD_GATEWAY,
                "api_error",
                "Atem key proxy: the upstream could not be reached",
            );
        }
        Err(_) => {
            return error(
                StatusCode::GATEWAY_TIMEOUT,
                "api_error",
                "Atem key proxy: the upstream did not answer in time",
            );
        }
    };
    if resp.status() == StatusCode::UNAUTHORIZED {
        shared.src.invalidate();
    }
    let mut out = Response::new(Body::empty());
    *out.status_mut() = resp.status();
    *out.headers_mut() = forwardable(resp.headers());
    *out.body_mut() = Body::wrap_stream(streamed(resp, limits.idle_timeout));
    out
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
    let mut out = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers {
        let n = name.as_str();
        if HOP_BY_HOP.contains(&n) || n.starts_with("proxy-") || listed.contains(name) {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

/// The header value is a copy hyper and reqwest own, so it isn't zeroized.
fn key_header(key: &KeyHeader) -> Option<(HeaderName, HeaderValue)> {
    let (name, mut value) = match key {
        KeyHeader::XApiKey(k) => (
            HeaderName::from_static("x-api-key"),
            HeaderValue::from_str(k).ok()?,
        ),
        KeyHeader::Bearer(t) => {
            let line = Zeroizing::new(format!("Bearer {}", t.as_str()));
            (header::AUTHORIZATION, HeaderValue::from_str(&line).ok()?)
        }
    };
    value.set_sensitive(true);
    Some((name, value))
}

#[cfg(test)]
fn http_loopback(limits: &ProxyLimits) -> bool {
    limits.allow_http_loopback
}

#[cfg(not(test))]
fn http_loopback(_: &ProxyLimits) -> bool {
    false
}

/// The key's base URL with `target` (an allowed path and its query)
/// appended, or `None` if the base isn't one to send a key to.
fn upstream_url(base_url: &str, target: &str, http_loopback: bool) -> Option<reqwest::Url> {
    let base = reqwest::Url::parse(base_url).ok()?;
    let scheme_ok = match base.scheme() {
        "https" => true,
        "http" => {
            http_loopback && matches!(base.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"))
        }
        _ => false,
    };
    if !scheme_ok
        || base.cannot_be_a_base()
        || base.host_str().is_none_or(str::is_empty)
        || !base.username().is_empty()
        || base.password().is_some()
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return None;
    }
    let mut url = base.as_str().trim_end_matches('/').to_owned();
    url.push_str(target);
    reqwest::Url::parse(&url).ok()
}

enum PathRule {
    Exact(String),
    /// The prefix, ending in `/`, and one more segment.
    OneSegment(String),
}

impl PathRule {
    fn parse(rule: &str) -> anyhow::Result<PathRule> {
        let (path, wildcard) = match rule.strip_suffix("/*") {
            Some(prefix) => (prefix, true),
            None => (rule, false),
        };
        let segments_ok = path
            .strip_prefix('/')
            .is_some_and(|rest| rest.split('/').all(safe_segment));
        if !segments_ok {
            bail!("key proxy path rule {rule:?}: expected /segment[/segment…][/*]");
        }
        Ok(if wildcard {
            PathRule::OneSegment(format!("{path}/"))
        } else {
            PathRule::Exact(path.to_owned())
        })
    }

    fn allows(&self, path: &str) -> bool {
        match self {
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

/// The agent's body, chunk by chunk, failing once past `max` bytes (with
/// `over` set) or after an `idle` gap.
fn capped(body: Body, max: u64, idle: Duration, over: Arc<AtomicBool>) -> reqwest::Body {
    let chunks = stream::unfold(Some((body, 0u64)), move |state| {
        let over = over.clone();
        async move {
            let (mut body, seen) = state?;
            match tokio::time::timeout(idle, body.data()).await {
                Ok(None) => None,
                Ok(Some(Ok(chunk))) => {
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

fn refused(refusal: ProxyRefusal) -> Response<Body> {
    let (status, kind, message) = match refusal {
        ProxyRefusal::NoKey => (
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "No Anthropic key in this workspace's Atem Credentials (project or global)",
        ),
        ProxyRefusal::NoGrant => (
            StatusCode::FORBIDDEN,
            "permission_error",
            "This host has no grant to read the Anthropic key in Atem Credentials",
        ),
        ProxyRefusal::Integrity => (
            StatusCode::FORBIDDEN,
            "permission_error",
            "Atem Credentials failed verification; the key was not used",
        ),
        ProxyRefusal::Locked => (
            StatusCode::SERVICE_UNAVAILABLE,
            "api_error",
            "Atem's credential agent is locked; unlock it on the host",
        ),
        ProxyRefusal::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "api_error",
            "Atem Credentials are unavailable right now",
        ),
    };
    error(status, kind, message)
}

fn too_large() -> Response<Body> {
    error(
        StatusCode::PAYLOAD_TOO_LARGE,
        "request_too_large",
        "Atem key proxy: request body too large",
    )
}

fn error(status: StatusCode, kind: &str, message: &str) -> Response<Body> {
    let body = serde_json::json!({
        "type": "error",
        "error": {"type": kind, "message": message},
    });
    let mut resp = Response::new(Body::from(body.to_string()));
    *resp.status_mut() = status;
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
        })
    }
}

impl fmt::Debug for UpstreamKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let base_url = match reqwest::Url::parse(&self.base_url) {
            Ok(mut url) => {
                let _ = url.set_username("");
                let _ = url.set_password(None);
                url.to_string()
            }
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
