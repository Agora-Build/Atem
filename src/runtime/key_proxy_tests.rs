//! The key proxy against a fake upstream on 127.0.0.1 (`http`, allowed by
//! the test-only `allow_http_loopback`) with dummy keys.
use super::*;
use futures_util::future::BoxFuture;
use hyper::Method;
use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep, timeout};

const API_KEY: &str = "sk-ant-dummy-api-key-0001";
const AUTH_TOKEN: &str = "dummy-auth-token-0002";
const WAIT: Duration = Duration::from_secs(5);
const MIB: usize = 1 << 20;

#[derive(Clone)]
struct Seen {
    method: Method,
    target: String,
    headers: HeaderMap,
}

type Handler = Arc<dyn Fn(Request<Body>) -> BoxFuture<'static, Response<Body>> + Send + Sync>;

/// Records each request's head, then answers with its handler.
struct Upstream {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    task: JoinHandle<()>,
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Upstream {
    async fn start<F, Fut>(handler: F) -> Upstream
    where
        F: Fn(Request<Body>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response<Body>> + Send + 'static,
    {
        let handler: Handler = Arc::new(move |req| Box::pin(handler(req)));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let handler = handler.clone();
                let recorded = recorded.clone();
                tokio::spawn(Http::new().http1_only(true).serve_connection(
                    stream,
                    service_fn(move |req: Request<Body>| {
                        recorded.lock().unwrap().push(Seen {
                            method: req.method().clone(),
                            target: req.uri().to_string(),
                            headers: req.headers().clone(),
                        });
                        let answer = handler(req);
                        async move { Ok::<_, Infallible>(answer.await) }
                    }),
                ));
            }
        });
        Upstream { addr, seen, task }
    }

    /// Answers 200 with `{"ok":true}`.
    async fn ok() -> Upstream {
        Upstream::start(|_| async { Response::new(Body::from(r#"{"ok":true}"#)) }).await
    }

    fn base(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

struct FakeKeys {
    answer: Mutex<Result<Arc<UpstreamKey>, ProxyRefusal>>,
    invalidated: AtomicUsize,
    /// Invalidations that named the key then current.
    dropped: AtomicUsize,
}

impl FakeKeys {
    fn new(base_url: String, header: KeyHeader) -> Arc<FakeKeys> {
        Self::answering(Ok(Arc::new(UpstreamKey { base_url, header })))
    }

    fn answering(answer: Result<Arc<UpstreamKey>, ProxyRefusal>) -> Arc<FakeKeys> {
        Arc::new(FakeKeys {
            answer: Mutex::new(answer),
            invalidated: AtomicUsize::new(0),
            dropped: AtomicUsize::new(0),
        })
    }

    fn set(&self, answer: Result<Arc<UpstreamKey>, ProxyRefusal>) {
        *self.answer.lock().unwrap() = answer;
    }

    fn invalidated(&self) -> usize {
        self.invalidated.load(Ordering::SeqCst)
    }
}

impl KeySource for FakeKeys {
    fn current(&self) -> Result<Arc<UpstreamKey>, ProxyRefusal> {
        self.answer.lock().unwrap().clone()
    }

    fn invalidate(&self, key: &Arc<UpstreamKey>) {
        self.invalidated.fetch_add(1, Ordering::SeqCst);
        if self
            .answer
            .lock()
            .unwrap()
            .as_ref()
            .is_ok_and(|current| Arc::ptr_eq(current, key))
        {
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }
}

fn api_key() -> KeyHeader {
    KeyHeader::XApiKey(Zeroizing::new(API_KEY.to_owned()))
}

fn limits() -> ProxyLimits {
    ProxyLimits {
        allow_http_loopback: true,
        ..ProxyLimits::default()
    }
}

async fn proxy_for(keys: &Arc<FakeKeys>, limits: ProxyLimits) -> KeyProxy {
    start(keys.clone(), limits).await.unwrap()
}

/// A plain client, as an agent would be: no system proxy, no redirects.
fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

fn url(proxy: &KeyProxy, target: &str) -> String {
    url_at(proxy.port(), target)
}

fn url_at(port: u16, target: &str) -> String {
    format!("http://127.0.0.1:{port}{target}")
}

/// The response head within `WAIT`, so a proxy that buffers fails rather
/// than hangs. GET for the models paths, POST for the rest.
async fn post(proxy: &KeyProxy, target: &str) -> reqwest::Response {
    let method = if target.starts_with("/v1/models") {
        Method::GET
    } else {
        Method::POST
    };
    let send = client()
        .request(method, url(proxy, target))
        .bearer_auth(proxy.token())
        .header("content-type", "application/json")
        .body(r#"{"model":"m","messages":[]}"#)
        .send();
    timeout(WAIT, send)
        .await
        .expect("no response head in time")
        .unwrap()
}

async fn assert_error(resp: reqwest::Response, status: u16, kind: &str) {
    assert_eq!(resp.status().as_u16(), status);
    assert_eq!(resp.headers()["content-type"], "application/json");
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["type"], "error");
    assert_eq!(body["error"]["type"], kind, "{body}");
    assert!(body["error"]["message"].is_string());
}

/// One raw HTTP/1.1 exchange read to the connection's end: the whole answer.
async fn raw_answer(port: u16, request: &str) -> String {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut answer))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&answer).into_owned()
}

/// The status code of [`raw_answer`].
async fn raw_status(port: u16, request: &str) -> u16 {
    let answer = raw_answer(port, request).await;
    answer
        .strip_prefix("HTTP/1.1 ")
        .and_then(|rest| rest.get(..3))
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("not an HTTP answer: {answer:?}"))
}

#[tokio::test]
async fn binds_loopback_with_a_fresh_token_per_proxy() {
    let up = Upstream::ok().await;
    let keys = FakeKeys::new(up.base(), api_key());
    let a = proxy_for(&keys, limits()).await;
    let b = proxy_for(&keys, limits()).await;
    assert_eq!(a.addr().ip(), Ipv4Addr::LOCALHOST);
    assert_ne!(a.port(), 0);
    assert_eq!(a.token().len(), 64);
    assert!(
        a.token()
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert_ne!(a.token(), b.token());
    assert_ne!(a.port(), b.port());
    let [(base_name, base), (token_name, token)] = agent_env(&a);
    assert_eq!(base_name, "ANTHROPIC_BASE_URL");
    assert_eq!(base, format!("http://127.0.0.1:{}", a.port()));
    assert_eq!(token_name, "ANTHROPIC_AUTH_TOKEN");
    assert_eq!(token, a.token());
}

#[tokio::test]
async fn a_missing_or_wrong_token_is_401_and_nothing_is_forwarded() {
    let up = Upstream::ok().await;
    let keys = FakeKeys::new(up.base(), api_key());
    let proxy = proxy_for(&keys, limits()).await;
    let token = proxy.token().to_owned();
    let wrong = [
        None,
        Some(("authorization", "Bearer wrong".to_owned())),
        Some(("authorization", format!("Bearer {}", &token[..63]))),
        Some(("authorization", format!("Bearer {token}0"))),
        Some(("authorization", format!("Basic {token}"))),
        Some(("authorization", token.clone())),
        Some(("x-api-key", "wrong".to_owned())),
        Some(("x-api-key", token.to_uppercase())),
    ];
    for header in wrong {
        let mut req = client().post(url(&proxy, "/v1/messages")).body("{}");
        if let Some((name, value)) = &header {
            req = req.header(*name, value);
        }
        assert_error(req.send().await.unwrap(), 401, "authentication_error").await;
    }
    assert!(up.seen().is_empty());

    for (name, value) in [
        ("authorization", format!("Bearer {token}")),
        ("authorization", format!("bearer {token}")),
        ("x-api-key", token.clone()),
    ] {
        let resp = client()
            .post(url(&proxy, "/v1/messages"))
            .header(name, value)
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }
    assert_eq!(up.seen().len(), 3);
}

#[tokio::test]
async fn a_foreign_host_header_is_refused() {
    let up = Upstream::ok().await;
    let keys = FakeKeys::new(up.base(), api_key());
    let proxy = proxy_for(&keys, limits()).await;
    let port = proxy.port();
    for host in [
        format!("evil.example:{port}"),
        format!("127.0.0.1:{}", port.wrapping_add(1)),
        format!("127.0.0.1:0{port}"),
        "127.0.0.1".to_owned(),
        format!("localhost.evil.example:{port}"),
        format!("[::1]:{port}"),
    ] {
        let resp = client()
            .get(url(&proxy, "/v1/models"))
            .header("host", host)
            .bearer_auth(proxy.token())
            .send()
            .await
            .unwrap();
        assert_error(resp, 403, "permission_error").await;
    }
    let no_host = format!(
        "GET /v1/models HTTP/1.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        proxy.token()
    );
    assert_eq!(raw_status(port, &no_host).await, 403);
    assert!(up.seen().is_empty());

    for host in [format!("localhost:{port}"), format!("LocalHost:{port}")] {
        let resp = client()
            .get(url(&proxy, "/v1/models"))
            .header("host", host)
            .bearer_auth(proxy.token())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }
    assert_eq!(up.seen().len(), 2);
}

#[tokio::test]
async fn an_api_key_goes_as_x_api_key_and_the_agents_auth_is_stripped() {
    let up = Upstream::ok().await;
    let keys = FakeKeys::new(format!("{}/gateway/anthropic/", up.base()), api_key());
    let proxy = proxy_for(&keys, limits()).await;
    let resp = client()
        .post(url(&proxy, "/v1/messages?beta=true"))
        .bearer_auth(proxy.token())
        .header("x-api-key", proxy.token())
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-beta", "a-beta,b-beta")
        .header("content-type", "application/json")
        .header("user-agent", "claude-cli/test")
        .header("x-custom", "kept")
        .header("connection", "keep-alive, x-hop")
        .header("x-hop", "dropped")
        .header("keep-alive", "timeout=5")
        .header("proxy-authorization", "Basic c2VjcmV0")
        .header("te", "trailers")
        .header("expect", "100-continue")
        .body(r#"{"model":"m"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let seen = up.seen();
    assert_eq!(seen.len(), 1);
    let s = &seen[0];
    assert_eq!(s.method, Method::POST);
    assert_eq!(s.target, "/gateway/anthropic/v1/messages?beta=true");
    let h = &s.headers;
    assert_eq!(h.get_all("x-api-key").iter().collect::<Vec<_>>(), [API_KEY]);
    assert!(h.get("authorization").is_none());
    assert_eq!(h["anthropic-version"], "2023-06-01");
    assert_eq!(h["anthropic-beta"], "a-beta,b-beta");
    assert_eq!(h["content-type"], "application/json");
    assert_eq!(h["user-agent"], "claude-cli/test");
    assert_eq!(h["x-custom"], "kept");
    assert_eq!(h["host"], up.addr.to_string());
    for gone in ["x-hop", "keep-alive", "proxy-authorization", "te", "expect"] {
        assert!(h.get(gone).is_none(), "{gone} forwarded");
    }
    let token = proxy.token();
    assert!(
        h.iter().all(|(_, v)| !v
            .as_bytes()
            .windows(token.len())
            .any(|w| w == token.as_bytes())),
        "the session token reached the upstream"
    );
}

#[tokio::test]
async fn an_auth_token_goes_as_bearer() {
    let up = Upstream::ok().await;
    let header = KeyHeader::Bearer(Zeroizing::new(AUTH_TOKEN.to_owned()));
    let keys = FakeKeys::new(up.base(), header);
    let proxy = proxy_for(&keys, limits()).await;
    let resp = client()
        .get(url(&proxy, "/v1/models"))
        .header("x-api-key", proxy.token())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let seen = up.seen();
    assert_eq!(seen[0].method, Method::GET);
    assert_eq!(seen[0].target, "/v1/models");
    let h = &seen[0].headers;
    assert_eq!(
        h.get_all("authorization").iter().collect::<Vec<_>>(),
        [format!("Bearer {AUTH_TOKEN}").as_str()]
    );
    assert!(h.get("x-api-key").is_none());
    // A GET without a body goes without one.
    assert!(h.get("transfer-encoding").is_none());
}

#[tokio::test]
async fn status_and_response_headers_pass_through_minus_hop_by_hop() {
    let up = Upstream::start(|_| async {
        Response::builder()
            .status(429)
            .header("request-id", "req_dummy")
            .header("retry-after", "7")
            .header("anthropic-ratelimit-requests-remaining", "0")
            .header("content-type", "application/json")
            .header("keep-alive", "timeout=5")
            .header("proxy-authenticate", "Basic")
            .header("connection", "x-up-hop")
            .header("x-up-hop", "dropped")
            .body(Body::from(
                r#"{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}"#,
            ))
            .unwrap()
    })
    .await;
    let keys = FakeKeys::new(up.base(), api_key());
    let proxy = proxy_for(&keys, limits()).await;
    let resp = post(&proxy, "/v1/messages").await;
    assert_eq!(resp.status(), 429);
    let h = resp.headers();
    assert_eq!(h["request-id"], "req_dummy");
    assert_eq!(h["retry-after"], "7");
    assert_eq!(h["anthropic-ratelimit-requests-remaining"], "0");
    for gone in ["keep-alive", "proxy-authenticate", "x-up-hop"] {
        assert!(h.get(gone).is_none(), "{gone} passed through");
    }
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["type"], "rate_limit_error");
    assert_eq!(keys.invalidated(), 0);
}

#[tokio::test]
async fn sse_flows_event_by_event() {
    let (release, released) = oneshot::channel::<()>();
    let released = Arc::new(Mutex::new(Some(released)));
    let up = Upstream::start(move |_| {
        let released = released.lock().unwrap().take();
        async move {
            let (mut tx, body) = Body::channel();
            tokio::spawn(async move {
                let _ = tx
                    .send_data(Bytes::from_static(b"event: message_start\ndata: {}\n\n"))
                    .await;
                if let Some(released) = released {
                    let _ = released.await;
                }
                let _ = tx
                    .send_data(Bytes::from_static(b"event: message_stop\ndata: {}\n\n"))
                    .await;
            });
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(body)
                .unwrap()
        }
    })
    .await;
    let keys = FakeKeys::new(up.base(), api_key());
    let proxy = proxy_for(&keys, limits()).await;
    let mut resp = post(&proxy, "/v1/messages").await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    let first = timeout(WAIT, resp.chunk())
        .await
        .expect("the first event arrives before the upstream sends the last")
        .unwrap()
        .unwrap();
    let first = String::from_utf8_lossy(&first).into_owned();
    assert!(first.contains("message_start"), "{first}");
    assert!(!first.contains("message_stop"));
    release.send(()).unwrap();
    let mut rest = Vec::new();
    while let Some(chunk) = timeout(WAIT, resp.chunk()).await.unwrap().unwrap() {
        rest.extend_from_slice(&chunk);
    }
    assert_eq!(rest, b"event: message_stop\ndata: {}\n\n");
}

#[tokio::test]
async fn a_large_body_streams_through() {
    let (got_first, first_seen) = oneshot::channel::<()>();
    let got_first = Arc::new(Mutex::new(Some(got_first)));
    let up = Upstream::start(move |req| {
        let mut got_first = got_first.lock().unwrap().take();
        async move {
            let mut body = req.into_body();
            let mut total = 0;
            while let Some(chunk) = body.data().await {
                total += chunk.unwrap().len();
                if total >= MIB
                    && let Some(tx) = got_first.take()
                {
                    let _ = tx.send(());
                }
            }
            Response::new(Body::from(total.to_string()))
        }
    })
    .await;
    let keys = FakeKeys::new(up.base(), api_key());
    let proxy = proxy_for(&keys, limits()).await;
    let (mut tx, body) = Body::channel();
    let send = client()
        .post(url(&proxy, "/v1/messages"))
        .bearer_auth(proxy.token())
        .body(reqwest::Body::from(body))
        .send();
    let resp = tokio::spawn(send);
    tx.send_data(vec![b'a'; MIB].into()).await.unwrap();
    timeout(WAIT, first_seen)
        .await
        .expect("the upstream reads the first MiB before the rest is sent")
        .unwrap();
    for _ in 0..3 {
        tx.send_data(vec![b'b'; MIB].into()).await.unwrap();
    }
    drop(tx);
    let resp = timeout(WAIT, resp).await.unwrap().unwrap().unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), (4 * MIB).to_string());
}

#[tokio::test]
async fn a_body_over_the_cap_is_413() {
    let up = Upstream::start(|req| async move {
        let mut body = req.into_body();
        while let Some(Ok(_)) = body.data().await {}
        Response::new(Body::from("{}"))
    })
    .await;
    let keys = FakeKeys::new(up.base(), api_key());
    let small = ProxyLimits {
        max_body_bytes: 1024,
        ..limits()
    };
    let proxy = proxy_for(&keys, small).await;

    // Declared: refused before anything is forwarded.
    let resp = client()
        .post(url(&proxy, "/v1/messages"))
        .bearer_auth(proxy.token())
        .body(vec![b'x'; 1025])
        .send()
        .await
        .unwrap();
    assert_error(resp, 413, "request_too_large").await;
    assert!(up.seen().is_empty());

    // At the cap exactly: forwarded.
    let resp = client()
        .post(url(&proxy, "/v1/messages"))
        .bearer_auth(proxy.token())
        .body(vec![b'x'; 1024])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Chunked: cut off once past the cap.
    let (mut tx, body) = Body::channel();
    tokio::spawn(async move {
        for _ in 0..8 {
            if tx.send_data(vec![b'y'; 512].into()).await.is_err() {
                break;
            }
        }
    });
    let resp = client()
        .post(url(&proxy, "/v1/messages"))
        .bearer_auth(proxy.token())
        .body(reqwest::Body::from(body))
        .send()
        .await
        .unwrap();
    assert_error(resp, 413, "request_too_large").await;
}

#[tokio::test]
async fn a_redirect_is_passed_back_not_followed() {
    let up = Upstream::start(|_| async {
        Response::builder()
            .status(307)
            .header("location", "http://127.0.0.1:9/elsewhere")
            .body(Body::empty())
            .unwrap()
    })
    .await;
    let keys = FakeKeys::new(up.base(), api_key());
    let proxy = proxy_for(&keys, limits()).await;
    let resp = post(&proxy, "/v1/messages").await;
    assert_eq!(resp.status(), 307);
    assert_eq!(resp.headers()["location"], "http://127.0.0.1:9/elsewhere");
    assert_eq!(up.seen().len(), 1);
}

#[tokio::test]
async fn only_allowed_paths_are_forwarded() {
    let up = Upstream::ok().await;
    let keys = FakeKeys::new(up.base(), api_key());
    let proxy = proxy_for(&keys, limits()).await;
    for target in [
        "/",
        "/v1/complete",
        "/v1/messages/batches",
        "/v1/messages/",
        "/v1/models/",
        "/v1/models/a/b",
        "/v1/models/%41",
        "/api/hello",
        "/v1/MESSAGES",
    ] {
        assert_error(post(&proxy, target).await, 404, "not_found_error").await;
    }
    for target in [
        "/v1/models/../messages",
        "/v1/models/./x",
        "/v1/models/%2e%2e",
        "//v1/messages",
    ] {
        let request = format!(
            "POST {target} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n",
            proxy.port(),
            proxy.token()
        );
        assert_eq!(raw_status(proxy.port(), &request).await, 404, "{target}");
    }
    let absolute = format!(
        "GET http://127.0.0.1:{0}/v1/models HTTP/1.1\r\nHost: 127.0.0.1:{0}\r\n\
         Authorization: Bearer {1}\r\nConnection: close\r\n\r\n",
        proxy.port(),
        proxy.token()
    );
    assert_eq!(raw_status(proxy.port(), &absolute).await, 404);
    assert!(up.seen().is_empty());

    for target in [
        "/v1/messages",
        "/v1/messages?beta=true",
        "/v1/messages/count_tokens?beta=true",
        "/v1/models",
        "/v1/models/claude-sonnet-4-5@20250929",
    ] {
        assert_eq!(post(&proxy, target).await.status(), 200, "{target}");
    }
    let seen: Vec<_> = up.seen().into_iter().map(|s| s.target).collect();
    assert_eq!(
        seen,
        [
            "/v1/messages",
            "/v1/messages?beta=true",
            "/v1/messages/count_tokens?beta=true",
            "/v1/models",
            "/v1/models/claude-sonnet-4-5@20250929",
        ]
    );
}

#[tokio::test]
async fn path_rules_are_configurable_and_checked() {
    let up = Upstream::ok().await;
    let keys = FakeKeys::new(up.base(), api_key());
    let custom = ProxyLimits {
        allowed_paths: vec!["/v1/messages/batches".into(), "/v1/files/*".into()],
        ..limits()
    };
    let proxy = proxy_for(&keys, custom).await;
    assert_eq!(post(&proxy, "/v1/messages/batches").await.status(), 200);
    assert_eq!(post(&proxy, "/v1/files/file_01").await.status(), 200);
    assert_eq!(post(&proxy, "/v1/messages").await.status(), 404);

    for bad in [
        "v1/messages",
        "/",
        "/v1//x",
        "/v1/../x",
        "/v1/*/x",
        "/v1/x*",
        "/v1/%41",
        "",
    ] {
        let rules = ProxyLimits {
            allowed_paths: vec![bad.into()],
            ..limits()
        };
        assert!(start(keys.clone(), rules).await.is_err(), "{bad:?}");
    }
    let zero = ProxyLimits {
        max_connections: 0,
        ..limits()
    };
    assert!(start(keys.clone(), zero).await.is_err());
}

#[tokio::test]
async fn key_source_refusals_map_to_anthropic_errors() {
    let cases = [
        (ProxyRefusal::NoKey, 401, "authentication_error", "no_key"),
        (
            ProxyRefusal::NoGrant,
            403,
            "permission_error",
            "cred_no_grant",
        ),
        (
            ProxyRefusal::Integrity,
            403,
            "permission_error",
            "cred_integrity",
        ),
        (ProxyRefusal::Locked, 503, "api_error", "cred_locked"),
        (
            ProxyRefusal::Unavailable,
            503,
            "api_error",
            "cred_unavailable",
        ),
    ];
    for (refusal, status, kind, code) in cases {
        let keys = FakeKeys::answering(Err(refusal));
        let proxy = proxy_for(&keys, limits()).await;
        let resp = post(&proxy, "/v1/messages").await;
        assert_eq!(resp.status().as_u16(), status);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["type"], kind);
        let message = body["error"]["message"].as_str().unwrap();
        assert!(message.starts_with(&format!("{code}:")), "{message}");
        assert_eq!(keys.invalidated(), 0);
    }
}

#[tokio::test]
async fn an_upstream_401_invalidates_once_and_passes_through() {
    let unauthorized =
        r#"{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}"#;
    let up = Upstream::start(move |req| async move {
        if req.uri().path() == "/v1/models" {
            return Response::new(Body::from("{}"));
        }
        Response::builder()
            .status(401)
            .header("request-id", "req_401")
            .body(Body::from(unauthorized))
            .unwrap()
    })
    .await;
    let keys = FakeKeys::new(up.base(), api_key());
    let proxy = proxy_for(&keys, limits()).await;
    let resp = post(&proxy, "/v1/messages").await;
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.headers()["request-id"], "req_401");
    assert_eq!(resp.text().await.unwrap(), unauthorized);
    assert_eq!(keys.invalidated(), 1);
    assert_eq!(up.seen().len(), 1, "not retried");

    assert_eq!(post(&proxy, "/v1/models").await.status(), 200);
    assert_eq!(keys.invalidated(), 1);
    // More 401s within 10 s don't invalidate again.
    assert_eq!(post(&proxy, "/v1/messages").await.status(), 401);
    assert_eq!(post(&proxy, "/v1/messages").await.status(), 401);
    assert_eq!(keys.invalidated(), 1);
    assert_eq!(keys.dropped.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_key_of_the_wrong_form_is_refused_before_a_request_goes() {
    let up = Upstream::ok().await;
    let long = "k".repeat(4097);
    let bad = [
        "sk-dummy\r\nx-injected: 1",
        "sk-dummy\nx-injected: 1",
        "sk dummy",
        "sk-dümmy",
        "sk-dummy\x7f",
        "",
        long.as_str(),
    ];
    for key in bad {
        for header in [
            KeyHeader::XApiKey(Zeroizing::new(key.to_owned())),
            KeyHeader::Bearer(Zeroizing::new(key.to_owned())),
        ] {
            let keys = FakeKeys::new(up.base(), header);
            let proxy = proxy_for(&keys, limits()).await;
            let resp = post(&proxy, "/v1/messages").await;
            assert_eq!(resp.status(), 403, "{key:?}");
            let body: serde_json::Value = resp.json().await.unwrap();
            let message = body["error"]["message"].as_str().unwrap();
            assert!(message.starts_with("no_key: key_invalid"), "{message}");
        }
    }
    assert!(up.seen().is_empty());

    // The bounds themselves are fine.
    let edge = "k".repeat(4096);
    for key in ["a", "~!", edge.as_str()] {
        let keys = FakeKeys::new(up.base(), KeyHeader::Bearer(Zeroizing::new(key.into())));
        let proxy = proxy_for(&keys, limits()).await;
        assert_eq!(post(&proxy, "/v1/messages").await.status(), 200);
    }
}

/// The source to change and the key to change it to.
type Swap = (Arc<FakeKeys>, Arc<UpstreamKey>);

#[tokio::test]
async fn a_401_for_an_old_key_names_that_key_not_the_new_one() {
    let slot: Arc<Mutex<Option<Swap>>> = Arc::default();
    let swap = slot.clone();
    let up = Upstream::start(move |_| {
        // The source gets a new key while the request is in flight.
        if let Some((keys, new)) = swap.lock().unwrap().take() {
            keys.set(Ok(new));
        }
        async {
            Response::builder()
                .status(401)
                .body(Body::from("{}"))
                .unwrap()
        }
    })
    .await;
    let keys = FakeKeys::new(up.base(), api_key());
    let fresh = Arc::new(UpstreamKey {
        base_url: up.base(),
        header: KeyHeader::XApiKey(Zeroizing::new("sk-ant-dummy-new".to_owned())),
    });
    *slot.lock().unwrap() = Some((keys.clone(), fresh.clone()));
    let proxy = proxy_for(&keys, limits()).await;
    assert_eq!(post(&proxy, "/v1/messages").await.status(), 401);
    assert_eq!(keys.invalidated(), 0, "a stale 401 invalidated");
    assert_eq!(
        keys.dropped.load(Ordering::SeqCst),
        0,
        "the new key dropped"
    );
    assert!(Arc::ptr_eq(
        keys.answer.lock().unwrap().as_ref().unwrap(),
        &fresh
    ));
}

#[tokio::test]
async fn only_the_right_methods_reach_the_upstream() {
    let up = Upstream::ok().await;
    let keys = FakeKeys::new(up.base(), api_key());
    let proxy = proxy_for(&keys, limits()).await;
    let port = proxy.port();
    let token = proxy.token().to_owned();
    let all = [
        "GET", "POST", "PUT", "DELETE", "TRACE", "OPTIONS", "HEAD", "PATCH",
    ];
    for (target, allow) in [
        ("/v1/messages", "POST"),
        ("/v1/messages/count_tokens", "POST"),
        ("/v1/models", "GET"),
        ("/v1/models/claude-x", "GET"),
    ] {
        for method in all.into_iter().filter(|m| *m != allow) {
            let request = format!(
                "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                 Authorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let answer = raw_answer(port, &request).await;
            assert!(
                answer.starts_with("HTTP/1.1 405"),
                "{method} {target}: {answer}"
            );
            let lower = answer.to_ascii_lowercase();
            assert!(
                lower.contains(&format!("allow: {}", allow.to_ascii_lowercase())),
                "{answer}"
            );
            assert!(lower.contains("connection: close"), "{answer}");
        }
    }
    assert!(up.seen().is_empty(), "a refused method was forwarded");
    assert_eq!(post(&proxy, "/v1/messages").await.status(), 200);
    assert_eq!(post(&proxy, "/v1/models").await.status(), 200);
    assert_eq!(up.seen().len(), 2);
}

#[tokio::test]
async fn refusals_close_the_connection() {
    let up = Upstream::ok().await;
    let keys = FakeKeys::new(up.base(), api_key());
    let small = ProxyLimits {
        max_body_bytes: 8,
        ..limits()
    };
    let proxy = proxy_for(&keys, small).await;
    let port = proxy.port();
    let token = proxy.token();
    let auth = format!("Authorization: Bearer {token}\r\n");
    let requests = [
        (
            403,
            format!("GET /v1/models HTTP/1.1\r\nHost: evil:{port}\r\n\r\n"),
        ),
        (
            401,
            format!("GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        ),
        (
            404,
            format!("GET /x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth}\r\n"),
        ),
        (
            405,
            format!("PUT /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth}\r\n"),
        ),
        (
            413,
            format!(
                "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth}\
                 Content-Length: 99\r\n\r\n"
            ),
        ),
    ];
    for (status, request) in requests {
        // No `Connection: close` from the client: the proxy's own ends it.
        let answer = raw_answer(port, &request).await;
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status}")),
            "{answer}"
        );
        assert!(
            answer.to_ascii_lowercase().contains("connection: close"),
            "{answer}"
        );
    }
}

fn test_shared(keys: &Arc<FakeKeys>, port: u16) -> Shared {
    Shared {
        src: keys.clone(),
        token: Zeroizing::new(String::new()),
        port,
        paths: Vec::new(),
        limits: limits(),
        client: Mutex::new(Pooled {
            client: client(),
            key: None,
        }),
        invalidated_at: Mutex::new(None),
    }
}

#[tokio::test]
async fn invalidations_are_spaced_by_the_gap() {
    assert_eq!(INVALIDATE_GAP, Duration::from_secs(10));
    let keys = FakeKeys::new("https://api.anthropic.com".into(), api_key());
    let shared = test_shared(&keys, 1);
    assert!(shared.invalidation_due());
    assert!(!shared.invalidation_due());
    *shared.invalidated_at.lock().unwrap() = Some(std::time::Instant::now() - INVALIDATE_GAP);
    assert!(shared.invalidation_due());
}

#[tokio::test]
async fn the_client_is_rebuilt_when_the_key_changes_or_goes() {
    let keys = FakeKeys::new("https://api.anthropic.com".into(), api_key());
    let shared = test_shared(&keys, 1);
    let first = keys.current().unwrap();
    assert!(shared.client_for(Some(&first)).is_some());
    let built = shared.client.lock().unwrap().key.clone().unwrap();
    assert!(Weak::ptr_eq(&built, &Arc::downgrade(&first)));
    // The same key keeps its client; another one, or none, rebuilds.
    assert!(shared.client_for(Some(&first)).is_some());
    let second = Arc::new(UpstreamKey {
        base_url: "https://api.anthropic.com".into(),
        header: api_key(),
    });
    assert!(shared.client_for(Some(&second)).is_some());
    let built = shared.client.lock().unwrap().key.clone().unwrap();
    assert!(Weak::ptr_eq(&built, &Arc::downgrade(&second)));
    assert!(shared.client_for(None).is_some());
    assert!(shared.client.lock().unwrap().key.is_none());
    // It holds no strong count: a key's memory goes with its last owner.
    assert_eq!(Arc::strong_count(&second), 1);
    assert_eq!(Arc::strong_count(&first), 2);
}

#[tokio::test]
async fn the_head_timeout_is_a_504() {
    let up = Upstream::start(|_| async {
        sleep(Duration::from_secs(30)).await;
        Response::new(Body::empty())
    })
    .await;
    let keys = FakeKeys::new(up.base(), api_key());
    let quick = ProxyLimits {
        idle_timeout: Duration::from_millis(300),
        ..limits()
    };
    let proxy = proxy_for(&keys, quick).await;
    assert_error(post(&proxy, "/v1/messages").await, 504, "api_error").await;
}

#[tokio::test]
async fn a_slow_upload_is_not_a_head_timeout() {
    // The body takes longer in total than `idle_timeout`, each gap within
    // it, and the upstream answers only once it has read it all.
    let up = Upstream::start(|req| async move {
        let mut body = req.into_body();
        while let Some(Ok(_)) = body.data().await {}
        Response::new(Body::from("{}"))
    })
    .await;
    let keys = FakeKeys::new(up.base(), api_key());
    let quick = ProxyLimits {
        idle_timeout: Duration::from_millis(600),
        ..limits()
    };
    let proxy = proxy_for(&keys, quick).await;
    let (mut tx, body) = Body::channel();
    tokio::spawn(async move {
        for _ in 0..4 {
            sleep(Duration::from_millis(300)).await;
            if tx.send_data(Bytes::from_static(b"x")).await.is_err() {
                break;
            }
        }
    });
    let sent = client()
        .post(url(&proxy, "/v1/messages"))
        .bearer_auth(proxy.token())
        .body(reqwest::Body::from(body))
        .send();
    let resp = timeout(WAIT, sent).await.unwrap().unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn a_stalled_request_body_is_cut() {
    let up = Upstream::start(|req| async move {
        let mut body = req.into_body();
        while let Some(Ok(_)) = body.data().await {}
        Response::new(Body::from("{}"))
    })
    .await;
    let keys = FakeKeys::new(up.base(), api_key());
    let quick = ProxyLimits {
        idle_timeout: Duration::from_millis(300),
        ..limits()
    };
    let proxy = proxy_for(&keys, quick).await;
    let (mut tx, body) = Body::channel();
    tx.send_data(Bytes::from_static(b"{")).await.unwrap();
    // `tx` stays open and silent.
    let sent = client()
        .post(url(&proxy, "/v1/messages"))
        .bearer_auth(proxy.token())
        .body(reqwest::Body::from(body))
        .send();
    let resp = timeout(WAIT, sent)
        .await
        .expect("the stall isn't cut")
        .unwrap();
    assert_error(resp, 502, "api_error").await;
    drop(tx);
}

#[tokio::test]
async fn a_stalled_response_body_is_cut() {
    let up = Upstream::start(|_| async {
        let (mut tx, body) = Body::channel();
        tokio::spawn(async move {
            let _ = tx.send_data(Bytes::from_static(b"partial")).await;
            sleep(Duration::from_secs(30)).await;
            drop(tx);
        });
        Response::new(body)
    })
    .await;
    let keys = FakeKeys::new(up.base(), api_key());
    let quick = ProxyLimits {
        idle_timeout: Duration::from_millis(300),
        ..limits()
    };
    let proxy = proxy_for(&keys, quick).await;
    let mut resp = post(&proxy, "/v1/messages").await;
    assert_eq!(resp.status(), 200);
    let first = timeout(WAIT, resp.chunk()).await.unwrap().unwrap().unwrap();
    assert_eq!(&first[..], b"partial");
    let next = timeout(WAIT, resp.chunk())
        .await
        .expect("the stall isn't cut");
    assert!(next.is_err(), "{next:?}");
}

#[tokio::test]
async fn an_unreachable_upstream_is_a_502() {
    // Port 1: nothing listens there, and no test can bind it (a listener
    // bound and dropped frees its port for another test's upstream; a
    // socket bound and never listening refuses on Linux, but macOS drops
    // the connection attempt, so the request hangs).
    let keys = FakeKeys::new("http://127.0.0.1:1".to_string(), api_key());
    let proxy = proxy_for(&keys, limits()).await;
    assert_error(post(&proxy, "/v1/messages").await, 502, "api_error").await;
}

#[tokio::test]
async fn two_host_headers_are_refused() {
    let up = Upstream::ok().await;
    let keys = FakeKeys::new(up.base(), api_key());
    let proxy = proxy_for(&keys, limits()).await;
    let port = proxy.port();
    for hosts in [
        format!("Host: 127.0.0.1:{port}\r\nHost: 127.0.0.1:{port}\r\n"),
        format!("Host: evil.example\r\nHost: 127.0.0.1:{port}\r\n"),
    ] {
        let request = format!(
            "GET /v1/models HTTP/1.1\r\n{hosts}Authorization: Bearer {}\r\n\
             Connection: close\r\n\r\n",
            proxy.token()
        );
        assert_eq!(raw_status(port, &request).await, 403);
    }
    assert!(up.seen().is_empty());
}

#[test]
fn a_length_beside_a_transfer_coding_is_dropped() {
    let mut h = HeaderMap::new();
    h.insert(
        header::TRANSFER_ENCODING,
        HeaderValue::from_static("chunked"),
    );
    h.insert(header::CONTENT_LENGTH, HeaderValue::from_static("5"));
    h.insert("x-kept", HeaderValue::from_static("1"));
    let out = forwardable(&h);
    assert!(out.get(header::CONTENT_LENGTH).is_none());
    assert!(out.get(header::TRANSFER_ENCODING).is_none());
    assert!(out.get("x-kept").is_some());
    assert_eq!(declared_length(&h), None);
    h.remove(header::TRANSFER_ENCODING);
    assert_eq!(declared_length(&h), Some(5));
    assert!(forwardable(&h).get(header::CONTENT_LENGTH).is_some());
}

#[tokio::test]
async fn a_base_url_that_is_not_https_is_refused() {
    let up = Upstream::ok().await;
    let strict = ProxyLimits {
        allow_http_loopback: false,
        ..ProxyLimits::default()
    };
    let keys = FakeKeys::new(up.base(), api_key());
    let proxy = proxy_for(&keys, strict).await;
    let resp = post(&proxy, "/v1/messages").await;
    assert_eq!(resp.status(), 403);
    let body: serde_json::Value = resp.json().await.unwrap();
    let message = body["error"]["message"].as_str().unwrap();
    assert!(message.starts_with("no_key: base_url_invalid"), "{message}");
    assert!(up.seen().is_empty());

    let base = |url: &str, loopback| upstream_url(url, "/v1/messages?beta=true", loopback);
    for refused in [
        "http://api.anthropic.com",
        "http://example.com",
        "ftp://127.0.0.1",
        "https://user:pass@api.anthropic.com",
        "https://user@api.anthropic.com",
        "https://api.anthropic.com/?q=1",
        "https://api.anthropic.com/#f",
        "data:text/plain,hello",
        "not a url",
        "",
        "https://[::1/x",
        "https://[::1]/x",
        "https://10.0.0.1/v1",
        "https://127.0.0.1",
        "https://-/",
        "https://a..b",
        "https://a.b./",
        "https://a.b.:443/",
        "https://-a.example",
        "https://a-.example",
        "https://example.com:0",
        "https://example.com:65536",
        "https://example.com:",
        "https://h:0443",
        "https://0x7f000001",
        "https://0x7f.0x0.0x0.0x1",
        "https://0x",
        "https://example.com:8x",
        "https://exa mple.com",
        "https://example.com/a b",
        "https://example.com/é",
        "https://example.com\\@evil",
        "https://example.com/a?b",
        "https://example.com/a#b",
        "https://1.2.3.4.5",
    ] {
        assert!(base(refused, true).is_none(), "{refused}");
    }
    assert!(base("http://127.0.0.1:1", false).is_none());
    let long_path = format!("https://example.com/{}", "a".repeat(2048 - 20));
    assert_eq!(long_path.len(), 2048);
    assert!(base_url_ok(&long_path));
    assert!(!base_url_ok(&format!("{long_path}a")));
    let label63 = "a".repeat(63);
    assert!(base_url_ok(&format!("https://{label63}.example")));
    assert!(!base_url_ok(&format!("https://{label63}a.example")));
    assert!(base_url_ok("https://api.anthropic.com:8443/gw/x"));
    assert!(base_url_ok("https://GW-1.Example.COM"));
    assert!(base_url_ok("https://a.b2"));
    let joined = |url| base(url, true).map(|u| u.to_string());
    assert_eq!(
        joined("https://api.anthropic.com").as_deref(),
        Some("https://api.anthropic.com/v1/messages?beta=true")
    );
    assert_eq!(
        joined("https://gw.example/team/anthropic/").as_deref(),
        Some("https://gw.example/team/anthropic/v1/messages?beta=true")
    );
    assert_eq!(
        joined("http://localhost:8080/x").as_deref(),
        Some("http://localhost:8080/x/v1/messages?beta=true")
    );
}

#[tokio::test]
async fn connections_beyond_the_cap_wait() {
    let up = Upstream::ok().await;
    let keys = FakeKeys::new(up.base(), api_key());
    let one = ProxyLimits {
        max_connections: 1,
        ..limits()
    };
    let proxy = proxy_for(&keys, one).await;
    let port = proxy.port();
    let request = format!(
        "GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\n\r\n",
        proxy.token()
    );
    // The holder's answered request proves it owns the only slot, and its
    // keep-alive connection keeps it.
    let mut holder = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    holder.write_all(request.as_bytes()).await.unwrap();
    let mut buf = [0u8; 1024];
    let n = timeout(WAIT, holder.read(&mut buf)).await.unwrap().unwrap();
    assert!(buf[..n].starts_with(b"HTTP/1.1 200"));

    let mut waiting = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    waiting.write_all(request.as_bytes()).await.unwrap();
    let early = timeout(Duration::from_secs(1), waiting.read(&mut buf)).await;
    assert!(early.is_err(), "served beyond the connection cap");
    drop(holder);
    let n = timeout(WAIT, waiting.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(buf[..n].starts_with(b"HTTP/1.1 200"));
}

#[tokio::test]
async fn dropping_the_proxy_stops_accepting() {
    let up = Upstream::ok().await;
    let keys = FakeKeys::new(up.base(), api_key());
    let proxy = proxy_for(&keys, limits()).await;
    let port = proxy.port();
    assert_eq!(post(&proxy, "/v1/models").await.status(), 200);
    drop(proxy);
    let deadline = Instant::now() + WAIT;
    while TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .is_ok()
    {
        assert!(Instant::now() < deadline, "still accepting after drop");
        sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn shutdown_closes_the_listener_and_open_streams() {
    let up = Upstream::start(|_| async {
        let (mut tx, body) = Body::channel();
        tokio::spawn(async move {
            let _ = tx.send_data(Bytes::from_static(b"event: ping\n\n")).await;
            // Never finishes on its own.
            sleep(Duration::from_secs(3600)).await;
            drop(tx);
        });
        Response::new(body)
    })
    .await;
    let keys = FakeKeys::new(up.base(), api_key());
    let proxy = proxy_for(&keys, limits()).await;
    let port = proxy.port();
    let mut resp = post(&proxy, "/v1/messages").await;
    let first = timeout(WAIT, resp.chunk()).await.unwrap().unwrap().unwrap();
    assert_eq!(&first[..], b"event: ping\n\n");
    proxy.shutdown().await;
    assert!(
        TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_err()
    );
    let next = timeout(WAIT, resp.chunk())
        .await
        .expect("the open stream ends with the proxy");
    assert!(!matches!(next, Ok(Some(_))));
}

#[tokio::test]
async fn debug_output_holds_no_secret() {
    let key = UpstreamKey {
        base_url: "https://user:hunter2@gw.example/anthropic".into(),
        header: api_key(),
    };
    let bearer = KeyHeader::Bearer(Zeroizing::new(AUTH_TOKEN.to_owned()));
    let printed = format!("{key:?} {bearer:?} {:?}", api_key());
    for secret in [API_KEY, AUTH_TOKEN, "hunter2", "user"] {
        assert!(!printed.contains(secret), "{printed}");
    }
    assert!(printed.contains("https://gw.example"));
    assert!(!printed.contains("/anthropic"), "{printed}");

    let keys = FakeKeys::new("https://api.anthropic.com".into(), api_key());
    let proxy = proxy_for(&keys, limits()).await;
    let printed = format!("{proxy:?} {:?}", limits());
    assert!(!printed.contains(proxy.token()), "{printed}");
    assert!(printed.contains(&proxy.port().to_string()));
}

#[tokio::test]
async fn an_upstream_that_stops_reading_a_body_is_a_504() {
    let up = Upstream::start(|_| async {
        // Never reads the body.
        sleep(Duration::from_secs(60)).await;
        Response::new(Body::empty())
    })
    .await;
    let keys = FakeKeys::new(up.base(), api_key());
    let quick = ProxyLimits {
        idle_timeout: Duration::from_millis(500),
        max_body_bytes: 1 << 30,
        ..limits()
    };
    let proxy = proxy_for(&keys, quick).await;
    let (mut tx, body) = Body::channel();
    tokio::spawn(async move {
        for _ in 0..256 {
            if tx.send_data(vec![b'z'; MIB].into()).await.is_err() {
                break;
            }
        }
    });
    let sent = client()
        .post(url(&proxy, "/v1/messages"))
        .bearer_auth(proxy.token())
        .body(reqwest::Body::from(body))
        .send();
    let resp = timeout(WAIT, sent)
        .await
        .expect("no timeout applied")
        .unwrap();
    assert_error(resp, 504, "api_error").await;
}

#[tokio::test]
async fn a_stale_401_does_not_spend_the_gap() {
    let slot: Arc<Mutex<Option<Swap>>> = Arc::default();
    let swap = slot.clone();
    let up = Upstream::start(move |_| {
        if let Some((keys, new)) = swap.lock().unwrap().take() {
            keys.set(Ok(new));
        }
        async {
            Response::builder()
                .status(401)
                .body(Body::from("{}"))
                .unwrap()
        }
    })
    .await;
    let keys = FakeKeys::new(up.base(), api_key());
    let fresh = Arc::new(UpstreamKey {
        base_url: up.base(),
        header: KeyHeader::XApiKey(Zeroizing::new("sk-ant-dummy-new".to_owned())),
    });
    *slot.lock().unwrap() = Some((keys.clone(), fresh));
    let proxy = proxy_for(&keys, limits()).await;
    // The first 401 is for the old key: no invalidation, no gap spent.
    assert_eq!(post(&proxy, "/v1/messages").await.status(), 401);
    assert_eq!(keys.invalidated(), 0);
    // The second is for the current key.
    assert_eq!(post(&proxy, "/v1/messages").await.status(), 401);
    assert_eq!(keys.invalidated(), 1);
    assert_eq!(keys.dropped.load(Ordering::SeqCst), 1);
}

// ── Codex's proxy (`Api::OpenAi`): OpenAI's Responses API ──

const OPENAI_KEY: &str = "sk-openai-dummy-proxy-0001";

fn openai_limits() -> ProxyLimits {
    ProxyLimits {
        allow_http_loopback: true,
        ..ProxyLimits::for_api(Api::OpenAi)
    }
}

fn openai_key() -> KeyHeader {
    KeyHeader::Bearer(Zeroizing::new(OPENAI_KEY.to_owned()))
}

/// Codex's request as its custom provider sends it: `POST
/// {base_url}/responses` with `Accept: text/event-stream` and the session
/// token as a bearer token.
async fn responses(proxy: &KeyProxy, target: &str, token: &str) -> reqwest::Response {
    let send = client()
        .post(url(proxy, target))
        .bearer_auth(token)
        .header("accept", "text/event-stream")
        .header("content-type", "application/json")
        .body(r#"{"model":"gpt-5","input":[],"stream":true}"#)
        .send();
    timeout(WAIT, send)
        .await
        .expect("no response head in time")
        .unwrap()
}

async fn assert_openai_error(resp: reqwest::Response, status: u16, code: &str) {
    assert_eq!(resp.status().as_u16(), status);
    assert_eq!(resp.headers()["content-type"], "application/json");
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body.get("type").is_none(), "{body}");
    assert_eq!(body["error"]["code"], code, "{body}");
    assert!(body["error"]["type"].is_string(), "{body}");
    assert!(body["error"]["message"].is_string(), "{body}");
}

/// Codex's base URL and token: `http://127.0.0.1:<port>/v1` (Codex posts
/// to `/responses` under it) and the token in `CODEX_ATEM_PROXY_TOKEN`;
/// OpenAI's paths by default.
#[tokio::test]
async fn codex_gets_the_proxy_as_its_provider() {
    let up = Upstream::ok().await;
    let keys = FakeKeys::new(up.base(), openai_key());
    let proxy = proxy_for(&keys, openai_limits()).await;
    assert_eq!(
        codex_base_url(&proxy),
        format!("http://127.0.0.1:{}/v1", proxy.port())
    );
    let (name, token) = codex_env(&proxy);
    assert_eq!(
        (name, token.as_str()),
        ("CODEX_ATEM_PROXY_TOKEN", proxy.token())
    );
    assert_eq!(
        ProxyLimits::for_api(Api::OpenAi).allowed_paths,
        ["/v1/responses", "/v1/memories/trace_summarize"]
    );
    assert_eq!(ProxyLimits::default().api, Api::Anthropic);
}

/// The real OpenAI key goes upstream as `Authorization: Bearer`, in place
/// of the session token (never an `x-api-key`), to the key's base URL,
/// which holds its `/v1` as OpenAI's SDKs take it (here a gateway's
/// `…/openai/v1`): the agent's `/v1/responses` goes to `<base>/responses`;
/// the SSE stream flows event by event.
#[tokio::test]
async fn codex_s_responses_go_with_the_real_key_and_stream() {
    let (release, released) = oneshot::channel::<()>();
    let released = Arc::new(Mutex::new(Some(released)));
    let up = Upstream::start(move |_| {
        let released = released.lock().unwrap().take();
        async move {
            let (mut tx, body) = Body::channel();
            tokio::spawn(async move {
                let _ = tx
                    .send_data(Bytes::from_static(b"event: response.created\ndata: {}\n\n"))
                    .await;
                if let Some(released) = released {
                    let _ = released.await;
                }
                let _ = tx
                    .send_data(Bytes::from_static(
                        b"event: response.completed\ndata: {}\n\n",
                    ))
                    .await;
            });
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(body)
                .unwrap()
        }
    })
    .await;
    let keys = FakeKeys::new(format!("{}/openai/v1", up.base()), openai_key());
    let proxy = proxy_for(&keys, openai_limits()).await;
    let mut resp = responses(&proxy, "/v1/responses", proxy.token()).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    let first = timeout(WAIT, resp.chunk()).await.unwrap().unwrap().unwrap();
    let first = String::from_utf8_lossy(&first).into_owned();
    assert!(first.contains("response.created"), "{first}");
    assert!(!first.contains("response.completed"));
    release.send(()).unwrap();
    let mut rest = Vec::new();
    while let Some(chunk) = timeout(WAIT, resp.chunk()).await.unwrap().unwrap() {
        rest.extend_from_slice(&chunk);
    }
    assert_eq!(rest, b"event: response.completed\ndata: {}\n\n");
    let seen = up.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, Method::POST);
    assert_eq!(seen[0].target, "/openai/v1/responses");
    let h = &seen[0].headers;
    assert_eq!(
        h.get_all("authorization").iter().collect::<Vec<_>>(),
        [format!("Bearer {OPENAI_KEY}").as_str()]
    );
    assert!(h.get("x-api-key").is_none());
    assert_eq!(h["accept"], "text/event-stream");
    // Codex's memories (only with its feature on): forwarded too.
    let resp = responses(&proxy, "/v1/memories/trace_summarize", proxy.token()).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(up.seen()[1].target, "/openai/v1/memories/trace_summarize");
}

/// What Codex's proxy refuses, in OpenAI's error shape, nothing forwarded:
/// a wrong token (401), a WebSocket upgrade (426, so Codex falls back to
/// HTTP at once; after the token check), any other path (404: Anthropic's
/// too), another method (405, `Allow: POST`), a refused key (#237's code).
#[tokio::test]
async fn codex_s_proxy_refuses_in_openai_s_shape() {
    let up = Upstream::ok().await;
    let keys = FakeKeys::new(up.base(), openai_key());
    let proxy = proxy_for(&keys, openai_limits()).await;
    assert_openai_error(
        responses(&proxy, "/v1/responses", "not-the-token").await,
        401,
        "invalid_session_token",
    )
    .await;
    let upgrade = |token: String| {
        client()
            .get(url(&proxy, "/v1/responses"))
            .bearer_auth(token)
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("openai-beta", "responses_websockets=2026-02-06")
            .send()
    };
    let resp = timeout(WAIT, upgrade(proxy.token().to_owned()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.headers()["connection"], "close");
    assert_openai_error(resp, 426, "websocket_not_supported").await;
    let resp = timeout(WAIT, upgrade("wrong".into()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), 401, "the token first");
    for target in [
        "/v1/messages",
        "/v1/models",
        "/v1/chat/completions",
        "/v1/responses/x",
    ] {
        assert_openai_error(
            responses(&proxy, target, proxy.token()).await,
            404,
            "not_found",
        )
        .await;
    }
    let resp = client()
        .get(url(&proxy, "/v1/responses"))
        .bearer_auth(proxy.token())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.headers()["allow"], "POST");
    assert_openai_error(resp, 405, "method_not_allowed").await;
    assert!(up.seen().is_empty(), "nothing forwarded");
    for (refusal, status, code) in [
        (ProxyRefusal::NoKey, 401, "no_key"),
        (ProxyRefusal::NoGrant, 403, "cred_no_grant"),
        (ProxyRefusal::Integrity, 403, "cred_integrity"),
        (ProxyRefusal::Locked, 503, "cred_locked"),
        (ProxyRefusal::Unavailable, 503, "cred_unavailable"),
    ] {
        keys.set(Err(refusal));
        let resp = responses(&proxy, "/v1/responses", proxy.token()).await;
        assert_eq!(resp.status().as_u16(), status);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], code, "{body}");
        let message = body["error"]["message"].as_str().unwrap();
        assert!(message.starts_with(&format!("{code}:")), "{body}");
        assert!(!message.contains("Anthropic"), "{body}");
    }
    assert!(up.seen().is_empty(), "nothing forwarded");
    // Claude Code's proxy keeps Anthropic's shape and answers an upgrade
    // as before (its paths and methods).
    let anthropic = proxy_for(&FakeKeys::new(up.base(), api_key()), limits()).await;
    let resp = client()
        .get(url(&anthropic, "/v1/messages"))
        .bearer_auth(anthropic.token())
        .header("upgrade", "websocket")
        .send()
        .await
        .unwrap();
    assert_error(resp, 405, "invalid_request_error").await;
}

/// An upstream 401 for Codex's key spends the gap and has the source
/// refresh it, as for Claude Code's, and passes through as sent.
#[tokio::test]
async fn codex_s_upstream_401_invalidates_its_key() {
    let up = Upstream::start(|_| async {
        Response::builder()
            .status(401)
            .body(Body::from(r#"{"error":{"message":"bad key","type":"invalid_request_error","code":"invalid_api_key"}}"#))
            .unwrap()
    })
    .await;
    let keys = FakeKeys::new(up.base(), openai_key());
    let proxy = proxy_for(&keys, openai_limits()).await;
    let resp = responses(&proxy, "/v1/responses", proxy.token()).await;
    assert_eq!(resp.status(), 401);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "invalid_api_key");
    assert_eq!(keys.invalidated(), 1);
}

/// Where a request goes after the key's base URL: Anthropic's whole path
/// (its base URL has no `/v1`), OpenAI's without its leading `/v1` (its
/// base URL has it, as OpenAI's SDKs take it), the query kept; a path
/// that doesn't start with `/v1/` stays as it is.
#[test]
fn openai_s_v1_goes_once() {
    assert_eq!(
        upstream_target(Api::Anthropic, "/v1/messages?beta=true"),
        "/v1/messages?beta=true"
    );
    assert_eq!(upstream_target(Api::OpenAi, "/v1/responses"), "/responses");
    assert_eq!(
        upstream_target(Api::OpenAi, "/v1/memories/trace_summarize?x=1"),
        "/memories/trace_summarize?x=1"
    );
    assert_eq!(
        upstream_target(Api::OpenAi, "/v1x/responses"),
        "/v1x/responses"
    );
    assert_eq!(upstream_target(Api::OpenAi, "/other"), "/other");
    let url = upstream_url(
        "https://api.openai.com/v1",
        upstream_target(Api::OpenAi, "/v1/responses"),
        false,
    )
    .unwrap();
    assert_eq!(url.as_str(), "https://api.openai.com/v1/responses");
    let url = upstream_url(
        "https://openrouter.ai/api/v1",
        upstream_target(Api::OpenAi, "/v1/responses"),
        false,
    )
    .unwrap();
    assert_eq!(url.as_str(), "https://openrouter.ai/api/v1/responses");
}

// ------------------------------------------------- a connection's service

/// A connection's key, its `base_url` with a path.
async fn connection_proxy(up: &Upstream) -> KeyProxy {
    let keys = FakeKeys::new(format!("{}/api/v1", up.base()), openai_key());
    let limits = ProxyLimits {
        allow_http_loopback: true,
        ..ProxyLimits::for_api(Api::Connection)
    };
    proxy_for(&keys, limits).await
}

/// `atem cred run`'s local address: any path under the connection's
/// `base_url` and its methods, with the key as the bearer token in place of
/// the temporary one, and a redirect passed back.
#[tokio::test]
async fn a_connection_s_calls_go_under_its_base_url_with_its_key() {
    let up = Upstream::start(|req| async move {
        let answer = Response::builder();
        if req.uri().path().ends_with("/moved") {
            let to = answer
                .status(302)
                .header("location", "https://other.example/");
            return to.body(Body::empty()).unwrap();
        }
        answer.body(req.into_body()).unwrap()
    })
    .await;
    let proxy = connection_proxy(&up).await;
    let ask = |method: Method, target: &str| {
        let ask = client().request(method, url(&proxy, target));
        ask.bearer_auth(proxy.token()).body("sent").send()
    };
    for (method, target) in [
        (Method::POST, "/chat/completions"),
        (Method::GET, "/models/a%2Fb?limit=2&x=.."),
        (Method::DELETE, "/files/a..b/..."),
        (Method::PATCH, "/"),
    ] {
        let resp = ask(method.clone(), target).await.unwrap();
        assert_eq!(resp.status(), 200, "{method} {target}");
        assert_eq!(resp.text().await.unwrap(), "sent");
        let seen = up.seen().pop().unwrap();
        assert_eq!(
            (seen.method, seen.target),
            (method, format!("/api/v1{target}"))
        );
        let sent: Vec<_> = seen.headers.get_all("authorization").iter().collect();
        assert_eq!(sent, [&format!("Bearer {OPENAI_KEY}")]);
        assert!(!format!("{:?}", seen.headers).contains(proxy.token()));
    }
    let resp = ask(Method::GET, "/moved").await.unwrap();
    assert_eq!(resp.status(), 302);
    assert_eq!(resp.headers()["location"], "https://other.example/");
    assert_eq!(up.seen().len(), 5);
}

/// Nothing goes outside the `base_url`, or by a method that would repeat
/// the key: a path with a `..` between slashes of either kind, any of them
/// encoded (once: a second time isn't looked for), is 404, `TRACE` 405, a
/// WebSocket 426; and the temporary token is asked for.
#[tokio::test]
async fn a_connection_s_key_goes_nowhere_else() {
    let up = Upstream::ok().await;
    let proxy = connection_proxy(&up).await;
    let port = proxy.port();
    let head = |line: &str, token: &str| {
        format!(
            "{line} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
    };
    for line in [
        "GET /../admin",
        "GET /../../",
        "GET /x/../../v1x",
        "GET /x/../models",
        "GET /%2e%2e/admin",
        "GET /.%2E/admin",
        "GET /..%2f..%2fadmin",
        "GET /%2e%2e%2F%2e%2e%2Fadmin",
        "GET /..%5cadmin",
        "GET /x%2F..",
        "GET /..\\admin",
        "GET http://127.0.0.1:1/models",
        "OPTIONS *",
        "CONNECT 127.0.0.1:1",
    ] {
        let status = raw_status(port, &head(line, proxy.token())).await;
        assert_eq!(status, 404, "{line}");
    }
    assert_eq!(
        raw_status(port, &head("TRACE /models", proxy.token())).await,
        405
    );
    assert_eq!(raw_status(port, &head("GET /models", "another")).await, 401);
    assert!(up.seen().is_empty());
    let socket = client()
        .get(url(&proxy, "/realtime"))
        .bearer_auth(proxy.token())
        .header("connection", "upgrade")
        .header("upgrade", "websocket");
    let resp = socket.send().await.unwrap();
    assert_openai_error(resp, 426, "websocket_not_supported").await;
}

// --------------------------------------------------------- an MCP server

const MCP_KEY: &str = "mcp-dummy-key-0004";
const MCP_QUERY: &str = "token=mcp-dummy-query-0005&team=a%20b";

/// The proxy of the MCP server at `up`'s `/v1/mcp/`, which needs two headers
/// and a query.
async fn mcp_proxy(up: &Upstream) -> KeyProxy {
    mcp_proxy_with(up, ProxyLimits::for_api(Api::Mcp).max_connections).await
}

/// [`mcp_proxy`] with this limit.
async fn mcp_proxy_with(up: &Upstream, max_connections: usize) -> KeyProxy {
    let headers = [
        ("Authorization", format!("Basic {MCP_KEY}")),
        ("X-Team", "one two".to_owned()),
    ];
    let key = UpstreamKey {
        base_url: format!("{}/v1/mcp/", up.base()),
        header: KeyHeader::Mcp {
            headers: headers
                .map(|(name, value)| (name.to_owned(), Zeroizing::new(value)))
                .into(),
            query: Some(Zeroizing::new(MCP_QUERY.to_owned())),
        },
    };
    let limits = ProxyLimits {
        allow_http_loopback: true,
        max_connections,
        ..ProxyLimits::for_api(Api::Mcp)
    };
    start(Arc::new(Held(Arc::new(key))), limits).await.unwrap()
}

/// Streamable HTTP with an MCP server, as it comes: each request goes to the
/// server's own address with its headers and query, the agent's token left
/// out; a call's JSON answer; its event stream, piece by piece; a `GET`
/// stream that says nothing for a while; the end of the session; and what
/// each side sends of `Mcp-Session-Id` and `Last-Event-ID`.
#[tokio::test]
async fn an_mcp_servers_requests_go_with_its_headers_and_query() {
    // Neither a call nor a silent stream is cut.
    assert_eq!(ProxyLimits::for_api(Api::Mcp).idle_timeout, Duration::MAX);
    let (say, said) = tokio::sync::mpsc::channel::<Bytes>(4);
    let said = Arc::new(Mutex::new(Some(said)));
    let up = Upstream::start(move |req| {
        let said = said
            .lock()
            .unwrap()
            .take_if(|_| req.method() == Method::GET);
        async move {
            let answer = Response::builder().header("mcp-session-id", "s-1");
            if let Some(mut said) = said {
                let (mut tx, body) = Body::channel();
                tokio::spawn(async move {
                    while let Some(event) = said.recv().await {
                        let _ = tx.send_data(event).await;
                    }
                });
                let events = answer.header("content-type", "text/event-stream");
                return events.body(body).unwrap();
            }
            if req.method() == Method::DELETE {
                return answer.status(204).body(Body::empty()).unwrap();
            }
            let json = answer.header("content-type", "application/json");
            json.body(req.into_body()).unwrap()
        }
    })
    .await;
    let proxy = mcp_proxy(&up).await;
    let ask = |method: Method| {
        let ask = client().request(method, url(&proxy, MCP_PATH));
        ask.bearer_auth(proxy.token())
            .header("accept", "application/json, text/event-stream")
            .header("mcp-session-id", "s-1")
    };
    let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let resp = ask(Method::POST).body(call).send().await.unwrap();
    assert_eq!(resp.headers()["mcp-session-id"], "s-1");
    assert_eq!(resp.headers()["content-type"], "application/json");
    assert_eq!(resp.text().await.unwrap(), call);

    let get = ask(Method::GET).header("last-event-id", "7").send();
    let mut events = timeout(WAIT, get).await.unwrap().unwrap();
    assert_eq!(events.headers()["content-type"], "text/event-stream");
    for event in ["id: 8\ndata: {}\n\n", "id: 9\ndata: {}\n\n"] {
        say.send(Bytes::from_static(event.as_bytes()))
            .await
            .unwrap();
        let piece = timeout(WAIT, events.chunk()).await.unwrap().unwrap();
        assert_eq!(piece.unwrap(), event.as_bytes());
    }
    drop(say);
    assert!(events.chunk().await.unwrap().is_none());

    let resp = ask(Method::DELETE).send().await.unwrap();
    assert_eq!(resp.status(), 204);

    let seen = up.seen();
    let methods: Vec<_> = seen.iter().map(|s| s.method.as_str()).collect();
    assert_eq!(methods, ["POST", "GET", "DELETE"]);
    for request in &seen {
        assert_eq!(request.target, format!("/v1/mcp/?{MCP_QUERY}"));
        let sent: Vec<_> = request.headers.get_all("authorization").iter().collect();
        assert_eq!(sent, [&format!("Basic {MCP_KEY}")]);
        assert_eq!(request.headers["x-team"], "one two");
        assert_eq!(request.headers["mcp-session-id"], "s-1");
        assert!(!format!("{:?}", request.headers).contains(proxy.token()));
    }
    assert_eq!(seen[1].headers["last-event-id"], "7");
}

/// An MCP server's secret goes to its address alone: another path, a query
/// of the agent's, another host, another method or a wrong token gets
/// nothing from it, and a redirect, which can name the query, is neither
/// followed nor told. Once the proxy has gone, so has the token.
#[tokio::test]
async fn an_mcp_servers_secret_goes_nowhere_else() {
    let elsewhere = Upstream::ok().await;
    let to = format!("{}/v2?{MCP_QUERY}", elsewhere.base());
    let up = Upstream::start(move |_| {
        let answer = Response::builder().status(307).header("location", &to);
        let answer = answer.body(Body::from(to.clone())).unwrap();
        async move { answer }
    })
    .await;
    let proxy = mcp_proxy(&up).await;
    let port = proxy.port();
    let head = |line: &str, host: &str, token: &str| {
        format!(
            "{line} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
    };
    let here = format!("127.0.0.1:{port}");
    let token = proxy.token().to_owned();
    for (line, host, token, status) in [
        ("GET /", &here, &token, 404),
        ("GET /mcp/", &here, &token, 404),
        ("GET /mcp/../admin", &here, &token, 404),
        ("GET /mcp?x=1", &here, &token, 404),
        ("GET http://127.0.0.1:1/mcp", &here, &token, 404),
        ("PUT /mcp", &here, &token, 405),
        ("TRACE /mcp", &here, &token, 405),
        ("GET /mcp", &"mcp.example:80".to_owned(), &token, 403),
        ("GET /mcp", &here, &"another".to_owned(), 401),
    ] {
        assert_eq!(
            raw_status(port, &head(line, host, token)).await,
            status,
            "{line}"
        );
    }
    assert!(up.seen().is_empty());

    let ask = client().post(url(&proxy, MCP_PATH)).bearer_auth(&token);
    let resp = ask.body("{}").send().await.unwrap();
    assert!(resp.headers().get("location").is_none());
    assert_eq!(resp.status(), 502);
    let told = resp.text().await.unwrap();
    assert!(
        told.contains("redirected") && !told.contains("dummy"),
        "{told}"
    );
    assert_eq!((up.seen().len(), elsewhere.seen().len()), (1, 0));

    let shown = format!(
        "{:?}",
        KeyHeader::Mcp {
            headers: [("X-Key".to_owned(), Zeroizing::new(MCP_KEY.to_owned()))].into(),
            query: Some(Zeroizing::new(MCP_QUERY.to_owned())),
        }
    );
    assert!(!shown.contains("dummy"), "{shown}");
    proxy.shutdown().await;
    let ask = client().post(url_at(port, MCP_PATH)).bearer_auth(&token);
    assert!(ask.send().await.unwrap_err().is_connect());
}

/// A client that leaves in the middle of a stream ends the call to the
/// server, though the server says nothing more: with no time limit on a
/// stream, nothing else would.
#[tokio::test]
async fn a_client_that_leaves_ends_the_call_to_an_mcp_server() {
    let (left, gone) = oneshot::channel::<()>();
    let left = Mutex::new(Some(left));
    let up = Upstream::start(move |_| {
        let left = left.lock().unwrap().take();
        async move {
            let (mut tx, body) = Body::channel();
            tokio::spawn(async move {
                let _ = tx.send_data(Bytes::from_static(b"data: {}\n\n")).await;
                // An error once nobody reads the body any more.
                while std::future::poll_fn(|cx| tx.poll_ready(cx)).await.is_ok() {
                    sleep(Duration::from_millis(10)).await;
                }
                let _ = left.map(|left| left.send(()));
            });
            Response::new(body)
        }
    })
    .await;
    let proxy = mcp_proxy(&up).await;
    let get = client().get(url(&proxy, MCP_PATH));
    let mut events = get.bearer_auth(proxy.token()).send().await.unwrap();
    let piece = timeout(WAIT, events.chunk()).await.unwrap().unwrap();
    assert_eq!(piece.unwrap(), &b"data: {}\n\n"[..]);
    drop(events);
    let ended = timeout(WAIT, gone).await;
    ended.expect("the call to the server stays open").unwrap();
}

/// An MCP server's streams stay open, so a call beyond the limit isn't kept
/// waiting for one to end: it gets a 503 at once, and the next one after an
/// end is served.
#[tokio::test]
async fn an_mcp_servers_calls_beyond_the_limit_get_a_503() {
    // A `GET`'s stream stays open; a `POST` is answered.
    let up = Upstream::start(|req| async move {
        let (mut tx, body) = Body::channel();
        if req.method() == Method::GET {
            tokio::spawn(async move {
                while tx.send_data(Bytes::from_static(b":\n\n")).await.is_ok() {
                    sleep(Duration::from_millis(10)).await;
                }
            });
        }
        Response::new(body)
    })
    .await;
    assert_eq!(ProxyLimits::for_api(Api::Mcp).max_connections, 256);
    let proxy = mcp_proxy_with(&up, 2).await;
    let ask = |method: Method| {
        let ask = client().request(method, url(&proxy, MCP_PATH));
        timeout(WAIT, ask.bearer_auth(proxy.token()).send())
    };
    let first = ask(Method::GET).await.unwrap().unwrap();
    let second = ask(Method::GET).await.unwrap().unwrap();
    assert_eq!(
        (first.status(), second.status()),
        (200.try_into().unwrap(), 200.try_into().unwrap())
    );

    let refused = ask(Method::POST).await.expect("an answer at once").unwrap();
    assert_eq!(refused.headers()["connection"], "close");
    assert_openai_error(refused, 503, "too_many_connections").await;
    assert_eq!(up.seen().len(), 2);

    drop(first);
    let deadline = Instant::now() + WAIT;
    while ask(Method::POST).await.unwrap().unwrap().status() != 200 {
        assert!(Instant::now() < deadline, "the place never came free");
        sleep(Duration::from_millis(10)).await;
    }
}
