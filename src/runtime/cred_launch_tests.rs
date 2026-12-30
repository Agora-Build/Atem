//! The `credentials` launch mode end to end in this process: a session
//! whose worker (served here, `Launcher::InProcess`) runs the key proxy, a
//! `/bin/sh` agent that records its environment, requests sent through the
//! proxy with that environment (as the agent's own client sends them), a
//! fake upstream on 127.0.0.1 (`http`, which test builds allow), and a fake
//! resolver for the refreshes. Dummy keys only.
//!
//! The agent runs shell builtins only and the requests go from this
//! process, so no program starts after the agent's shell. The agent used to
//! send them with Python: on the macOS x86_64 job (Rosetta on an arm64
//! runner) the suite's first starts of `/usr/bin/python3` take about a
//! minute, the agent-auth tests' fake CLIs starting it at the same time,
//! and the first request's 60 s wait ran out with nothing wrong in Atem.
use super::*;
use crate::runtime::adopt::{Adoption, SpawnRequest, SpawnWorkspace, Start};
use crate::runtime::broker::{BrokerSession, InProcess, Launcher, SessionState};
use crate::runtime::protocol::LaunchEnv;
use crate::session::Provider;
use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Request, Response, Server};
use std::convert::Infallible;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::time::Duration;

const KEY: &str = "sk-ant-dummy-launch-0001";
const NEWER: &str = "sk-ant-dummy-launch-0002";

/// What the fake upstream saw of each request: its path and its
/// `x-api-key` and `authorization` headers.
#[derive(Clone, Debug)]
struct Seen {
    path: String,
    api_key: Option<String>,
    authorization: Option<String>,
}

/// A fake upstream answering `status` (200 at first) with a JSON body.
struct Upstream {
    base: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    status: Arc<AtomicU16>,
}

impl Upstream {
    async fn start() -> Self {
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let status = Arc::new(AtomicU16::new(200));
        let (s, st) = (seen.clone(), status.clone());
        let make = make_service_fn(move |_| {
            let (seen, status) = (s.clone(), st.clone());
            async move {
                Ok::<_, Infallible>(service_fn(move |req: Request<Body>| {
                    let header = |name: &str| {
                        req.headers()
                            .get(name)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned)
                    };
                    seen.lock().unwrap().push(Seen {
                        path: req.uri().path().to_string(),
                        api_key: header("x-api-key"),
                        authorization: header("authorization"),
                    });
                    let code = status.load(Ordering::SeqCst);
                    async move {
                        let mut resp = Response::new(Body::from(r#"{"from":"upstream"}"#));
                        *resp.status_mut() = hyper::StatusCode::from_u16(code).unwrap();
                        Ok::<_, Infallible>(resp)
                    }
                }))
            }
        });
        let server = Server::bind(&([127, 0, 0, 1], 0).into()).serve(make);
        let base = format!("http://{}", server.local_addr());
        tokio::spawn(server);
        Self { base, seen, status }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

/// The resolver the refreshes ask: each answer in turn (the last again),
/// the places and providers it was asked for kept.
struct Scripted {
    answers: Mutex<Vec<Result<WireCredential, CredRefused>>>,
    asked: Mutex<Vec<Place>>,
    providers: Mutex<Vec<Provider>>,
    calls: AtomicUsize,
}

impl CredResolver for Scripted {
    fn resolve(
        &self,
        provider: Provider,
        place: &Place,
        _: &mut KeptRows,
    ) -> Result<WireCredential, CredRefused> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.asked.lock().unwrap().push(place.clone());
        self.providers.lock().unwrap().push(provider);
        let answers = self.answers.lock().unwrap();
        answers.first().cloned().expect("an answer")
    }

    fn values(
        &self,
        _: &Place,
        _: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, Zeroizing<String>>, CredRefused> {
        unreachable!("a refresh reads no other credential")
    }
}

/// Where these sessions look their key up from.
fn place(sid: &SessionId) -> Place {
    Place {
        session: Some(sid.as_str().into()),
        repo: Some("github.com/agora-build/dialf".into()),
        group: None,
    }
}

fn scripted(answer: Result<WireCredential, CredRefused>) -> Arc<Scripted> {
    Arc::new(Scripted {
        answers: Mutex::new(vec![answer]),
        asked: Mutex::default(),
        providers: Mutex::default(),
        calls: AtomicUsize::new(0),
    })
}

fn credential(value: &str, upstream: &str) -> WireCredential {
    WireCredential {
        kind: CredentialKind::ApiKey,
        upstream: upstream.into(),
        value: value.to_string().into(),
    }
}

/// A launch in `env` with `credential`.
fn with_credential(env: LaunchEnv, credential: WireCredential) -> Start {
    Start {
        credential: Some(credential),
        ..env.into()
    }
}

/// Codex's OpenAI key as the resolver gives it.
fn openai(value: &str, upstream: &str) -> WireCredential {
    WireCredential {
        kind: CredentialKind::OpenaiApiKey,
        upstream: upstream.into(),
        value: value.to_string().into(),
    }
}

/// The agent: records its pid, its arguments (one a line) and its
/// environment (`export -p`, then a marker once both are whole), then
/// waits for its end. Shell builtins only: it starts no other program.
const AGENT: &str = r#"#!/bin/sh
echo $$ > "$AGENT_DIR/pid"
printf '%s\n' "$@" > "$AGENT_DIR/args.txt"
export -p > "$AGENT_DIR/env.txt" && : > "$AGENT_DIR/env.done"
while read -r line; do :; done
"#;

struct Rig {
    /// Whose agent: Claude Code (`ANTHROPIC_*` to the proxy) or Codex (its
    /// model provider's `base_url` and token).
    provider: Provider,
    dir: tempfile::TempDir,
    agent_dir: PathBuf,
    sessions: BTreeMap<SessionId, BrokerSession>,
    sid: SessionId,
    next: usize,
    /// What the upstream saw (for a wait's report).
    seen: Arc<Mutex<Vec<Seen>>>,
    /// The agent's client: straight to the proxy (never a proxy of the
    /// host's: the agent's `NO_PROXY` names it), a fresh connection per
    /// request.
    client: reqwest::Client,
}

impl Rig {
    async fn launch(upstream: &Upstream) -> Self {
        Self::launch_with(upstream, &[]).await
    }

    /// [`Rig::launch`] with `markers` in the launch environment (the
    /// in-process worker's cred agent file and refresh interval).
    async fn launch_with(upstream: &Upstream, markers: &[(&str, String)]) -> Self {
        Self::launch_as(Provider::Claude, upstream, markers).await
    }

    /// [`Rig::launch_with`] for `provider`'s agent, its credential of that
    /// provider's kind.
    async fn launch_as(
        provider: Provider,
        upstream: &Upstream,
        markers: &[(&str, String)],
    ) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("atem-cl")
            .tempdir_in("/tmp")
            .unwrap();
        let agent = dir.path().join("agent");
        std::fs::write(&agent, AGENT).unwrap();
        std::fs::set_permissions(&agent, std::fs::Permissions::from_mode(0o755)).unwrap();
        let agent_dir = dir.path().join("agent-dir");
        let cwd = dir.path().join("ws");
        std::fs::create_dir_all(&agent_dir).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();
        let launcher = Launcher::InProcess(InProcess {
            state: dir.path().join("state"),
            socket_dir: dir.path().join("sock"),
            chat_root: dir.path().join("chat"),
        });
        let request = SpawnRequest {
            group_id: None,
            model: None,
            models: Vec::new(),
            session_id: SessionId::new(),
            process_gen: uuid::Uuid::new_v4().to_string(),
            provider,
            args: vec![],
            cwd: cwd.clone(),
            rows: 24,
            cols: 80,
            repo_key: None,
            workspace: Some(SpawnWorkspace {
                id: "ws-aaaaaaaaaaaa".into(),
                repo: Some("github.com/agora-build/dialf".into()),
                dir_id: crate::runtime::workspaces::DirId::of(&std::fs::metadata(&cwd).unwrap()),
            }),
            no_repo_config: false,
            credentials: true,
            cred_rows: Default::default(),
            profile_id: None,
        };
        let bin = match provider {
            Provider::Claude => "CLAUDE_CLI_BIN",
            Provider::Codex => "CODEX_CLI_BIN",
        };
        let env = LaunchEnv(vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("HOME".into(), dir.path().display().to_string()),
            (bin.into(), agent.display().to_string()),
            ("AGENT_DIR".into(), agent_dir.display().to_string()),
            ("NO_PROXY".into(), "corp.example".into()),
            // Codex's: none reaches the agent (the runtime removed them;
            // the worker again).
            ("OPENAI_API_KEY".into(), "sk-host-own-never-used".into()),
            ("CODEX_API_KEY".into(), "sk-host-own-never-used".into()),
        ]);
        let mut env = env;
        env.0
            .extend(markers.iter().map(|(k, v)| (k.to_string(), v.clone())));
        let guard: crate::runtime::adopt::SpawnGuard = Arc::new(|| true);
        let first = match provider {
            Provider::Claude => credential(KEY, &upstream.base),
            // OpenAI's base URL has its `/v1`, as OpenAI's SDKs take it.
            Provider::Codex => openai(KEY, &format!("{}/v1", upstream.base)),
        };
        let (handle, created) = launcher
            .spawn_guarded(request.clone(), with_credential(env, first), guard, None)
            .await
            .unwrap();
        let session = BrokerSession::launched(handle, &request, created);
        let sid = request.session_id.clone();
        let mut rig = Rig {
            provider,
            dir,
            agent_dir,
            sessions: BTreeMap::from([(sid.clone(), session)]),
            sid,
            next: 1,
            seen: upstream.seen.clone(),
            client: reqwest::Client::builder()
                .no_proxy()
                .pool_max_idle_per_host(0)
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap(),
        };
        rig.until("the agent's environment", |r| {
            r.agent_dir.join("env.done").exists()
        })
        .await;
        rig
    }

    /// Pumps the sessions and runs the refresh pass until `done` holds;
    /// past 60 s, a panic naming `what` and saying what the rig sees.
    async fn until_with(
        &mut self,
        what: &str,
        resolver: Option<&Resolver>,
        mut done: impl FnMut(&Self) -> bool,
    ) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            for s in self.sessions.values_mut() {
                s.pump();
            }
            if let Some(resolver) = resolver {
                refresh_pass(&mut self.sessions, resolver, &|sid, _| Some(Ok(place(sid))));
            }
            if done(self) {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("{what}: not reached in 60 s\n{}", self.report());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn until(&mut self, what: &str, done: impl FnMut(&Self) -> bool) {
        self.until_with(what, None, done).await;
    }

    /// What a wait that timed out leaves to go on: the agent's files,
    /// whether it and the key proxy are alive, each session's state and
    /// refreshes, what reached the upstream. Never a key.
    fn report(&self) -> String {
        let mut out = String::new();
        let read = |name: &str| std::fs::read_to_string(self.agent_dir.join(name)).ok();
        let mut files: Vec<String> = std::fs::read_dir(&self.agent_dir)
            .map(|d| {
                d.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        files.sort();
        out += &format!("agent files: {files:?}\n");
        let pid = read("pid").and_then(|p| p.trim().parse::<libc::pid_t>().ok());
        // SAFETY: signal 0 only checks that the process exists.
        let alive = pid.map(|p| unsafe { libc::kill(p, 0) } == 0);
        out += &format!("agent pid: {pid:?}, alive: {alive:?}\n");
        let base = read("env.txt").and_then(|env| {
            var(&env, "ANTHROPIC_BASE_URL").map(|b| b.trim_start_matches("http://").to_owned())
        });
        let proxy = base.as_deref().map(|addr| {
            match addr
                .parse::<std::net::SocketAddr>()
                .map(|a| std::net::TcpStream::connect_timeout(&a, Duration::from_secs(1)))
            {
                Ok(Ok(_)) => format!("{addr} accepts connections"),
                Ok(Err(e)) => format!("{addr}: {e}"),
                Err(e) => format!("{addr}: {e}"),
            }
        });
        out += &format!("key proxy: {proxy:?}\n");
        for (sid, s) in &self.sessions {
            out += &format!(
                "session {sid}: {:?} ({:?}), worker connected: {}, cred: {}\n",
                s.state,
                s.exit_status,
                s.worker_sender().is_some(),
                s.cred.as_ref().map_or("none".to_string(), |c| format!(
                    "refresh asked {:?}, resolving {}",
                    c.asked,
                    c.busy.load(Ordering::SeqCst)
                )),
            );
        }
        let seen: Vec<String> = self
            .seen
            .lock()
            .unwrap()
            .iter()
            .map(|s| {
                let key = match s.api_key.as_deref() {
                    Some(KEY) => "KEY",
                    Some(NEWER) => "NEWER",
                    Some(_) => "another key",
                    None => "no key",
                };
                format!("{} with {key}", s.path)
            })
            .collect();
        out += &format!("upstream saw: {seen:?}");
        out
    }

    /// One request through the key proxy as the agent's client sends one:
    /// Claude Code's to its `ANTHROPIC_BASE_URL`, its
    /// `ANTHROPIC_AUTH_TOKEN` as a bearer token; Codex's to its model
    /// provider's `base_url` (from its arguments), `/responses`, its
    /// `CODEX_ATEM_PROXY_TOKEN` as a bearer token. Its status and body
    /// (status 0 and the error when no answer came).
    async fn request(&mut self, resolver: Option<&Resolver>) -> (u16, String) {
        let n = self.next;
        self.next += 1;
        let env = self.env_text();
        let (url, token) = match self.provider {
            Provider::Claude => (
                format!(
                    "{}/v1/messages",
                    var(&env, "ANTHROPIC_BASE_URL").expect("the agent's base URL")
                ),
                var(&env, "ANTHROPIC_AUTH_TOKEN").expect("the agent's token"),
            ),
            Provider::Codex => (
                format!("{}/responses", self.codex_base_url()),
                var(&env, "CODEX_ATEM_PROXY_TOKEN").expect("the agent's token"),
            ),
        };
        let sent = self
            .client
            .post(url)
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body("{}")
            .send();
        let answer: Arc<Mutex<Option<(u16, String)>>> = Arc::default();
        let out = answer.clone();
        tokio::spawn(async move {
            let got = match sent.await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    (status, resp.text().await.unwrap_or_else(|e| e.to_string()))
                }
                Err(e) => (0, e.to_string()),
            };
            *out.lock().unwrap() = Some(got);
        });
        self.until_with(&format!("request {n}"), resolver, |_| {
            answer.lock().unwrap().is_some()
        })
        .await;
        answer.lock().unwrap().take().unwrap()
    }

    fn env_text(&self) -> String {
        std::fs::read_to_string(self.agent_dir.join("env.txt")).unwrap()
    }

    /// The agent's arguments, one a line.
    fn args(&self) -> Vec<String> {
        std::fs::read_to_string(self.agent_dir.join("args.txt"))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Codex's model provider's `base_url`, as its last `-c` names it.
    fn codex_base_url(&self) -> String {
        let args = self.args();
        let setting = args
            .iter()
            .rev()
            .find(|a| a.starts_with("model_providers.") && a.contains(".base_url="))
            .expect("Codex's provider base_url");
        let (_, value) = setting.split_once(".base_url=").unwrap();
        value.trim_matches('"').to_owned()
    }

    fn session(&mut self) -> &mut BrokerSession {
        self.sessions.get_mut(&self.sid).unwrap()
    }
}

/// `name`'s value in the agent's `export -p` (each shell's form: dash's
/// and zsh's `export NAME='value'`, bash's `export NAME="value"` or
/// `declare -x NAME="value"`).
fn var(env: &str, name: &str) -> Option<String> {
    env.lines().find_map(|line| {
        let line = line
            .strip_prefix("export ")
            .or_else(|| line.strip_prefix("declare -x "))?;
        let (n, value) = line.split_once('=')?;
        (n == name).then(|| unquote(value))
    })
}

/// One shell word as `export -p` quotes it: `'…'` as it is; `"…"` with
/// a backslash dropped before `$`, a backtick, `"` or a backslash; a
/// character a bare backslash escapes as itself.
fn unquote(word: &str) -> String {
    let mut out = String::new();
    let mut chars = word.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' => out.extend(chars.by_ref().take_while(|&c| c != '\'')),
            '"' => {
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        '\\' => match chars.next() {
                            Some(e @ ('$' | '`' | '"' | '\\')) => out.push(e),
                            Some(e) => {
                                out.push('\\');
                                out.push(e);
                            }
                            None => out.push('\\'),
                        },
                        c => out.push(c),
                    }
                }
            }
            '\\' => out.extend(chars.next()),
            c => out.push(c),
        }
    }
    out
}

/// The agent sees only the proxy's address and its session token (no key
/// anywhere in its environment, `NO_PROXY` kept and extended); a request
/// with them reaches the upstream with the real key as `x-api-key` and
/// never the token; an upstream 401 has the worker ask for the credential
/// again at once, and the next request carries the one resolved; `atem
/// cred lock` (`drop_all`) has the proxy refuse `cred_locked` (503) without
/// reaching the upstream.
#[tokio::test]
async fn the_agent_reaches_the_upstream_only_through_its_proxy() {
    let upstream = Upstream::start().await;
    let mut rig = Rig::launch(&upstream).await;
    let env = rig.env_text();
    assert!(!env.contains(KEY), "the key in the agent's environment");
    let base = var(&env, "ANTHROPIC_BASE_URL").unwrap();
    assert!(base.starts_with("http://127.0.0.1:"), "{base}");
    let token = var(&env, "ANTHROPIC_AUTH_TOKEN").unwrap();
    assert_eq!(token.len(), 64, "128+ random bits");
    assert!(var(&env, "ANTHROPIC_API_KEY").is_none());
    assert_eq!(
        var(&env, "NO_PROXY").as_deref(),
        Some("corp.example,127.0.0.1,localhost")
    );
    assert!(rig.session().cred.is_some());

    let (status, body) = rig.request(None).await;
    assert_eq!((status, body.as_str()), (200, r#"{"from":"upstream"}"#));
    let seen = upstream.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].path, "/v1/messages");
    assert_eq!(seen[0].api_key.as_deref(), Some(KEY));
    assert_eq!(seen[0].authorization, None, "the agent's token stays here");

    // An upstream 401: passed through, and a refresh asked at once, which
    // the resolver answers with a newer key.
    let resolver = scripted(Ok(credential(NEWER, &upstream.base)));
    let as_resolver: Resolver = resolver.clone();
    upstream.status.store(401, Ordering::SeqCst);
    let (status, _) = rig.request(Some(&as_resolver)).await;
    assert_eq!(status, 401);
    rig.until_with("the refresh the 401 asks for", Some(&as_resolver), |_| {
        resolver.calls.load(Ordering::SeqCst) >= 1
    })
    .await;
    assert_eq!(resolver.asked.lock().unwrap()[0], place(&rig.sid));
    upstream.status.store(200, Ordering::SeqCst);
    let mut newer = false;
    for _ in 0..50 {
        let (status, _) = rig.request(Some(&as_resolver)).await;
        assert_eq!(status, 200);
        if upstream.seen().last().unwrap().api_key.as_deref() == Some(NEWER) {
            newer = true;
            break;
        }
    }
    assert!(newer, "the refreshed key never went upstream");

    // `atem cred lock`: dropped at once, refused without the upstream (the
    // worker takes the drop as it comes; a moment for it).
    let before = upstream.seen().len();
    assert_eq!(drop_all(&mut rig.sessions, Refusal::CredLocked), 1);
    for s in rig.sessions.values_mut() {
        s.pump();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    for _ in 0..2 {
        let (status, body) = rig.request(None).await;
        assert_eq!(status, 503, "{body}");
        assert!(body.contains("cred_locked"), "{body}");
    }
    assert_eq!(upstream.seen().len(), before, "nothing went upstream");
    // A refresh that resolves again (an unlock) serves again.
    let unlocked: Resolver = scripted(Ok(credential(KEY, &upstream.base)));
    let mut served = false;
    for _ in 0..400 {
        let (status, _) = rig.request(Some(&unlocked)).await;
        if status == 200 {
            served = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(served, "an unlock didn't bring the credential back");
    rig.session().stop().unwrap();
    rig.until("the agent's stop", |r| {
        r.sessions[&r.sid].state != SessionState::Running
    })
    .await;
}

/// Codex in the `credentials` mode: its arguments end with `--no-daemon`
/// and a model provider of Atem's own (`atem_<random>`) whose `base_url`
/// is the proxy's `/v1` and whose `env_key` is `CODEX_ATEM_PROXY_TOKEN`,
/// last; its environment holds that token and no key (`OPENAI_API_KEY`,
/// `CODEX_API_KEY` gone; never `forced_login_method`); a request as its
/// provider sends one reaches the upstream at `/v1/responses` with the real
/// key as a bearer token, never the token; a refresh resolves Codex's key
/// (the OpenAI one) from the session's place; `atem cred lock` has the
/// proxy refuse `cred_locked` in OpenAI's error shape, nothing upstream.
#[tokio::test]
async fn codex_reaches_the_upstream_only_through_its_proxy() {
    let upstream = Upstream::start().await;
    let mut rig = Rig::launch_as(Provider::Codex, &upstream, &[]).await;
    let env = rig.env_text();
    assert!(!env.contains(KEY), "the key in the agent's environment");
    assert!(
        !env.contains("sk-host-own-never-used"),
        "the host's own key"
    );
    let token = var(&env, "CODEX_ATEM_PROXY_TOKEN").unwrap();
    assert_eq!(token.len(), 64);
    for gone in ["OPENAI_API_KEY", "CODEX_API_KEY", "ANTHROPIC_BASE_URL"] {
        assert!(var(&env, gone).is_none(), "{gone}");
    }
    assert_eq!(
        var(&env, "NO_PROXY").as_deref(),
        Some("corp.example,127.0.0.1,localhost")
    );
    let args = rig.args();
    assert!(!args.iter().any(|a| a.contains(KEY) || a.contains(&token)));
    assert!(!args.iter().any(|a| a.contains("forced_login_method")));
    // `--no-daemon`, then the provider, `-c` pairs to the end.
    let at = args.iter().position(|a| a == "--no-daemon").unwrap();
    let tail: Vec<&str> = args[at + 1..].iter().map(String::as_str).collect();
    assert_eq!(tail.len(), 14, "{args:?}");
    assert!(tail.iter().step_by(2).all(|a| *a == "-c"), "{args:?}");
    let id = tail[1]
        .strip_prefix("model_provider=\"")
        .and_then(|v| v.strip_suffix('"'))
        .unwrap();
    assert!(id.starts_with("atem_"), "{id}");
    let base = rig.codex_base_url();
    assert!(
        base.starts_with("http://127.0.0.1:") && base.ends_with("/v1"),
        "{base}"
    );
    for setting in [
        format!("model_providers.{id}.name=\"Atem key proxy\""),
        format!("model_providers.{id}.env_key=\"CODEX_ATEM_PROXY_TOKEN\""),
        format!("model_providers.{id}.wire_api=\"responses\""),
        format!("model_providers.{id}.requires_openai_auth=false"),
        format!("model_providers.{id}.supports_websockets=false"),
    ] {
        assert!(tail.contains(&setting.as_str()), "{setting}: {args:?}");
    }

    let (status, body) = rig.request(None).await;
    assert_eq!((status, body.as_str()), (200, r#"{"from":"upstream"}"#));
    let seen = upstream.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].path, "/v1/responses");
    assert_eq!(
        seen[0].authorization.as_deref(),
        Some(format!("Bearer {KEY}").as_str())
    );
    assert_eq!(seen[0].api_key, None);

    // An upstream 401: a refresh for Codex's key, from the session's place.
    let resolver = scripted(Ok(openai(NEWER, &format!("{}/v1", upstream.base))));
    let as_resolver: Resolver = resolver.clone();
    upstream.status.store(401, Ordering::SeqCst);
    assert_eq!(rig.request(Some(&as_resolver)).await.0, 401);
    rig.until_with("the refresh the 401 asks for", Some(&as_resolver), |_| {
        resolver.calls.load(Ordering::SeqCst) >= 1
    })
    .await;
    assert_eq!(resolver.providers.lock().unwrap()[0], Provider::Codex);
    assert_eq!(resolver.asked.lock().unwrap()[0], place(&rig.sid));
    upstream.status.store(200, Ordering::SeqCst);
    let mut newer = false;
    for _ in 0..50 {
        assert_eq!(rig.request(Some(&as_resolver)).await.0, 200);
        if upstream.seen().last().unwrap().authorization.as_deref()
            == Some(format!("Bearer {NEWER}").as_str())
        {
            newer = true;
            break;
        }
    }
    assert!(newer, "the refreshed key never went upstream");

    // `atem cred lock`.
    let before = upstream.seen().len();
    assert_eq!(drop_all(&mut rig.sessions, Refusal::CredLocked), 1);
    for s in rig.sessions.values_mut() {
        s.pump();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (status, body) = rig.request(None).await;
    assert_eq!(status, 503, "{body}");
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["error"]["code"], "cred_locked", "{body}");
    assert_eq!(upstream.seen().len(), before, "nothing went upstream");
    rig.session().stop().unwrap();
    rig.until("the agent's stop", |r| {
        r.sessions[&r.sid].state != SessionState::Running
    })
    .await;
}

/// A worker refuses a credential of another provider's kind (an Anthropic
/// key for Codex): no proxy, no agent.
#[tokio::test]
async fn a_credential_of_another_provider_starts_nothing() {
    let dir = tempfile::Builder::new()
        .prefix("atem-cl")
        .tempdir_in("/tmp")
        .unwrap();
    let cwd = dir.path().join("ws");
    std::fs::create_dir_all(&cwd).unwrap();
    let launcher = Launcher::InProcess(InProcess {
        state: dir.path().join("state"),
        socket_dir: dir.path().join("sock"),
        chat_root: dir.path().join("chat"),
    });
    let request = SpawnRequest {
        group_id: None,
        model: None,
        models: Vec::new(),
        session_id: SessionId::new(),
        process_gen: uuid::Uuid::new_v4().to_string(),
        provider: Provider::Codex,
        args: vec![],
        cwd,
        rows: 24,
        cols: 80,
        repo_key: None,
        workspace: None,
        no_repo_config: false,
        credentials: true,
        cred_rows: Default::default(),
        profile_id: None,
    };
    let env = LaunchEnv(vec![
        ("PATH".into(), "/usr/bin:/bin".into()),
        ("CODEX_CLI_BIN".into(), "/bin/true".into()),
    ]);
    let guard: crate::runtime::adopt::SpawnGuard = Arc::new(|| true);
    let started = launcher
        .spawn_guarded(
            request,
            with_credential(env, credential(KEY, "https://api.anthropic.com")),
            guard,
            None,
        )
        .await;
    let Err(error) = started else {
        panic!("a Codex launch with an Anthropic key started");
    };
    assert!(
        format!("{error:#}").contains("the credential isn't one codex takes"),
        "{error:#}"
    );
}

/// A refresh refused `cred_no_grant` drops the credential: the proxy
/// answers 403 naming the code, nothing upstream.
#[tokio::test]
async fn a_refresh_refused_drops_the_credential() {
    let upstream = Upstream::start().await;
    let mut rig = Rig::launch(&upstream).await;
    let refused: Resolver = scripted(Err(CredRefused::new(
        Refusal::CredNoGrant,
        "the global scope: not granted",
    )));
    upstream.status.store(401, Ordering::SeqCst);
    assert_eq!(rig.request(Some(&refused)).await.0, 401);
    let mut dropped = false;
    for _ in 0..50 {
        let (status, body) = rig.request(Some(&refused)).await;
        if status == 403 {
            assert!(body.contains("cred_no_grant"), "{body}");
            dropped = true;
            break;
        }
    }
    assert!(dropped);
    let upstream_seen = upstream.seen().len();
    assert_eq!(rig.request(Some(&refused)).await.0, 403);
    assert_eq!(upstream.seen().len(), upstream_seen);
    rig.session().stop().unwrap();
}

/// A new broker (a runtime restart) adopts the worker: the proxy goes on
/// at the same address with the same token and the same key, the adopted
/// session refreshes it, and the old broker's state is gone.
#[tokio::test]
async fn a_new_broker_keeps_the_sessions_proxy() {
    let upstream = Upstream::start().await;
    let mut rig = Rig::launch(&upstream).await;
    assert_eq!(rig.request(None).await.0, 200);
    let state = rig.dir.path().join("state");
    let sid = rig.sid.clone();
    // The broker goes away.
    rig.sessions.clear();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let record = crate::runtime::worker::record_path(&state, sid.as_str());
    let written = crate::runtime::worker::read_record(&record).unwrap();
    assert!(written.credentials);
    let spec_text = std::fs::read_to_string(&record).unwrap();
    assert!(!spec_text.contains(KEY), "the key in the worker record");
    let adoption = crate::runtime::adopt::adopt_record(&record, sid.as_str()).await;
    assert!(
        matches!(adoption, Adoption::Adopted(..)),
        "{:?}",
        adoption.status()
    );
    let session = BrokerSession::from_adoption(adoption).unwrap();
    assert!(session.cred.is_some());
    rig.sessions.insert(sid.clone(), session);
    assert_eq!(rig.request(None).await.0, 200);
    let seen = upstream.seen();
    assert_eq!(seen.last().unwrap().api_key.as_deref(), Some(KEY));
    // The adopted session refreshes through the new broker.
    let resolver = scripted(Ok(credential(NEWER, &upstream.base)));
    let as_resolver: Resolver = resolver.clone();
    upstream.status.store(401, Ordering::SeqCst);
    assert_eq!(rig.request(Some(&as_resolver)).await.0, 401);
    rig.until_with("the adopted session's refresh", Some(&as_resolver), |_| {
        resolver.calls.load(Ordering::SeqCst) >= 1
    })
    .await;
    rig.session().stop().unwrap();
}

/// A launch without its credential, or a credential for a launch not in
/// the mode, never starts a worker.
#[tokio::test]
async fn a_credential_goes_with_its_mode_only() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = Launcher::InProcess(InProcess {
        state: dir.path().join("state"),
        socket_dir: dir.path().join("sock"),
        chat_root: dir.path().join("chat"),
    });
    let request = SpawnRequest {
        group_id: None,
        model: None,
        models: Vec::new(),
        session_id: SessionId::new(),
        process_gen: uuid::Uuid::new_v4().to_string(),
        provider: Provider::Claude,
        args: vec![],
        cwd: dir.path().to_path_buf(),
        rows: 24,
        cols: 80,
        repo_key: None,
        workspace: None,
        no_repo_config: false,
        credentials: true,
        cred_rows: Default::default(),
        profile_id: None,
    };
    let guard: crate::runtime::adopt::SpawnGuard = Arc::new(|| true);
    let env = LaunchEnv(vec![("PATH".into(), "/usr/bin:/bin".into())]);
    // No credential: not spawned, it waits to be prepared again (never an
    // unknown outcome).
    let missing = launcher
        .clone()
        .spawn_guarded(request.clone(), env.clone(), guard.clone(), None)
        .await
        .unwrap_err();
    assert_eq!(
        missing.downcast_ref::<crate::runtime::adopt::NotSpawned>(),
        Some(&crate::runtime::adopt::NotSpawned::Wait),
        "{missing:#}"
    );
    let extra = launcher
        .spawn_guarded(
            SpawnRequest {
                group_id: None,
                credentials: false,
                ..request
            },
            with_credential(env, credential(KEY, "https://api.anthropic.com")),
            guard,
            None,
        )
        .await
        .unwrap_err();
    assert!(extra.to_string().contains("credential"), "{extra:#}");
}

/// A refusal's launch detail: its code and words, plain, within host
/// work's bound; a read's refusal maps to its code with its detail word.
#[test]
fn a_refusal_says_why_in_words() {
    let refused = CredRefused::new(Refusal::CredLocked, "keys\u{200b} locked\u{1b}[31m");
    assert_eq!(
        refused.detail(),
        "the account's credential wasn't resolved (cred_locked): keys locked[31m"
    );
    let long = CredRefused::new(Refusal::CredUnavailable, "é".repeat(800));
    assert!(long.detail().len() <= 1000);
    assert!(atem_client::session::host_work::failure_detail_ok(
        &long.detail()
    ));
    let from = CredRefused::from(crate::creds::read::LaunchRefusal {
        code: "no_key",
        detail: Some("both_kinds"),
        scope: None,
        text: "the global scope holds both".into(),
    });
    assert_eq!(from.refusal, Refusal::NoKey);
    assert_eq!(from.text, "both_kinds: the global scope holds both");
    for (code, refusal) in [
        ("cred_locked", Refusal::CredLocked),
        ("cred_no_grant", Refusal::CredNoGrant),
        ("cred_integrity", Refusal::CredIntegrity),
        ("cred_unavailable", Refusal::CredUnavailable),
    ] {
        let r = CredRefused::from(crate::creds::read::LaunchRefusal {
            code,
            detail: None,
            scope: None,
            text: "x".into(),
        });
        assert_eq!(r.refusal, refusal);
    }
    // A place that can't be told is never read as global alone.
    assert_eq!(no_place("why").refusal, Refusal::CredUnavailable);
}

/// `atem cred lock` with no runtime (the broker gone, or restarting): the
/// worker asks the cred agent itself at its next refresh. Unlocked, the key
/// is kept (a runtime's absence alone); locked or gone, it is dropped
/// within one refresh interval and the proxy answers 503 `cred_locked`
/// without the upstream.
#[tokio::test]
async fn with_no_runtime_a_lock_drops_the_key_within_a_refresh() {
    use crate::runtime::broker::{CRED_AGENT_FILE, CRED_REFRESH_MS};
    let upstream = Upstream::start().await;
    let state = tempfile::tempdir().unwrap();
    let agent = state.path().join("agent");
    std::fs::write(&agent, "unlocked").unwrap();
    let interval = Duration::from_millis(300);
    let mut rig = Rig::launch_with(
        &upstream,
        &[
            (CRED_AGENT_FILE, agent.display().to_string()),
            (CRED_REFRESH_MS, interval.as_millis().to_string()),
        ],
    )
    .await;
    // The runtime goes away.
    rig.sessions.clear();
    tokio::time::sleep(interval * 4).await;
    assert_eq!(rig.request(None).await.0, 200, "unlocked: kept");
    // `atem cred lock`, no runtime to tell.
    std::fs::write(&agent, "locked").unwrap();
    let locked_at = tokio::time::Instant::now();
    let before = upstream.seen().len();
    loop {
        let (status, body) = rig.request(None).await;
        if status == 503 {
            assert!(body.contains("cred_locked"), "{body}");
            break;
        }
        assert_eq!(status, 200);
        assert!(
            locked_at.elapsed() < interval * 10,
            "still served {:?} after the lock",
            locked_at.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Every request served before the drop reached the upstream; none
    // after it.
    let after = upstream.seen().len();
    assert_eq!(rig.request(None).await.0, 503);
    assert_eq!(upstream.seen().len(), after, "nothing went upstream");
    assert!(
        upstream.seen()[before..]
            .iter()
            .all(|s| s.api_key.as_deref() == Some(KEY))
    );
}

/// A session whose place can't be told yet is answered `cred_unavailable`:
/// nothing read, its key kept.
#[tokio::test]
async fn a_session_whose_place_cant_be_told_keeps_its_key() {
    let upstream = Upstream::start().await;
    let mut rig = Rig::launch(&upstream).await;
    let resolver = scripted(Ok(credential(NEWER, &upstream.base)));
    let as_resolver: Resolver = resolver.clone();
    upstream.status.store(401, Ordering::SeqCst);
    assert_eq!(rig.request(None).await.0, 401);
    // The refresh the 401 asked for: its place can't be told.
    let answered = std::cell::Cell::new(false);
    rig.until("a refresh asked", |r| {
        r.sessions[&r.sid].cred.as_ref().unwrap().wants()
    })
    .await;
    refresh_pass(&mut rig.sessions, &as_resolver, &|_, _| {
        answered.set(true);
        Some(Err("the repos aren't read".into()))
    });
    assert!(answered.get());
    upstream.status.store(200, Ordering::SeqCst);
    assert_eq!(rig.request(None).await.0, 200, "kept");
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0, "nothing read");
    rig.session().stop().unwrap();
}

/// A session no longer allowed a key (its profile no longer in use or no
/// longer listing `credentials`, no pinned list: no `place` in
/// `refresh_pass`) is answered `cred_unavailable` with `drop`: its
/// credential goes at once, nothing read.
#[tokio::test]
async fn a_session_no_longer_allowed_drops_its_key() {
    let upstream = Upstream::start().await;
    let mut rig = Rig::launch(&upstream).await;
    let resolver = scripted(Ok(credential(NEWER, &upstream.base)));
    let as_resolver: Resolver = resolver.clone();
    upstream.status.store(401, Ordering::SeqCst);
    assert_eq!(rig.request(None).await.0, 401);
    // The refresh the 401 asked for, answered by a pass that refuses it.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        for s in rig.sessions.values_mut() {
            s.pump();
        }
        refresh_pass(&mut rig.sessions, &as_resolver, &|_, _| None);
        upstream.status.store(200, Ordering::SeqCst);
        let (status, body) = rig.request(None).await;
        if status == 503 {
            assert!(body.contains("cred_unavailable"), "{body}");
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "never dropped");
    }
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0, "nothing read");
    rig.session().stop().unwrap();
}
