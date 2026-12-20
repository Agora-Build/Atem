//! The `credentials` launch mode end to end in this process: a session
//! whose worker (served here, `Launcher::InProcess`) runs the key proxy, a
//! `/bin/sh` agent that records its environment and sends requests through
//! the proxy with Python's `urllib`, a fake upstream on 127.0.0.1 (`http`,
//! which test builds allow), and a fake resolver for the refreshes. Dummy
//! keys only.
use super::*;
use crate::runtime::adopt::{Adoption, SpawnRequest, SpawnWorkspace};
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
/// the projects it was asked for kept.
struct Scripted {
    answers: Mutex<Vec<Result<WireCredential, CredRefused>>>,
    asked: Mutex<Vec<Option<String>>>,
    calls: AtomicUsize,
}

impl CredResolver for Scripted {
    fn resolve(
        &self,
        project: Option<&str>,
        _: &mut KeptRows,
    ) -> Result<WireCredential, CredRefused> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.asked.lock().unwrap().push(project.map(str::to_owned));
        let answers = self.answers.lock().unwrap();
        answers.first().cloned().expect("an answer")
    }
}

fn scripted(answer: Result<WireCredential, CredRefused>) -> Arc<Scripted> {
    Arc::new(Scripted {
        answers: Mutex::new(vec![answer]),
        asked: Mutex::default(),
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

/// The agent: records its environment (written whole, then renamed: the
/// test waits for the file, and a redirect alone creates it before `env`
/// writes a byte), then for each `req-<n>` file sends
/// one request through the key proxy (`ANTHROPIC_BASE_URL`, its
/// `ANTHROPIC_AUTH_TOKEN` as a bearer token, `NO_PROXY` honoured) and
/// writes `resp-<n>` with its status and body.
const AGENT: &str = r#"#!/bin/sh
env > "$AGENT_DIR/env.tmp" && mv "$AGENT_DIR/env.tmp" "$AGENT_DIR/env.txt"
exec python3 -I -c '
import os, sys, time, urllib.request, urllib.error
d = os.environ["AGENT_DIR"]
n = 1
while True:
    q = os.path.join(d, "req-%d" % n)
    if not os.path.exists(q):
        time.sleep(0.05)
        continue
    r = urllib.request.Request(os.environ["ANTHROPIC_BASE_URL"] + "/v1/messages", data=b"{}", method="POST",
        headers={"Authorization": "Bearer " + os.environ["ANTHROPIC_AUTH_TOKEN"], "content-type": "application/json"})
    try:
        with urllib.request.urlopen(r, timeout=10) as a:
            out = "%d %s" % (a.status, a.read().decode())
    except urllib.error.HTTPError as e:
        out = "%d %s" % (e.code, e.read().decode())
    except Exception as e:
        out = "0 %s" % e
    with open(os.path.join(d, "resp-%d.tmp" % n), "w") as f:
        f.write(out)
    os.replace(os.path.join(d, "resp-%d.tmp" % n), os.path.join(d, "resp-%d" % n))
    n += 1
'
"#;

struct Rig {
    dir: tempfile::TempDir,
    agent_dir: PathBuf,
    sessions: BTreeMap<SessionId, BrokerSession>,
    sid: SessionId,
    next: usize,
}

impl Rig {
    async fn launch(upstream: &Upstream) -> Self {
        Self::launch_with(upstream, &[]).await
    }

    /// [`Rig::launch`] with `markers` in the launch environment (the
    /// in-process worker's cred agent file and refresh interval).
    async fn launch_with(upstream: &Upstream, markers: &[(&str, String)]) -> Self {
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
            model: None,
            models: Vec::new(),
            session_id: SessionId::new(),
            process_gen: uuid::Uuid::new_v4().to_string(),
            provider: Provider::Claude,
            args: vec![],
            cwd: cwd.clone(),
            rows: 24,
            cols: 80,
            workspace: Some(SpawnWorkspace {
                id: "ws-aaaaaaaaaaaa".into(),
                project: Some("github.com/agora-build/dialf".into()),
                dir_id: crate::runtime::workspaces::DirId::of(&std::fs::metadata(&cwd).unwrap()),
            }),
            no_repo_config: false,
            credentials: true,
            cred_rows: Default::default(),
            profile_id: None,
        };
        let env = LaunchEnv(vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("HOME".into(), dir.path().display().to_string()),
            ("CLAUDE_CLI_BIN".into(), agent.display().to_string()),
            ("AGENT_DIR".into(), agent_dir.display().to_string()),
            ("NO_PROXY".into(), "corp.example".into()),
        ]);
        let mut env = env;
        env.0
            .extend(markers.iter().map(|(k, v)| (k.to_string(), v.clone())));
        let guard: crate::runtime::adopt::SpawnGuard = Arc::new(|| true);
        let (handle, created) = launcher
            .spawn_guarded(
                request.clone(),
                env,
                Some(credential(KEY, &upstream.base)),
                guard,
                None,
            )
            .await
            .unwrap();
        let session = BrokerSession::launched(handle, &request, created);
        let sid = request.session_id.clone();
        let mut rig = Rig {
            dir,
            agent_dir,
            sessions: BTreeMap::from([(sid.clone(), session)]),
            sid,
            next: 1,
        };
        rig.until(|r| r.agent_dir.join("env.txt").exists()).await;
        rig
    }

    /// Pumps the sessions and runs the refresh pass until `done` holds.
    async fn until_with(
        &mut self,
        resolver: Option<&Resolver>,
        mut done: impl FnMut(&Self) -> bool,
    ) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            for s in self.sessions.values_mut() {
                s.pump();
            }
            if let Some(resolver) = resolver {
                refresh_pass(&mut self.sessions, resolver, &|_| true);
            }
            if done(self) {
                return;
            }
            assert!(tokio::time::Instant::now() < deadline, "not reached");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn until(&mut self, done: impl FnMut(&Self) -> bool) {
        self.until_with(None, done).await;
    }

    /// One request of the agent's through the proxy: its status and body.
    async fn request(&mut self, resolver: Option<&Resolver>) -> (u16, String) {
        let n = self.next;
        self.next += 1;
        std::fs::write(self.agent_dir.join(format!("req-{n}")), "").unwrap();
        let resp = self.agent_dir.join(format!("resp-{n}"));
        self.until_with(resolver, |_| resp.exists()).await;
        let text = std::fs::read_to_string(&resp).unwrap();
        let (status, body) = text.split_once(' ').unwrap();
        (status.parse().unwrap(), body.to_string())
    }

    fn env_text(&self) -> String {
        std::fs::read_to_string(self.agent_dir.join("env.txt")).unwrap()
    }

    fn session(&mut self) -> &mut BrokerSession {
        self.sessions.get_mut(&self.sid).unwrap()
    }
}

fn var<'a>(env: &'a str, name: &str) -> Option<&'a str> {
    env.lines()
        .find_map(|line| line.strip_prefix(&format!("{name}=")))
}

/// The agent sees only the proxy's address and its session token (no key
/// anywhere in its environment, `NO_PROXY` kept and extended); its request
/// reaches the upstream with the real key as `x-api-key` and never its
/// token; an upstream 401 has the worker ask for the credential again at
/// once, and the next request carries the one resolved; `atem cred lock`
/// (`drop_all`) has the proxy refuse `cred_locked` (503) without reaching
/// the upstream.
#[tokio::test]
async fn the_agent_reaches_the_upstream_only_through_its_proxy() {
    let upstream = Upstream::start().await;
    let mut rig = Rig::launch(&upstream).await;
    let env = rig.env_text();
    assert!(!env.contains(KEY), "the key in the agent's environment");
    let base = var(&env, "ANTHROPIC_BASE_URL").unwrap();
    assert!(base.starts_with("http://127.0.0.1:"), "{base}");
    let token = var(&env, "ANTHROPIC_AUTH_TOKEN").unwrap().to_string();
    assert_eq!(token.len(), 64, "128+ random bits");
    assert!(var(&env, "ANTHROPIC_API_KEY").is_none());
    assert_eq!(
        var(&env, "NO_PROXY"),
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
    rig.until_with(Some(&as_resolver), |_| {
        resolver.calls.load(Ordering::SeqCst) >= 1
    })
    .await;
    assert_eq!(
        resolver.asked.lock().unwrap()[0].as_deref(),
        Some("github.com/agora-build/dialf"),
        "the launch's project"
    );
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
    assert_eq!(drop_all(&mut rig.sessions), 1);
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
    rig.until(|r| r.sessions[&r.sid].state != SessionState::Running)
        .await;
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
/// session refreshes it for the launch's project (from the worker's
/// record), and the old broker's state is gone.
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
    assert_eq!(
        session.cred.as_ref().unwrap().project.as_deref(),
        Some("github.com/agora-build/dialf")
    );
    rig.sessions.insert(sid.clone(), session);
    assert_eq!(rig.request(None).await.0, 200);
    let seen = upstream.seen();
    assert_eq!(seen.last().unwrap().api_key.as_deref(), Some(KEY));
    // The adopted session refreshes through the new broker.
    let resolver = scripted(Ok(credential(NEWER, &upstream.base)));
    let as_resolver: Resolver = resolver.clone();
    upstream.status.store(401, Ordering::SeqCst);
    assert_eq!(rig.request(Some(&as_resolver)).await.0, 401);
    rig.until_with(Some(&as_resolver), |_| {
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
        model: None,
        models: Vec::new(),
        session_id: SessionId::new(),
        process_gen: uuid::Uuid::new_v4().to_string(),
        provider: Provider::Claude,
        args: vec![],
        cwd: dir.path().to_path_buf(),
        rows: 24,
        cols: 80,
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
        .spawn_guarded(request.clone(), env.clone(), None, guard.clone(), None)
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
                credentials: false,
                ..request
            },
            env,
            Some(credential(KEY, "https://api.anthropic.com")),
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
    let refused = CredRefused::new(Refusal::CredLocked, "keys locked\u{1b}[31m");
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
    // A project that couldn't be read is never read as global alone.
    assert_eq!(
        project_of(None).unwrap_err().refusal,
        Refusal::CredUnavailable
    );
    assert_eq!(project_of(Some("local:/w")), Ok("local:/w"));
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

/// A session no longer allowed a key (its profile no longer lists
/// `credentials`, hosting off, no pinned list: `refresh_pass`'s `allowed`)
/// is answered `cred_unavailable` with `drop`: its credential goes at once,
/// nothing read.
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
        refresh_pass(&mut rig.sessions, &as_resolver, &|_| false);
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
