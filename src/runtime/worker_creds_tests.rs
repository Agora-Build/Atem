//! The worker's credential and its refreshes (`worker_creds`), with dummy
//! keys: what the key proxy is handed, when the broker is asked again, and
//! what each answer does to the credential held.
use super::*;

const KEY: &str = "sk-ant-dummy-worker-0001";
const NEWER: &str = "sk-ant-dummy-worker-0002";

fn credential(value: &str) -> WireCredential {
    WireCredential {
        kind: CredentialKind::ApiKey,
        upstream: "https://api.anthropic.com".into(),
        value: value.to_string().into(),
    }
}

fn value_of(source: &CredSource) -> Option<String> {
    let key = source.current().ok()?;
    match &key.header {
        KeyHeader::XApiKey(v) | KeyHeader::Bearer(v) => Some(v.to_string()),
    }
}

/// The launch's credential is handed out as one `Arc` until a refresh
/// resolves another (the same one again keeps the `Arc`, so the proxy
/// keeps its client); an auth token goes as `Authorization: Bearer`.
#[test]
fn the_credential_is_held_until_a_refresh_changes_it() {
    let source = CredSource::new(credential(KEY));
    let first = source.current().unwrap();
    assert_eq!(value_of(&source).as_deref(), Some(KEY));
    source.resolved(credential(KEY));
    assert!(Arc::ptr_eq(&first, &source.current().unwrap()), "kept");
    source.resolved(credential(NEWER));
    let newer = source.current().unwrap();
    assert!(!Arc::ptr_eq(&first, &newer));
    assert_eq!(value_of(&source).as_deref(), Some(NEWER));
    source.resolved(WireCredential {
        kind: CredentialKind::AuthToken,
        ..credential(NEWER)
    });
    assert!(matches!(
        source.current().unwrap().header,
        KeyHeader::Bearer(_)
    ));
    // The upstream is part of the credential too.
    let token = source.current().unwrap();
    source.resolved(WireCredential {
        kind: CredentialKind::AuthToken,
        upstream: "https://gateway.example.com/v1".into(),
        value: NEWER.to_string().into(),
    });
    assert!(!Arc::ptr_eq(&token, &source.current().unwrap()));
    assert_eq!(
        source.current().unwrap().base_url,
        "https://gateway.example.com/v1"
    );
    // Codex's OpenAI key goes as a bearer token too.
    let openai = CredSource::new(WireCredential {
        kind: CredentialKind::OpenaiApiKey,
        upstream: "https://api.openai.com/v1".into(),
        value: KEY.to_string().into(),
    });
    assert!(matches!(
        openai.current().unwrap().header,
        KeyHeader::Bearer(_)
    ));
    assert_eq!(value_of(&openai).as_deref(), Some(KEY));
    assert_eq!(
        openai.current().unwrap().base_url,
        "https://api.openai.com/v1"
    );
}

/// Each provider takes only its own kind of credential: a key never
/// reaches another provider's API.
#[test]
fn a_credential_kind_belongs_to_one_provider() {
    use crate::session::Provider;
    for (kind, claude, codex) in [
        (CredentialKind::ApiKey, true, false),
        (CredentialKind::AuthToken, true, false),
        (CredentialKind::OpenaiApiKey, false, true),
    ] {
        assert_eq!(kind.for_provider(Provider::Claude), claude, "{kind:?}");
        assert_eq!(kind.for_provider(Provider::Codex), codex, "{kind:?}");
    }
}

/// `cred_locked`, `cred_no_grant`, `no_key` and `cred_integrity` drop the
/// credential at once, each answered with its own refusal; a refresh that
/// resolves again brings it back.
#[test]
fn a_hard_refusal_drops_the_credential_at_once() {
    for (refusal, proxy) in [
        (Refusal::CredLocked, ProxyRefusal::Locked),
        (Refusal::CredNoGrant, ProxyRefusal::NoGrant),
        (Refusal::NoKey, ProxyRefusal::NoKey),
        (Refusal::CredIntegrity, ProxyRefusal::Integrity),
    ] {
        let source = CredSource::new(credential(KEY));
        source.refused(refusal);
        assert_eq!(source.current().err(), Some(proxy), "{refusal:?}");
        assert!(!source.holds());
        // A request found none: a refresh is wanted.
        assert_eq!(source.asked(), (false, true));
        source.resolved(credential(KEY));
        assert_eq!(value_of(&source).as_deref(), Some(KEY));
    }
}

/// `cred_unavailable` keeps the last credential until its window since
/// the last refresh that resolved it ends, then drops it
/// (`cred_unavailable`); a resolve starts the window again. Time is moved
/// (`advance_clock`), never slept on: a loaded runner overshoots a sleep,
/// and the window's real length leaves minutes for any stall.
#[test]
fn unavailable_keeps_the_credential_for_its_window() {
    assert_eq!(KEEP_UNAVAILABLE, Duration::from_secs(600));
    let half = KEEP_UNAVAILABLE / 2;
    let source = CredSource::new(credential(KEY));
    source.refused(Refusal::CredUnavailable);
    assert_eq!(value_of(&source).as_deref(), Some(KEY));
    advance_clock(half);
    assert_eq!(value_of(&source).as_deref(), Some(KEY), "within its window");
    advance_clock(half);
    assert_eq!(source.current().err(), Some(ProxyRefusal::Unavailable));
    // A resolve restarts the window: kept half of it on (the first
    // resolve's window long over), dropped at its end.
    source.resolved(credential(KEY));
    advance_clock(half);
    source.expire();
    assert!(source.holds(), "the window restarted");
    advance_clock(half);
    source.expire();
    assert!(!source.holds(), "and ends");
}

/// An upstream 401 for the credential held asks a refresh at once; one for
/// a credential already swapped out doesn't.
#[test]
fn a_401_for_the_held_credential_asks_a_refresh() {
    let source = CredSource::new(credential(KEY));
    let old = source.current().unwrap();
    source.resolved(credential(NEWER));
    source.invalidate(&old);
    assert_eq!(source.asked(), (false, false));
    let held = source.current().unwrap();
    source.invalidate(&held);
    assert_eq!(source.asked(), (true, false));
    source.clear_asked();
    assert_eq!(source.asked(), (false, false));
}

fn times(every: Duration, answer_wait: Duration) -> CredTimes {
    CredTimes {
        every,
        answer_wait,
        keep: KEEP_UNAVAILABLE,
    }
}

/// When the broker is asked: every `every`, at once after a 401, soon
/// (10 s apart) while a request finds none; one at a time. Only the answer
/// to the refresh awaited applies.
#[test]
fn refreshes_are_asked_when_due_and_answered_by_seq() {
    let source = CredSource::new(credential(KEY));
    let mut r = Refreshes::new(source.clone(), times(REFRESH_EVERY, ANSWER_WAIT));
    assert_eq!(r.due(true), Due::Nothing, "just resolved");
    advance_clock(REFRESH_EVERY);
    assert_eq!(r.due(true), Due::Ask(1));
    assert_eq!(r.due(true), Due::Nothing, "one at a time");
    // Another seq's answer is dropped; its own applies.
    r.credential(7, credential(NEWER));
    assert_eq!(value_of(&source).as_deref(), Some(KEY));
    r.credential(1, credential(NEWER));
    assert_eq!(value_of(&source).as_deref(), Some(NEWER));
    // A 401: at once (a minute between periodic ones from here).
    let mut r = Refreshes::new(source.clone(), CredTimes::default());
    assert_eq!(r.due(true), Due::Nothing);
    let held = source.current().unwrap();
    source.invalidate(&held);
    assert_eq!(r.due(true), Due::Ask(1));
    assert!(r.refused(Some(1), Refusal::CredNoGrant, false));
    assert_eq!(source.current().err(), Some(ProxyRefusal::NoGrant));
    // No credential, a request found none: not before WANTED_GAP.
    assert_eq!(r.due(true), Due::Nothing);
    // The broker went away: its answer never comes, ask again.
    let mut r = Refreshes::new(
        CredSource::new(credential(KEY)),
        times(Duration::ZERO, ANSWER_WAIT),
    );
    assert_eq!(r.due(true), Due::Ask(1));
    r.disconnected();
    assert_eq!(r.due(true), Due::Ask(2));
    assert_eq!(ANSWER_WAIT, Duration::from_secs(30));
    assert_eq!(REFRESH_EVERY, Duration::from_secs(60));
}

/// A refreshed credential of another provider's kind (an Anthropic key for
/// a Codex agent, as an older broker adopting the worker could send) is
/// never held: the credential held goes at once (`cred_unavailable`); one
/// of the provider's own kind is held as any refresh's.
#[test]
fn a_refreshed_credential_of_another_provider_is_dropped() {
    use crate::session::Provider;
    let openai = |value: &str| WireCredential {
        kind: CredentialKind::OpenaiApiKey,
        upstream: "https://api.openai.com/v1".into(),
        value: value.to_string().into(),
    };
    let source = CredSource::new(openai(KEY));
    let mut r = Refreshes::new(source.clone(), times(Duration::ZERO, ANSWER_WAIT))
        .for_provider(Provider::Codex);
    assert_eq!(r.due(true), Due::Ask(1));
    assert!(!r.credential(1, openai(NEWER)));
    assert_eq!(value_of(&source).as_deref(), Some(NEWER));
    assert_eq!(r.due(true), Due::Ask(2));
    assert!(
        r.credential(2, credential(KEY)),
        "an Anthropic key for Codex"
    );
    assert!(!source.holds());
    assert_eq!(source.current().err(), Some(ProxyRefusal::Unavailable));
    // Claude Code's refreshes take only Anthropic's kinds.
    let source = CredSource::new(credential(KEY));
    let mut r = Refreshes::new(source.clone(), times(Duration::ZERO, ANSWER_WAIT))
        .for_provider(Provider::Claude);
    assert_eq!(r.due(true), Due::Ask(1));
    assert!(r.credential(1, openai(NEWER)));
    assert!(!source.holds());
}

/// `cred_unavailable` marked `drop` (the session may no longer hold a key)
/// drops at once; unmarked, it keeps the credential within its window.
#[test]
fn an_unavailable_answer_marked_drop_drops_at_once() {
    let source = CredSource::new(credential(KEY));
    let mut r = Refreshes::new(source.clone(), times(Duration::ZERO, ANSWER_WAIT));
    assert_eq!(r.due(true), Due::Ask(1));
    assert!(!r.refused(Some(1), Refusal::CredUnavailable, false));
    assert!(source.holds());
    // Kept only while the cred agent is unlocked: it is asked next.
    assert_eq!(r.due(true), Due::Probe);
    assert!(!r.probed(AgentState::Unlocked));
    assert_eq!(r.due(true), Due::Ask(2));
    assert!(r.refused(Some(2), Refusal::CredUnavailable, true));
    assert_eq!(source.current().err(), Some(ProxyRefusal::Unavailable));
}

/// A `cred_unavailable` answer with the cred agent locked (the runtime
/// failed before it asked the agent, at the Station's address say): the
/// worker's own probe drops the key at once.
#[test]
fn an_unavailable_answer_with_the_agent_locked_drops_the_key() {
    let source = CredSource::new(credential(KEY));
    let mut r = Refreshes::new(source.clone(), times(Duration::ZERO, ANSWER_WAIT));
    assert_eq!(r.due(true), Due::Ask(1));
    assert!(!r.refused(Some(1), Refusal::CredUnavailable, false));
    assert_eq!(r.due(true), Due::Probe);
    assert!(r.probed(AgentState::Locked));
    assert_eq!(source.current().err(), Some(ProxyRefusal::Locked));
}

/// The key's own buffer is locked, best effort, never the process: a
/// worker holding one keeps a tiny `VmLck` (Linux), and a failure changes
/// nothing else.
#[test]
fn only_the_keys_pages_are_locked() {
    let source = CredSource::new(credential(KEY));
    assert!(source.holds());
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let locked_kb: u64 = status
            .lines()
            .find_map(|l| l.strip_prefix("VmLck:"))
            .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
            .unwrap();
        assert!(
            locked_kb < 1024,
            "VmLck {locked_kb} kB: more than the key's pages"
        );
    }
}

/// No broker to ask (no runtime, or one restarting): the refresh asks the
/// cred agent itself. Locked or not running drops the credential at once
/// (`cred_locked`: `atem cred lock` with no runtime) and voids earlier
/// asks; unlocked, or no answer, keeps it within its window. One probe at
/// a time.
#[test]
fn with_no_broker_the_cred_agent_is_asked() {
    let source = CredSource::new(credential(KEY));
    let mut r = Refreshes::new(source.clone(), times(Duration::ZERO, ANSWER_WAIT));
    assert_eq!(r.due(false), Due::Probe);
    assert_eq!(r.due(false), Due::Nothing, "one probe at a time");
    assert!(!r.probed(AgentState::Unlocked));
    assert!(source.holds(), "unlocked: a runtime's failure, the window");
    assert_eq!(r.due(false), Due::Probe);
    assert!(!r.probed(AgentState::Unknown));
    assert!(source.holds());
    assert_eq!(r.due(false), Due::Probe);
    assert!(r.probed(AgentState::Locked));
    assert_eq!(source.current().err(), Some(ProxyRefusal::Locked));
    // A probe's answer with no probe asked does nothing.
    assert!(!r.probed(AgentState::Locked));
}

/// An asked refresh unanswered for `answer_wait` asks the cred agent: a
/// locked one drops the credential, and the late answer is ignored.
#[test]
fn an_unanswered_refresh_asks_the_cred_agent() {
    let source = CredSource::new(credential(KEY));
    let mut r = Refreshes::new(source.clone(), times(Duration::ZERO, ANSWER_WAIT));
    let Due::Ask(seq) = r.due(true) else {
        panic!("a refresh is due")
    };
    assert_eq!(r.due(true), Due::Nothing);
    advance_clock(ANSWER_WAIT);
    assert_eq!(r.due(true), Due::Probe);
    assert!(r.probed(AgentState::Locked));
    r.credential(seq, credential(KEY));
    assert_eq!(source.current().err(), Some(ProxyRefusal::Locked), "late");
}

/// A probe that began before a refresh resolved the credential is stale:
/// its `locked` drops nothing.
#[test]
fn a_probe_older_than_a_resolve_drops_nothing() {
    let source = CredSource::new(credential(KEY));
    let mut r = Refreshes::new(source.clone(), times(Duration::ZERO, ANSWER_WAIT));
    assert_eq!(r.due(false), Due::Probe);
    advance_clock(Duration::from_millis(5));
    source.resolved(credential(NEWER));
    assert!(!r.probed(AgentState::Locked));
    assert_eq!(value_of(&source).as_deref(), Some(NEWER));
}

/// `atem cred lock` (an unasked `cred_locked`) drops the credential at
/// once, and an answer to a refresh asked before it (a resolve that
/// finished just after the lock) never brings it back; the next refresh's
/// answer does.
#[test]
fn a_lock_drops_the_credential_and_outruns_earlier_answers() {
    let source = CredSource::new(credential(KEY));
    let mut r = Refreshes::new(source.clone(), times(Duration::ZERO, ANSWER_WAIT));
    let Due::Ask(asked) = r.due(true) else {
        panic!("a refresh is due")
    };
    assert!(r.refused(None, Refusal::CredLocked, true));
    assert_eq!(source.current().err(), Some(ProxyRefusal::Locked));
    r.credential(asked, credential(KEY));
    assert_eq!(
        source.current().err(),
        Some(ProxyRefusal::Locked),
        "ignored"
    );
    let Due::Ask(next) = r.due(true) else {
        panic!("a refresh is due")
    };
    assert!(next > asked);
    r.credential(next, credential(KEY));
    assert_eq!(value_of(&source).as_deref(), Some(KEY));
}

/// The agent's environment: no provider key name (whatever it held), the
/// proxy's two, and `NO_PROXY`/`no_proxy` with `127.0.0.1` and `localhost`
/// added once to what they held.
#[test]
fn the_agent_gets_the_proxy_and_no_key() {
    let vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = [
        ("PATH", "/bin"),
        ("ANTHROPIC_API_KEY", "sk-real"),
        ("ANTHROPIC_BASE_URL", "https://elsewhere"),
        ("CLAUDE_CODE_USE_BEDROCK", "1"),
        ("NO_PROXY", "corp.example, localhost"),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v.into()))
    .collect();
    let env = agent_env(
        vars,
        [
            ("ANTHROPIC_BASE_URL", "http://127.0.0.1:4242".into()),
            ("ANTHROPIC_AUTH_TOKEN", "token".into()),
        ],
    );
    let get = |name: &str| -> Vec<String> {
        env.iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.to_string_lossy().into_owned())
            .collect()
    };
    assert!(get("ANTHROPIC_API_KEY").is_empty());
    assert!(get("CLAUDE_CODE_USE_BEDROCK").is_empty());
    assert_eq!(get("ANTHROPIC_BASE_URL"), ["http://127.0.0.1:4242"]);
    assert_eq!(get("ANTHROPIC_AUTH_TOKEN"), ["token"]);
    assert_eq!(get("NO_PROXY"), ["corp.example,localhost,127.0.0.1"]);
    assert_eq!(get("no_proxy"), ["127.0.0.1,localhost"]);
    assert_eq!(get("PATH"), ["/bin"]);
}

/// Codex's environment: nothing that could carry a key, a login or another
/// endpoint (every `OPENAI_*`, `CODEX_API_KEY`, `CODEX_ACCESS_TOKEN`,
/// `CODEX_OSS_*`, `CODEX_EXEC_SERVER_URL` and the rest), its provider's
/// token variable once with the session token, `NO_PROXY`/`no_proxy` naming
/// the loopback; its home and everything else kept. Never `CODEX_API_KEY`.
#[test]
fn codex_gets_the_token_and_no_key_or_endpoint() {
    let vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = [
        ("PATH", "/bin"),
        ("CODEX_HOME", "/home/u/.codex"),
        ("CODEX_CLI_ARGS", "--search"),
        ("OPENAI_API_KEY", "sk-real"),
        ("OPENAI_BASE_URL", "https://elsewhere"),
        ("OPENAI_ORGANIZATION", "org"),
        ("OPENAI_IDENTITY_TOKEN_FILE", "/tok"),
        ("CODEX_API_KEY", "sk-codex"),
        ("CODEX_ACCESS_TOKEN", "pat"),
        ("CODEX_OSS_BASE_URL", "http://127.0.0.1:11434"),
        ("CODEX_OSS_PORT", "11434"),
        ("CODEX_EXEC_SERVER_URL", "ws://x"),
        ("CODEX_GUARDIAN_DECISIONS_API_KEY", "g"),
        ("CODEX_AUTHAPI_BASE_URL", "https://auth"),
        ("CODEX_REFRESH_TOKEN_URL_OVERRIDE", "https://r"),
        ("CODEX_AGENT_IDENTITY_TOKEN", "t"),
        ("CODEX_ATEM_PROXY_TOKEN", "an-earlier-token"),
        ("HTTPS_PROXY", "http://corp:3128"),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v.into()))
    .collect();
    let env = codex_env(vars, ("CODEX_ATEM_PROXY_TOKEN", "token".into()));
    let get = |name: &str| -> Vec<String> {
        env.iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.to_string_lossy().into_owned())
            .collect()
    };
    for gone in [
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "OPENAI_ORGANIZATION",
        "OPENAI_IDENTITY_TOKEN_FILE",
        "CODEX_API_KEY",
        "CODEX_ACCESS_TOKEN",
        "CODEX_OSS_BASE_URL",
        "CODEX_OSS_PORT",
        "CODEX_EXEC_SERVER_URL",
        "CODEX_GUARDIAN_DECISIONS_API_KEY",
        "CODEX_AUTHAPI_BASE_URL",
        "CODEX_REFRESH_TOKEN_URL_OVERRIDE",
        "CODEX_AGENT_IDENTITY_TOKEN",
    ] {
        assert!(get(gone).is_empty(), "{gone}");
    }
    assert_eq!(get("CODEX_ATEM_PROXY_TOKEN"), ["token"]);
    assert_eq!(get("CODEX_HOME"), ["/home/u/.codex"]);
    assert_eq!(get("CODEX_CLI_ARGS"), ["--search"]);
    assert_eq!(get("HTTPS_PROXY"), ["http://corp:3128"]);
    assert_eq!(get("NO_PROXY"), ["127.0.0.1,localhost"]);
    assert_eq!(get("no_proxy"), ["127.0.0.1,localhost"]);
    assert_eq!(get("PATH"), ["/bin"]);
    assert!(!env.iter().any(|(_, v)| v == "sk-real" || v == "sk-codex"));
}

/// The proxy takes an `http://` loopback upstream only in a test or debug
/// build, and only for a credential that names one.
#[test]
fn an_http_upstream_is_allowed_only_for_a_loopback_fake() {
    use crate::runtime::key_proxy::Api;
    assert!(
        proxy_limits(
            Api::Anthropic,
            &WireCredential {
                upstream: "http://127.0.0.1:9".into(),
                ..credential(KEY)
            }
        )
        .allow_http_loopback
    );
    assert!(!proxy_limits(Api::Anthropic, &credential(KEY)).allow_http_loopback);
    // Codex's proxy: OpenAI's paths.
    let codex = proxy_limits(Api::OpenAi, &credential(KEY));
    assert_eq!(codex.api, Api::OpenAi);
    assert_eq!(
        codex.allowed_paths,
        ["/v1/responses", "/v1/memories/trace_summarize"]
    );
}

/// The proxy refuses a request with each refusal's status while no
/// credential is held, without reaching any upstream.
#[tokio::test]
async fn the_proxy_answers_a_dropped_credential_with_its_code() {
    let source = CredSource::new(credential(KEY));
    let proxy = crate::runtime::key_proxy::start(
        source.clone(),
        proxy_limits(crate::runtime::key_proxy::Api::Anthropic, &credential(KEY)),
    )
    .await
    .unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    for (refusal, status, code) in [
        (Refusal::CredLocked, 503, "cred_locked"),
        (Refusal::CredNoGrant, 403, "cred_no_grant"),
        (Refusal::NoKey, 401, "no_key"),
        (Refusal::CredIntegrity, 403, "cred_integrity"),
    ] {
        source.drop_now(refusal);
        let resp = client
            .post(format!("http://127.0.0.1:{}/v1/messages", proxy.port()))
            .bearer_auth(proxy.token())
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), status, "{refusal:?}");
        let body: serde_json::Value = resp.json().await.unwrap();
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .starts_with(&format!("{code}:")),
            "{body}"
        );
    }
    proxy.shutdown().await;
}

/// Codex's proxy refuses with each refusal's status in OpenAI's error shape
/// (`{"error":{"message","type","code"}}`, the code #237's), naming the
/// OpenAI key, without reaching any upstream.
#[tokio::test]
async fn codex_s_proxy_answers_a_dropped_credential_in_openai_s_shape() {
    let openai = WireCredential {
        kind: CredentialKind::OpenaiApiKey,
        upstream: "https://api.openai.com/v1".into(),
        value: "sk-openai-dummy-worker-0001".to_string().into(),
    };
    let source = CredSource::new(openai.clone());
    let proxy = crate::runtime::key_proxy::start(
        source.clone(),
        proxy_limits(crate::runtime::key_proxy::Api::OpenAi, &openai),
    )
    .await
    .unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    for (refusal, status, code) in [
        (Refusal::CredLocked, 503, "cred_locked"),
        (Refusal::CredNoGrant, 403, "cred_no_grant"),
        (Refusal::NoKey, 401, "no_key"),
        (Refusal::CredIntegrity, 403, "cred_integrity"),
    ] {
        source.drop_now(refusal);
        let resp = client
            .post(format!("http://127.0.0.1:{}/v1/responses", proxy.port()))
            .bearer_auth(proxy.token())
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), status, "{refusal:?}");
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], code, "{body}");
        assert!(body.get("type").is_none(), "{body}");
        let message = body["error"]["message"].as_str().unwrap();
        assert!(message.starts_with(&format!("{code}:")), "{body}");
        assert!(!message.contains("Anthropic"), "{body}");
    }
    proxy.shutdown().await;
}
