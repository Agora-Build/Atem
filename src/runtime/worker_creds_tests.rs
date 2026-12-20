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
/// (`cred_unavailable`).
#[test]
fn unavailable_keeps_the_credential_for_its_window() {
    let source = CredSource::keeping(credential(KEY), Duration::from_millis(300));
    source.refused(Refusal::CredUnavailable);
    assert_eq!(value_of(&source).as_deref(), Some(KEY));
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(source.current().err(), Some(ProxyRefusal::Unavailable));
    // A resolve restarts the window.
    source.resolved(credential(KEY));
    std::thread::sleep(Duration::from_millis(200));
    source.expire();
    assert!(source.holds());
    assert_eq!(KEEP_UNAVAILABLE, Duration::from_secs(600));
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

/// When the broker is asked: every `every`, at once after a 401, soon
/// (10 s apart) while a request finds none; one at a time, never with no
/// broker; an answer that never comes counts as `cred_unavailable`. Only
/// the answer to the refresh awaited applies.
#[test]
fn refreshes_are_asked_when_due_and_answered_by_seq() {
    let source = CredSource::new(credential(KEY));
    let mut r = Refreshes::new(source.clone(), Duration::from_millis(200));
    assert_eq!(r.due(true), None, "just resolved");
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(r.due(false), None, "no broker to ask");
    assert_eq!(r.due(true), Some(1));
    assert_eq!(r.due(true), None, "one at a time");
    // Another seq's answer is dropped; its own applies.
    r.credential(7, credential(NEWER));
    assert_eq!(value_of(&source).as_deref(), Some(KEY));
    r.credential(1, credential(NEWER));
    assert_eq!(value_of(&source).as_deref(), Some(NEWER));
    // A 401: at once (a minute between periodic ones from here).
    let mut r = Refreshes::new(source.clone(), REFRESH_EVERY);
    assert_eq!(r.due(true), None);
    let held = source.current().unwrap();
    source.invalidate(&held);
    assert_eq!(r.due(true), Some(1));
    r.refused(Some(1), Refusal::CredNoGrant);
    assert_eq!(source.current().err(), Some(ProxyRefusal::NoGrant));
    // No credential, a request found none: not before WANTED_GAP.
    assert_eq!(r.due(true), None);
    // The broker went away: its answer never comes, ask again.
    let mut r = Refreshes::new(CredSource::new(credential(KEY)), Duration::ZERO);
    assert_eq!(r.due(true), Some(1));
    r.disconnected();
    assert_eq!(r.due(true), Some(2));
    assert_eq!(ANSWER_WAIT, Duration::from_secs(30));
    assert_eq!(REFRESH_EVERY, Duration::from_secs(60));
}

/// `atem cred lock` (an unasked `cred_locked`) drops the credential at
/// once, and an answer to a refresh asked before it (a resolve that
/// finished just after the lock) never brings it back; the next refresh's
/// answer does.
#[test]
fn a_lock_drops_the_credential_and_outruns_earlier_answers() {
    let source = CredSource::new(credential(KEY));
    let mut r = Refreshes::new(source.clone(), Duration::ZERO);
    let asked = r.due(true).unwrap();
    r.refused(None, Refusal::CredLocked);
    assert_eq!(source.current().err(), Some(ProxyRefusal::Locked));
    r.credential(asked, credential(KEY));
    assert_eq!(
        source.current().err(),
        Some(ProxyRefusal::Locked),
        "ignored"
    );
    let next = r.due(true).unwrap();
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

/// The proxy takes an `http://` loopback upstream only in a test or debug
/// build, and only for a credential that names one.
#[test]
fn an_http_upstream_is_allowed_only_for_a_loopback_fake() {
    assert!(
        proxy_limits(&WireCredential {
            upstream: "http://127.0.0.1:9".into(),
            ..credential(KEY)
        })
        .allow_http_loopback
    );
    assert!(!proxy_limits(&credential(KEY)).allow_http_loopback);
}

/// The proxy refuses a request with each refusal's status while no
/// credential is held, without reaching any upstream.
#[tokio::test]
async fn the_proxy_answers_a_dropped_credential_with_its_code() {
    let source = CredSource::new(credential(KEY));
    let proxy = crate::runtime::key_proxy::start(source.clone(), proxy_limits(&credential(KEY)))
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
