// Sign-in modes and models as the bridge serves them (designs/agent-auth.md
// §3, §4): `host_agent_options`, a launch's `auth` and `model`, its report,
// and the sign-ins launches wait on, with scripted terminals and with the
// fake CLIs through the real one. Included in `host_work_bridge.rs`'s
// `local_tests` (the rig); every name here starts with `aa_`.

use super::agent_auth_bridge::{Login, Terminal};
use crate::runtime::agent_auth::Decision;
use crate::runtime::sign_in::{SignInFailure, SignInKind, SignInProvider, SignInState};
use crate::session_protocol::membership::r9log::{TestLog, host_now as now, secret};
use atem_client::channel::Principal;
use atem_client::session::agent_options::{
    self as ao, AuthCheck, AuthMode, LaunchReport, Refusal, SignInAction, SignInCode,
};
use atem_client::session::workspace::{RootPath, WorkspaceSpec};
use std::os::unix::fs::PermissionsExt;

const WAIT: Duration = Duration::from_secs(60);

fn aa_native(device: &str) -> Authority {
    let mut log = TestLog::genesis("acct", &secret("agent auth astation"));
    log.add_host("host", 1, &secret("agent auth host"));
    log.add_native(device, &["control", "view"]);
    Authority::resolve(
        &log.log,
        &Principal::Native {
            device_id: device.into(),
        },
        None,
        "host",
        1,
        &now(),
        &|_| false,
    )
    .unwrap()
}

fn aa_private(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn aa_fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// The rig's `runtime.toml`: profile `claude` (`oauth` then `env`, models
/// `sonnet` and `opus`, `sonnet` the default), `codex` (`oauth`) and
/// `plain` (none of them, for the phone only), each for the phone and
/// `member:other` (the runtime's own attachment launches any). The two with `oauth` take their CLI and
/// its state from a dotenv file: the fake CLIs, signed out
/// (`<root>/claude-auth`, `<root>/codex-auth`), HOME `<root>/home`.
fn aa_configure(rig: &mut LocalRig) {
    let root = rig.root.clone();
    let home = root.join("home");
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::create_dir_all(root.join("proj")).unwrap();
    for (name, var, fake, extra) in [
        (
            "claude",
            "CLAUDE_CLI_BIN",
            "chat/fake-claude.sh",
            "FAKE_LOGIN_CODE=page-code\n".to_string(),
        ),
        (
            "codex",
            "CODEX_CLI_BIN",
            "chat/fake-codex.py",
            format!("FAKE_LOGIN_APPROVE={}\n", root.join("approve").display()),
        ),
    ] {
        std::fs::write(root.join(format!("{name}-auth")), "signed_out\n").unwrap();
        aa_private(
            &root.join(format!("{name}.env")),
            &format!(
                "HOME={}\n{var}={}\nFAKE_AUTH_FILE={}\n{extra}",
                home.display(),
                aa_fixture(fake).display(),
                root.join(format!("{name}-auth")).display(),
            ),
        );
    }
    let names = r#"["HOME", "CLAUDE_CLI_BIN", "CODEX_CLI_BIN", "FAKE_AUTH_FILE", "FAKE_LOGIN_CODE", "FAKE_LOGIN_APPROVE"]"#;
    let everyone = r#"["member:dev-phone", "member:other"]"#;
    let text = format!(
        "{head}[[profiles]]\nid = \"claude\"\nrevision = 1\nlabel = \"Claude\"\nprovider = \
         \"claude\"\nprincipals = {everyone}\nauth = [\"oauth\", \"env\"]\nmodel = \
         \"sonnet\"\nmodels = [\"sonnet\", \"opus\"]\nenv_names = {names}\nenv_file = \
         {claude:?}\n[[profiles]]\nid = \"codex\"\nrevision = 1\nlabel = \"Codex\"\nprovider = \
         \"codex\"\nprincipals = {everyone}\nauth = [\"oauth\"]\nenv_names = {names}\nenv_file = \
         {codex:?}\n[[profiles]]\nid = \"plain\"\nrevision = 1\nlabel = \"Plain\"\nprovider = \
         \"claude\"\nprincipals = [\"member:dev-phone\"]\n",
        head = rig_toml_head(&root),
        claude = root.join("claude.env").to_str().unwrap(),
        codex = root.join("codex.env").to_str().unwrap(),
    );
    let path = root.join("runtime.toml");
    aa_private(&path, &text);
    rig.bridge.work.config = Config::load(&root).unwrap();
}

fn aa_ask(rig: &mut LocalRig, a: &Sender, req: &hw::Request) -> Result<ResultBody, HostWorkError> {
    let attachment = match a {
        Sender::Local => rig.bridge.local_attachment().to_string(),
        Sender::Remote(_) => "att-aa".to_string(),
    };
    rig.bridge.work_request_as(
        &attachment,
        req,
        a.clone(),
        &mut Cx {
            client: &rig.app.astation_client,
            sessions: &mut rig.sessions,
        },
    )
}

fn aa_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn aa_launch_req(
    rig: &LocalRig,
    request_id: &str,
    profile: &str,
    auth: Option<AuthMode>,
    model: Option<&str>,
) -> hw::Request {
    hw::Request::Launch {
        v: 1,
        id: aa_id(),
        host: rig.bridge.work_host(),
        request_id: request_id.into(),
        profile_id: profile.into(),
        profile_revision: 1,
        expires_at: host_now().wall_ms + 3_600_000,
        workspace: WorkspaceSpec::Path(RootPath {
            root: rig.root.to_str().unwrap().into(),
            path: "proj".into(),
        }),
        auth,
        model: model.map(str::to_owned),
    }
}

fn aa_refused(code: &'static str, detail: Option<&'static str>) -> HostWorkError {
    HostWorkError { code, detail: detail.map(Into::into) }
}

/// `a`'s launch of `profile` with `auth` and `model`: its request id.
fn aa_launch(
    rig: &mut LocalRig,
    a: &Sender,
    profile: &str,
    auth: Option<AuthMode>,
    model: Option<&str>,
) -> String {
    let id = aa_id();
    let req = aa_launch_req(rig, &id, profile, auth, model);
    let answer = aa_ask(rig, a, &req).unwrap();
    assert!(matches!(answer, ResultBody::Launch { .. }), "{answer:?}");
    id
}

fn aa_report(rig: &mut LocalRig, a: &Sender, request_id: &str) -> LaunchReport {
    let req = hw::Request::LaunchReport {
        v: 1,
        id: aa_id(),
        host: rig.bridge.work_host(),
        request_id: request_id.into(),
    };
    match aa_ask(rig, a, &req) {
        Ok(ResultBody::LaunchReport { report }) => {
            assert!(report.valid(), "{report:?}");
            assert_eq!(report.request_id, request_id);
            report
        }
        other => panic!("a report: {other:?}"),
    }
}

fn aa_sign_in(
    rig: &mut LocalRig,
    a: &Sender,
    request_id: &str,
    action: SignInAction,
    kind: Option<ao::SignInKind>,
    code: Option<&str>,
) -> Result<LaunchReport, HostWorkError> {
    let req = hw::Request::LaunchSignIn {
        v: 1,
        id: aa_id(),
        host: rig.bridge.work_host(),
        request_id: request_id.into(),
        action,
        kind,
        code: code.map(|c| SignInCode(c.into())),
    };
    aa_ask(rig, a, &req).map(|body| match body {
        ResultBody::LaunchReport { report } => {
            assert!(report.valid(), "{report:?}");
            report
        }
        other => panic!("a report: {other:?}"),
    })
}

fn aa_state(rig: &LocalRig, request_id: &str) -> LaunchState {
    let store = rig.bridge.work.store.as_ref().unwrap();
    store.launch(request_id).unwrap().unwrap().status.state
}

/// The launch the runtime is handed next.
fn aa_take(rig: &mut LocalRig, request_id: &str) -> RemoteLaunch {
    let mut launches = rig.bridge.take_remote_launches();
    let at = launches
        .iter()
        .position(|l| l.request_id == request_id)
        .expect("handed to the runtime");
    launches.swap_remove(at)
}

/// What a sign-in's script does: the state its terminal shows, and what it
/// was given.
#[derive(Default)]
struct AaScript {
    state: Option<SignInState>,
    codes: Vec<String>,
    starts: Vec<(SignInProvider, Option<SignInKind>, PathBuf, PathBuf)>,
    dropped: usize,
    fail_start: bool,
}

type AaShared = Arc<std::sync::Mutex<AaScript>>;

struct AaTerminal(AaShared);

impl Terminal for AaTerminal {
    fn poll(&mut self) -> SignInState {
        let script = self.0.lock().unwrap();
        script.state.clone().unwrap_or(SignInState::Opening)
    }

    fn submit_code(&mut self, code: &str) -> anyhow::Result<()> {
        let mut script = self.0.lock().unwrap();
        script.codes.push(code.into());
        script.state = Some(SignInState::Verifying);
        Ok(())
    }
}

impl Drop for AaTerminal {
    fn drop(&mut self) {
        self.0.lock().unwrap().dropped += 1;
    }
}

/// Scripted terminals in place of logins.
fn aa_scripted(rig: &mut LocalRig) -> AaShared {
    let shared = AaShared::default();
    let script = shared.clone();
    rig.bridge.work.sign_ins.starter = Some(Arc::new(move |login: &Login| {
        let mut s = script.lock().unwrap();
        s.starts.push((
            login.provider,
            login.kind,
            login.bin.clone(),
            login.cwd.clone(),
        ));
        if s.fail_start {
            anyhow::bail!("no login");
        }
        Ok(Box::new(AaTerminal(script.clone())) as Box<dyn Terminal>)
    }));
    shared
}

/// The logins started so far, once there are `n` (a sign-in's thread
/// starts its own).
fn aa_starts(
    script: &AaShared,
    n: usize,
) -> Vec<(SignInProvider, Option<SignInKind>, PathBuf, PathBuf)> {
    let deadline = Instant::now() + WAIT;
    loop {
        let starts = script.lock().unwrap().starts.clone();
        if starts.len() >= n {
            return starts;
        }
        assert!(Instant::now() < deadline, "{} logins started", starts.len());
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn aa_set(script: &AaShared, state: SignInState) {
    script.lock().unwrap().state = Some(state);
}

/// `request_id` found its CLI signed out: it waits for a sign-in, run with
/// the provider binary `bin`.
fn aa_signs_in(rig: &mut LocalRig, request_id: &str, bin: Option<&str>) {
    let launch = aa_take(rig, request_id);
    let waits = rig.bridge.launch_prepared(
        request_id,
        Prepared::SignIn(Box::new(SignInWait {
            launch,
            env: LaunchEnv(vec![("PATH".into(), "/usr/bin:/bin".into())]),
            bin: bin.map(PathBuf::from),
        })),
    );
    assert!(waits);
}

/// Passes until `request_id`'s report is `done` (the sign-in's thread polls
/// its terminal on its own time).
fn aa_until(
    rig: &mut LocalRig,
    a: &Sender,
    request_id: &str,
    done: impl Fn(&LaunchReport) -> bool,
) -> LaunchReport {
    let deadline = Instant::now() + WAIT;
    loop {
        rig.bridge.sign_in_pass();
        let report = aa_report(rig, a, request_id);
        if done(&report) {
            return report;
        }
        assert!(Instant::now() < deadline, "still {report:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Passes until `request_id`'s sign-in let it through: handed to the
/// runtime again.
fn aa_until_through(rig: &mut LocalRig, request_id: &str) {
    let deadline = Instant::now() + WAIT;
    loop {
        rig.bridge.sign_in_pass();
        if rig
            .bridge
            .work
            .launches
            .iter()
            .any(|l| l.request_id == request_id)
        {
            return;
        }
        assert!(Instant::now() < deadline, "{request_id} still signing in");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn aa_sign_in_state(report: &LaunchReport) -> Option<ao::SignInState> {
    report.sign_in.as_ref().map(|s| s.state)
}

/// Each profile the caller may launch, in `host_profiles`' order, with its
/// modes in its order (`["none"]` without `auth`), its models (`[]` with
/// none) and its default model.
#[test]
fn aa_options_list_each_launchable_profile() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let req = |rig: &LocalRig| hw::Request::AgentOptions {
            v: 1,
            id: aa_id(),
            host: rig.bridge.work_host(),
        };
        let phone = Sender::Remote(Box::new(aa_native("dev-phone")));
        let asked = req(&rig);
        let ResultBody::AgentOptions { options } = aa_ask(&mut rig, &phone, &asked).unwrap() else {
            panic!("options");
        };
        let option =
            |id: &str, auth: Vec<AuthMode>, model: Option<&str>, models: &[&str]| ao::AgentOption {
                profile_id: id.into(),
                profile_revision: 1,
                auth,
                model: model.map(str::to_owned),
                models: models.iter().map(|m| m.to_string()).collect(),
            };
        assert_eq!(
            options,
            vec![
                option(
                    "claude",
                    vec![AuthMode::Oauth, AuthMode::Env],
                    Some("sonnet"),
                    &["sonnet", "opus"]
                ),
                option("codex", vec![AuthMode::Oauth], None, &[]),
                option("plain", vec![AuthMode::None], None, &[]),
            ]
        );
        let profiles_req = hw::Request::Profiles {
            v: 1,
            id: aa_id(),
            host: rig.bridge.work_host(),
        };
        let ResultBody::Profiles { profiles } = aa_ask(&mut rig, &phone, &profiles_req).unwrap()
        else {
            panic!("profiles");
        };
        let order: Vec<&str> = profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(order, ["claude", "codex", "plain"]);
        // Only what host_profiles lists to the caller.
        let other = Sender::Remote(Box::new(aa_native("other")));
        let asked = req(&rig);
        let ResultBody::AgentOptions { options } = aa_ask(&mut rig, &other, &asked).unwrap() else {
            panic!("options");
        };
        let ids: Vec<&str> = options.iter().map(|o| o.profile_id.as_str()).collect();
        assert_eq!(ids, ["claude", "codex"]);
        let stranger = Sender::Remote(Box::new(aa_native("stranger")));
        let asked = req(&rig);
        assert_eq!(
            aa_ask(&mut rig, &stranger, &asked),
            Ok(ResultBody::AgentOptions { options: vec![] })
        );
    });
}

/// A mode or model the profile doesn't approve is `forbidden` with its
/// text, nothing reserved (a profile without `auth` approves only `none`;
/// one without models none). An approved launch is reserved with its mode
/// and model (the profile's defaults when it names none), its report
/// `pending`, and handed to the runtime with them.
#[test]
fn aa_a_launch_takes_only_what_its_profile_approves() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let phone = Sender::Remote(Box::new(aa_native("dev-phone")));
        let auth = Some("auth mode is not approved by the profile");
        let model = Some("model is not approved by the profile");
        for (profile, mode, name, detail) in [
            ("claude", Some(AuthMode::None), None, auth),
            ("codex", Some(AuthMode::Env), None, auth),
            ("plain", Some(AuthMode::Oauth), None, auth),
            ("plain", Some(AuthMode::Env), None, auth),
            ("claude", None, Some("haiku"), model),
            ("codex", None, Some("gpt-5"), model),
            ("plain", Some(AuthMode::None), Some("sonnet"), model),
        ] {
            let id = aa_id();
            let req = aa_launch_req(&rig, &id, profile, mode, name);
            assert_eq!(
                aa_ask(&mut rig, &phone, &req),
                Err(aa_refused("forbidden", detail)),
                "{profile} {mode:?} {name:?}"
            );
            let store = rig.bridge.work.store.as_ref().unwrap();
            assert!(store.launch(&id).unwrap().is_none());
        }
        assert!(rig.bridge.take_remote_launches().is_empty());
        for (profile, mode, name, want_mode, want_model) in [
            ("claude", None, None, AuthMode::Oauth, Some("sonnet")),
            (
                "claude",
                Some(AuthMode::Env),
                Some("opus"),
                AuthMode::Env,
                Some("opus"),
            ),
            ("codex", Some(AuthMode::Oauth), None, AuthMode::Oauth, None),
            ("plain", None, None, AuthMode::None, None),
            ("plain", Some(AuthMode::None), None, AuthMode::None, None),
        ] {
            let id = aa_launch(&mut rig, &phone, profile, mode, name);
            let report = aa_report(&mut rig, &phone, &id);
            assert_eq!(
                (report.auth.mode, report.auth.check, report.model.as_deref()),
                (want_mode, AuthCheck::Pending, want_model),
                "{profile} {mode:?} {name:?}"
            );
            assert_eq!(report.refusal, None);
            let launch = aa_take(&mut rig, &id);
            assert_eq!(
                (AuthMode::from(launch.auth), launch.model.as_deref()),
                (want_mode, want_model)
            );
            assert!(!launch.after_sign_in);
        }
    });
}

/// `auth` and `model` enter the launch's digest: the same request id with
/// either changed is `request_id_reused`, the same content answers the
/// recorded launch; a launch naming neither digests exactly as before them.
#[test]
fn aa_auth_and_model_enter_the_digest() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let phone = Sender::Remote(Box::new(aa_native("dev-phone")));
        let id = aa_id();
        let first = aa_launch_req(&rig, &id, "claude", Some(AuthMode::Oauth), Some("opus"));
        let Ok(ResultBody::Launch { launch }) = aa_ask(&mut rig, &phone, &first) else {
            panic!("launched");
        };
        let hw::Request::Launch { expires_at, .. } = &first else {
            unreachable!()
        };
        let again = |rig: &LocalRig, auth, model: Option<&str>| {
            let mut req = aa_launch_req(rig, &id, "claude", auth, model);
            if let hw::Request::Launch { expires_at: e, .. } = &mut req {
                *e = *expires_at;
            }
            req
        };
        for (auth, model) in [
            (Some(AuthMode::Env), Some("opus")),
            (Some(AuthMode::Oauth), Some("sonnet")),
            (Some(AuthMode::Oauth), None),
            (None, Some("opus")),
            (None, None),
        ] {
            let req = again(&rig, auth, model);
            assert_eq!(
                aa_ask(&mut rig, &phone, &req),
                Err(aa_refused("request_id_reused", None)),
                "{auth:?} {model:?}"
            );
        }
        let req = again(&rig, Some(AuthMode::Oauth), Some("opus"));
        assert_eq!(
            aa_ask(&mut rig, &phone, &req),
            Ok(ResultBody::Launch { launch })
        );
        // Neither: the digest from before them.
        let plain = aa_id();
        let req = aa_launch_req(&rig, &plain, "plain", None, None);
        aa_ask(&mut rig, &phone, &req).unwrap();
        let hw::Request::Launch {
            host,
            profile_id,
            profile_revision,
            expires_at,
            workspace,
            ..
        } = &req
        else {
            unreachable!()
        };
        let before = hw::digest(
            &serde_json::to_vec(&(host, profile_id, profile_revision, expires_at, workspace))
                .unwrap(),
        );
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert_eq!(store.launch(&plain).unwrap().unwrap().digest, before);
    });
}

/// The report follows what the runtime decided before the spawn: the
/// check, or the refusal with the launch `failed`. Only whoever may query
/// the launch reads it.
#[test]
fn aa_a_report_follows_its_launch() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let phone = Sender::Remote(Box::new(aa_native("dev-phone")));
        let other = Sender::Remote(Box::new(aa_native("other")));
        let key = aa_launch(&mut rig, &phone, "claude", Some(AuthMode::Env), None);
        assert!(
            !rig.bridge
                .launch_prepared(&key, Prepared::Checked(AuthCheck::Key))
        );
        let report = aa_report(&mut rig, &phone, &key);
        assert_eq!(report.auth.check, AuthCheck::Key);
        assert_eq!(report.model.as_deref(), Some("sonnet"));
        rig.bridge.launch_finished(&key, Ok(()), false);
        assert_eq!(aa_state(&rig, &key), LaunchState::Started);
        assert_eq!(aa_report(&mut rig, &phone, &key).auth.check, AuthCheck::Key);

        let no_key = aa_launch(&mut rig, &phone, "claude", Some(AuthMode::Env), None);
        assert!(
            !rig.bridge
                .launch_prepared(&no_key, Prepared::Refused(Refusal::NoKey))
        );
        let error = anyhow::anyhow!("refused");
        rig.bridge.launch_finished(&no_key, Err(&error), true);
        assert_eq!(aa_state(&rig, &no_key), LaunchState::Failed);
        let report = aa_report(&mut rig, &phone, &no_key);
        assert_eq!(
            (report.auth.mode, report.auth.check, report.refusal),
            (AuthMode::Env, AuthCheck::Refused, Some(Refusal::NoKey))
        );

        let req = |rig: &LocalRig, id: &str| hw::Request::LaunchReport {
            v: 1,
            id: aa_id(),
            host: rig.bridge.work_host(),
            request_id: id.into(),
        };
        for id in [key.clone(), aa_id()] {
            let req = req(&rig, &id);
            assert_eq!(
                aa_ask(&mut rig, &other, &req),
                Err(aa_refused("forbidden", None))
            );
        }
        // A changed profile revision hides it, as from host_launch_query.
        let text = std::fs::read_to_string(rig.root.join("runtime.toml"))
            .unwrap()
            .replacen("revision = 1", "revision = 2", 1);
        aa_private(&rig.root.join("runtime.toml"), &text);
        rig.bridge.work.config = Config::load(&rig.root).unwrap();
        let req = req(&rig, &key);
        assert_eq!(
            aa_ask(&mut rig, &phone, &req),
            Err(aa_refused("forbidden", None))
        );
    });
}

/// What the runtime does before the spawn (`RemoteLaunch::prepare`), with
/// the fake CLIs: `none` launches unchecked; `oauth` launches signed in
/// (its model's argument after the profile's), refuses a CLI set up with a
/// key, and waits for a sign-in when signed out (with its binary); after a
/// sign-in only signed in launches.
#[test]
fn aa_prepare_carries_out_the_mode() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let phone = Sender::Remote(Box::new(aa_native("dev-phone")));
        let prepare = |rig: &mut LocalRig, profile: &str, model: Option<&str>| {
            let id = aa_launch(rig, &phone, profile, None, model);
            let launch = aa_take(rig, &id);
            let ready = launch
                .prepare(
                    crate::runtime::adopt::SpawnWorkspace::of(&launch.workspace),
                    crate::runtime::agent_auth::STATUS_TIMEOUT,
                )
                .unwrap();
            (launch, ready)
        };
        let (_, ready) = prepare(&mut rig, "plain", None);
        assert_eq!(ready.decision, Decision::Spawn(AuthCheck::NotChecked));
        assert!(ready.request.args.is_empty());

        let auth = rig.root.join("claude-auth");
        for (state, want) in [
            ("signed_in", Decision::Spawn(AuthCheck::SignedIn)),
            ("key", Decision::Refuse(Refusal::SettingsKey)),
            ("signed_out", Decision::SignIn),
        ] {
            std::fs::write(&auth, state).unwrap();
            let (mut launch, ready) = prepare(&mut rig, "claude", Some("opus"));
            assert_eq!(ready.decision, want, "{state}");
            assert_eq!(ready.request.args, ["--model", "opus"]);
            assert_eq!(ready.request.cwd, rig.root.join("proj"));
            assert!(ready.request.workspace.is_some());
            let bin = (want == Decision::SignIn).then(|| aa_fixture("chat/fake-claude.sh"));
            assert_eq!(ready.bin, bin, "{state}");
            launch.after_sign_in = true;
            let after = launch
                .prepare(
                    crate::runtime::adopt::SpawnWorkspace::of(&launch.workspace),
                    crate::runtime::agent_auth::STATUS_TIMEOUT,
                )
                .unwrap();
            let want = match want {
                Decision::Spawn(check) => Decision::Spawn(check),
                _ => Decision::Refuse(Refusal::SignInFailed),
            };
            assert_eq!(after.decision, want, "{state} after a sign-in");
        }
        // Its workspace gone: an error, nothing started.
        let id = aa_launch(&mut rig, &phone, "plain", None, None);
        let launch = aa_take(&mut rig, &id);
        std::fs::remove_dir(rig.root.join("proj")).unwrap();
        assert!(
            launch
                .prepare(
                    crate::runtime::adopt::SpawnWorkspace::of(&launch.workspace),
                    crate::runtime::agent_auth::STATUS_TIMEOUT,
                )
                .is_err()
        );
    });
}

/// A Claude sign-in (§4): `choose` with the three kinds until `start`
/// picks one, which starts the login with the launch's binary in its
/// workspace; `open` with the link and `code: "required"`; the code goes to
/// the terminal (`verifying`); a login that exited 0 lets the launch
/// through to its status check again, reported `verifying` until that
/// check says. Actions that don't fit the state are `invalid_request`.
#[test]
fn aa_a_claude_sign_in_takes_its_choice_then_its_code() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let script = aa_scripted(&mut rig);
        let local = Sender::Local;
        let id = aa_launch(&mut rig, &local, "claude", Some(AuthMode::Oauth), None);
        aa_signs_in(&mut rig, &id, Some("/fake/claude"));
        let report = aa_report(&mut rig, &local, &id);
        assert_eq!(report.auth.check, AuthCheck::SigningIn);
        let sign_in = report.sign_in.unwrap();
        assert_eq!(sign_in.provider, ao::Provider::Claude);
        assert_eq!(sign_in.state, ao::SignInState::Choose);
        assert_eq!(
            sign_in.kinds,
            Some(vec![
                ao::SignInKind::Claudeai,
                ao::SignInKind::Console,
                ao::SignInKind::Sso
            ])
        );
        let expires_at = sign_in.expires_at;
        assert!(expires_at > host_now().wall_ms + 9 * 60_000);
        assert!(script.lock().unwrap().starts.is_empty());
        let invalid = |detail| Err(aa_refused("invalid_request", Some(detail)));
        assert_eq!(
            aa_sign_in(&mut rig, &local, &id, SignInAction::Code, None, Some("x")),
            invalid("the sign-in is not waiting for a code")
        );
        let report = aa_sign_in(
            &mut rig,
            &local,
            &id,
            SignInAction::Start,
            Some(ao::SignInKind::Console),
            None,
        )
        .unwrap();
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Opening));
        assert_eq!(report.sign_in.unwrap().expires_at, expires_at);
        assert_eq!(
            aa_starts(&script, 1),
            [(
                SignInProvider::Claude,
                Some(SignInKind::Console),
                PathBuf::from("/fake/claude"),
                rig.root.join("proj"),
            )]
        );
        assert_eq!(
            aa_sign_in(
                &mut rig,
                &local,
                &id,
                SignInAction::Start,
                Some(ao::SignInKind::Claudeai),
                None
            ),
            invalid("the sign-in is not waiting for a choice")
        );
        let url = "https://claude.ai/oauth/authorize?code=true&state=s1";
        aa_set(
            &script,
            SignInState::Open {
                url: url.into(),
                domain: "claude.ai",
                code_required: true,
                user_code: None,
            },
        );
        let report = aa_until(&mut rig, &local, &id, |r| {
            aa_sign_in_state(r) == Some(ao::SignInState::Open)
        });
        let sign_in = report.sign_in.unwrap();
        assert_eq!(sign_in.url.as_deref(), Some(url));
        assert_eq!(sign_in.domain.as_deref(), Some("claude.ai"));
        assert_eq!(sign_in.code, Some(ao::CodeEntry::Required));
        assert_eq!(sign_in.user_code, None);
        let report = aa_sign_in(
            &mut rig,
            &local,
            &id,
            SignInAction::Code,
            None,
            Some("page#code"),
        )
        .unwrap();
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Verifying));
        assert_eq!(
            aa_sign_in(
                &mut rig,
                &local,
                &id,
                SignInAction::Code,
                None,
                Some("again")
            ),
            invalid("the sign-in is not waiting for a code")
        );
        let deadline = Instant::now() + WAIT;
        while script.lock().unwrap().codes.is_empty() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(script.lock().unwrap().codes, ["page#code"]);
        assert!(rig.bridge.take_remote_launches().is_empty());
        aa_set(&script, SignInState::Exited { success: true });
        aa_until_through(&mut rig, &id);
        let launch = aa_take(&mut rig, &id);
        assert!(launch.after_sign_in);
        // Its check runs again: still `verifying`, the record `pending`.
        let report = aa_report(&mut rig, &local, &id);
        assert_eq!(report.auth.check, AuthCheck::SigningIn);
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Verifying));
        let store = rig.bridge.work.store.as_ref().unwrap();
        let stored = store.launch(&id).unwrap().unwrap().report.unwrap();
        assert_eq!(stored.check, AuthCheck::Pending);
        assert_eq!(aa_state(&rig, &id), LaunchState::Starting);
        assert!(
            !rig.bridge
                .launch_prepared(&id, Prepared::Checked(AuthCheck::SignedIn))
        );
        let report = aa_report(&mut rig, &local, &id);
        assert_eq!(
            (report.auth.check, report.sign_in),
            (AuthCheck::SignedIn, None)
        );
        assert!(rig.bridge.work.sign_ins.is_empty());
        assert_eq!(script.lock().unwrap().dropped, 1);
        // Nothing to sign in any more.
        assert_eq!(
            aa_sign_in(&mut rig, &local, &id, SignInAction::Cancel, None, None),
            invalid("the launch is not signing in")
        );
    });
}

/// One sign-in per provider (§4): a second launch waits on the one under
/// way, nothing more started. A `cancel` fails only its own launch
/// (`sign_in_canceled`); the login ends with the last one waiting. Only
/// the launching principal (or a native manager) acts on it.
#[test]
fn aa_launches_share_one_sign_in_per_provider() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let script = aa_scripted(&mut rig);
        let local = Sender::Local;
        let first = aa_launch(&mut rig, &local, "claude", None, None);
        aa_signs_in(&mut rig, &first, Some("/fake/claude"));
        aa_sign_in(
            &mut rig,
            &local,
            &first,
            SignInAction::Start,
            Some(ao::SignInKind::Claudeai),
            None,
        )
        .unwrap();
        let second = aa_launch(&mut rig, &local, "claude", None, Some("opus"));
        aa_signs_in(&mut rig, &second, Some("/other/claude"));
        let report = aa_report(&mut rig, &local, &second);
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Opening));
        assert_eq!(aa_starts(&script, 1).len(), 1);
        // Another principal, no manager: forbidden.
        let phone = Sender::Remote(Box::new(aa_native("dev-phone")));
        assert_eq!(
            aa_sign_in(&mut rig, &phone, &first, SignInAction::Cancel, None, None),
            Err(aa_refused("forbidden", None))
        );
        let report =
            aa_sign_in(&mut rig, &local, &first, SignInAction::Cancel, None, None).unwrap();
        assert_eq!(
            (report.auth.check, report.refusal),
            (AuthCheck::Refused, Some(Refusal::SignInCanceled))
        );
        assert_eq!(aa_state(&rig, &first), LaunchState::Failed);
        let report = aa_report(&mut rig, &local, &second);
        assert_eq!(report.auth.check, AuthCheck::SigningIn);
        assert_eq!(script.lock().unwrap().dropped, 0);
        aa_sign_in(&mut rig, &local, &second, SignInAction::Cancel, None, None).unwrap();
        assert!(rig.bridge.work.sign_ins.is_empty());
        let deadline = Instant::now() + WAIT;
        while script.lock().unwrap().dropped == 0 {
            assert!(Instant::now() < deadline, "the login ends");
            std::thread::sleep(Duration::from_millis(20));
        }
        // A sign-in for another provider is its own.
        let codex = aa_launch(&mut rig, &local, "codex", None, None);
        aa_signs_in(&mut rig, &codex, Some("/fake/codex"));
        let starts = aa_starts(&script, 2);
        assert_eq!(starts.len(), 2);
        assert_eq!(starts[1].0, SignInProvider::Codex);
    });
}

/// A Codex sign-in starts its device login at once (no `choose`): `open`
/// only with its user code (`code: "none"`); neither `start` nor `code`
/// fits it.
#[test]
fn aa_a_codex_sign_in_starts_at_once() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let script = aa_scripted(&mut rig);
        let local = Sender::Local;
        let id = aa_launch(&mut rig, &local, "codex", None, None);
        aa_signs_in(&mut rig, &id, Some("/fake/codex"));
        assert_eq!(
            aa_starts(&script, 1),
            [(
                SignInProvider::Codex,
                None,
                PathBuf::from("/fake/codex"),
                rig.root.join("proj")
            )]
        );
        let report = aa_report(&mut rig, &local, &id);
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Opening));
        let link = |user_code: Option<&str>| SignInState::Open {
            url: "https://auth.openai.com/codex/device".into(),
            domain: "auth.openai.com",
            code_required: false,
            user_code: user_code.map(str::to_owned),
        };
        aa_set(&script, link(None));
        std::thread::sleep(Duration::from_millis(500));
        rig.bridge.sign_in_pass();
        let report = aa_report(&mut rig, &local, &id);
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Opening));
        aa_set(&script, link(Some("ABCD-12345")));
        let report = aa_until(&mut rig, &local, &id, |r| {
            aa_sign_in_state(r) == Some(ao::SignInState::Open)
        });
        let sign_in = report.sign_in.unwrap();
        assert_eq!(sign_in.code, Some(ao::CodeEntry::None));
        assert_eq!(sign_in.user_code.as_deref(), Some("ABCD-12345"));
        assert_eq!(sign_in.provider, ao::Provider::Codex);
        for (action, kind, code) in [
            (SignInAction::Start, Some(ao::SignInKind::Claudeai), None),
            (SignInAction::Code, None, Some("ABCD-12345")),
        ] {
            assert_eq!(
                aa_sign_in(&mut rig, &local, &id, action, kind, code)
                    .unwrap_err()
                    .code,
                "invalid_request"
            );
        }
    });
}

/// A sign-in that ends without a login exiting 0 refuses every launch
/// waiting on it with its reason, the launch `failed`: a rejected link, a
/// failed or expired login, one that didn't start, a missing binary, and a
/// link a reader would refuse (its host's case) is never sent.
#[test]
fn aa_a_sign_in_that_ends_badly_refuses_its_launches() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let script = aa_scripted(&mut rig);
        let local = Sender::Local;
        let cases: Vec<(Option<SignInState>, bool, Option<&str>, Refusal)> = vec![
            (
                Some(SignInState::Failed(SignInFailure::LinkRejected)),
                false,
                Some("/fake/codex"),
                Refusal::SignInLinkRejected,
            ),
            (
                Some(SignInState::Exited { success: false }),
                false,
                Some("/fake/codex"),
                Refusal::SignInFailed,
            ),
            (
                Some(SignInState::Failed(SignInFailure::Expired)),
                false,
                Some("/fake/codex"),
                Refusal::SignInExpired,
            ),
            (
                Some(SignInState::Failed(SignInFailure::NoLink)),
                false,
                Some("/fake/codex"),
                Refusal::SignInFailed,
            ),
            (None, true, Some("/fake/codex"), Refusal::SignInFailed),
            (None, false, None, Refusal::SignInFailed),
            (
                Some(SignInState::Open {
                    url: "https://Auth.OpenAI.com/codex/device".into(),
                    domain: "auth.openai.com",
                    code_required: false,
                    user_code: Some("ABCD-12345".into()),
                }),
                false,
                Some("/fake/codex"),
                Refusal::SignInLinkRejected,
            ),
        ];
        for (state, fail_start, bin, refusal) in cases {
            {
                let mut s = script.lock().unwrap();
                s.state = state.clone();
                s.fail_start = fail_start;
            }
            let id = aa_launch(&mut rig, &local, "codex", None, None);
            aa_signs_in(&mut rig, &id, bin);
            let report = aa_until(&mut rig, &local, &id, |r| {
                r.auth.check != AuthCheck::SigningIn
            });
            assert_eq!(
                (report.auth.check, report.refusal, report.sign_in),
                (AuthCheck::Refused, Some(refusal), None),
                "{state:?} {fail_start} {bin:?}"
            );
            assert_eq!(aa_state(&rig, &id), LaunchState::Failed);
            assert!(rig.bridge.work.sign_ins.is_empty());
        }
    });
}

/// A launch fenced while it waits (its permit gone) is `sign_in_canceled`;
/// one past its `expires_at` `sign_in_expired`, fenced by it too; nothing of
/// theirs started. The sign-in a launch shows ends no later than the launch.
#[test]
fn aa_a_fenced_or_expired_launch_stops_waiting() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let script = aa_scripted(&mut rig);
        let local = Sender::Local;
        let fenced = aa_launch(&mut rig, &local, "claude", None, None);
        aa_signs_in(&mut rig, &fenced, Some("/fake/claude"));
        let expired = aa_launch(&mut rig, &local, "claude", None, None);
        aa_signs_in(&mut rig, &expired, Some("/fake/claude"));
        let kept = aa_launch(&mut rig, &local, "claude", None, None);
        aa_signs_in(&mut rig, &kept, Some("/fake/claude"));
        let soon = host_now().wall_ms + 60_000;
        rig.bridge.work.pending.get_mut(&kept).unwrap().expires_at = soon;
        let report = aa_report(&mut rig, &local, &kept);
        assert_eq!(report.sign_in.unwrap().expires_at, soon);
        let report = aa_report(&mut rig, &local, &fenced);
        let sign_in_ends = report.sign_in.unwrap().expires_at;
        assert!(sign_in_ends > soon && sign_in_ends <= host_now().wall_ms + 10 * 60_000);
        for id in [&fenced, &expired] {
            rig.bridge.work.pending[id]
                .permit
                .store(false, Ordering::SeqCst);
        }
        rig.bridge
            .work
            .pending
            .get_mut(&expired)
            .unwrap()
            .expires_at = 0;
        rig.bridge.sign_in_pass();
        for (id, refusal) in [
            (&fenced, Refusal::SignInCanceled),
            (&expired, Refusal::SignInExpired),
        ] {
            let report = aa_report(&mut rig, &local, id);
            assert_eq!(report.refusal, Some(refusal));
            assert_eq!(aa_state(&rig, id), LaunchState::Failed);
        }
        let report = aa_report(&mut rig, &local, &kept);
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Choose));
        assert!(script.lock().unwrap().starts.is_empty());
    });
}

/// End to end with the real terminal and the fake CLIs: a signed-out
/// `oauth` launch waits for its sign-in; the link on the provider's domain
/// is shown; Claude's code (Codex's approval on the page) signs the CLI in;
/// the launch goes through to its status check again, now `signed_in`.
#[test]
fn aa_a_sign_in_with_the_fake_clis_launches_signed_in() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let local = Sender::Local;
        for profile in ["claude", "codex"] {
            let id = aa_launch(&mut rig, &local, profile, None, None);
            let launch = aa_take(&mut rig, &id);
            let workspace = crate::runtime::adopt::SpawnWorkspace::of(&launch.workspace);
            let ready = launch
                .prepare(
                    workspace.clone(),
                    crate::runtime::agent_auth::STATUS_TIMEOUT,
                )
                .unwrap();
            assert_eq!(ready.decision, Decision::SignIn, "{profile}");
            assert!(rig.bridge.launch_prepared(
                &id,
                Prepared::SignIn(Box::new(SignInWait {
                    launch,
                    env: ready.env,
                    bin: ready.bin,
                })),
            ));
            if profile == "claude" {
                aa_sign_in(
                    &mut rig,
                    &local,
                    &id,
                    SignInAction::Start,
                    Some(ao::SignInKind::Claudeai),
                    None,
                )
                .unwrap();
            }
            let report = aa_until(&mut rig, &local, &id, |r| {
                aa_sign_in_state(r) == Some(ao::SignInState::Open)
            });
            let sign_in = report.sign_in.unwrap();
            if profile == "claude" {
                assert_eq!(sign_in.domain.as_deref(), Some("claude.ai"));
                assert_eq!(sign_in.code, Some(ao::CodeEntry::Required));
                aa_sign_in(
                    &mut rig,
                    &local,
                    &id,
                    SignInAction::Code,
                    None,
                    Some("page-code"),
                )
                .unwrap();
            } else {
                assert_eq!(sign_in.domain.as_deref(), Some("auth.openai.com"));
                assert_eq!(sign_in.user_code.as_deref(), Some("FAKE-12345"));
                std::fs::write(rig.root.join("approve"), "").unwrap();
            }
            aa_until_through(&mut rig, &id);
            let launch = aa_take(&mut rig, &id);
            assert!(launch.after_sign_in);
            let ready = launch
                .prepare(workspace, crate::runtime::agent_auth::STATUS_TIMEOUT)
                .unwrap();
            assert_eq!(
                ready.decision,
                Decision::Spawn(AuthCheck::SignedIn),
                "{profile}"
            );
            rig.bridge
                .launch_prepared(&id, Prepared::Checked(AuthCheck::SignedIn));
            let report = aa_report(&mut rig, &local, &id);
            assert_eq!(report.auth.check, AuthCheck::SignedIn);
        }
    });
}
