// Sign-in modes and models as the bridge serves them (designs/agent-auth.md
// §3, §4): `host_agent_options`, a launch's `auth` and `model`, its report,
// and the sign-ins launches wait on, with scripted terminals and with the
// fake CLIs through the real one. Included in `host_work_bridge.rs`'s
// `local_tests` (the rig); every name here starts with `aa_`.

use super::agent_auth_bridge::{Login, SIGN_IN_CONTROL_CHANGED, Terminal};
use crate::runtime::agent_auth::Decision;
use crate::runtime::sign_in::{SignInFailure, SignInProvider, SignInState};
use crate::session_protocol::membership::r9log::{TestLog, host_now as now, secret};
use atem_client::channel::Principal;
use atem_client::session::agent_options::{
    self as ao, AuthCheck, AuthMode, LaunchReport, Refusal, SignInAction, SignInCode, SignInKind,
};
use atem_client::session::workspace::{RootPath, WorkspaceSpec};
use std::os::unix::fs::PermissionsExt;

const WAIT: Duration = Duration::from_secs(60);

fn aa_native(device: &str) -> Authority {
    aa_with_roles(device, &["control", "view"])
}

/// The native member `device` holding `roles`.
fn aa_with_roles(device: &str, roles: &[&str]) -> Authority {
    let mut log = TestLog::genesis("acct", &secret("agent auth astation"));
    log.add_host("host", 1, &secret("agent auth host"));
    log.add_native(device, roles);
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
/// Its own Station's gate is open, so a native's launch spawns.
fn aa_configure(rig: &mut LocalRig) {
    aa_configure_with(rig, "");
}

/// [`aa_configure`] with `extra` (more profiles) appended.
fn aa_configure_with(rig: &mut LocalRig, extra: &str) {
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
    let names = r#"["HOME", "CLAUDE_CLI_BIN", "CODEX_CLI_BIN", "FAKE_AUTH_FILE", "FAKE_LOGIN_CODE", "FAKE_LOGIN_APPROVE", "CLAUDE_CONFIG_DIR"]"#;
    let text = format!(
        "{head}[[profiles]]\nid = \"claude\"\nrevision = 1\nlabel = \"Claude\"\nprovider = \
         \"claude\"\nauth = [\"oauth\", \"env\"]\nmodel = \
         \"sonnet\"\nmodels = [\"sonnet\", \"opus\"]\nenv_names = {names}\nenv_file = \
         {claude:?}\n[[profiles]]\nid = \"codex\"\nrevision = 1\nlabel = \"Codex\"\nprovider = \
         \"codex\"\nauth = [\"oauth\"]\nenv_names = {names}\nenv_file = \
         {codex:?}\n[[profiles]]\nid = \"plain\"\nrevision = 1\nlabel = \"Plain\"\nprovider = \
         \"claude\"\n{extra}",
        head = rig_toml_head(&root),
        claude = root.join("claude.env").to_str().unwrap(),
        codex = root.join("codex.env").to_str().unwrap(),
    );
    let path = root.join("runtime.toml");
    aa_private(&path, &text);
    rig.launches_spawn(Config::loaded(&root));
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
        group_id: None,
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
    HostWorkError {
        code,
        detail: detail.map(Into::into),
    }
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
    /// How often a terminal was polled (its thread sets the state a poll
    /// read before it polls again).
    polls: usize,
}

type AaShared = Arc<std::sync::Mutex<AaScript>>;

struct AaTerminal(AaShared);

impl Terminal for AaTerminal {
    fn poll(&mut self) -> SignInState {
        let mut script = self.0.lock().unwrap();
        script.polls += 1;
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
/// its terminal on its own time). Each report, also one its thread changed
/// the terminal's state before, is one its reader takes: never retried on
/// `busy`, which here would hide a report the host built wrong.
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

/// A channel of `a` open on `attachment` (the seam beside the r9 engine's
/// channels): what a launch's sender is found on.
fn aa_open(rig: &mut LocalRig, attachment: &str, a: &Sender) {
    aa_close(rig, attachment);
    let Sender::Remote(authority) = a else {
        panic!("a remote sender");
    };
    rig.bridge
        .work
        .channels
        .push((attachment.to_string(), (**authority).clone()));
}

/// The channel on `attachment` closed.
fn aa_close(rig: &mut LocalRig, attachment: &str) {
    rig.bridge
        .work
        .channels
        .retain(|(att, _)| att != attachment);
}

/// The phone, `member:dev-phone`, with its channel open on `att-aa` (the
/// attachment `aa_ask` names for a remote sender).
fn aa_phone(rig: &mut LocalRig) -> Sender {
    let phone = Sender::Remote(Box::new(aa_native("dev-phone")));
    aa_open(rig, "att-aa", &phone);
    phone
}

/// A service no feed covers, its channel open on `att-aa`: its launch keeps
/// to its channel, where a native's is checked at the spawn boundary.
fn aa_bot(rig: &mut LocalRig) -> Sender {
    let bot = Sender::Remote(Box::new(rig_service("svc-rig")));
    aa_open(rig, "att-aa", &bot);
    bot
}

/// [`aa_signs_in`] with the login's environment `env`.
fn aa_signs_in_with(rig: &mut LocalRig, request_id: &str, bin: Option<&str>, env: &[(&str, &str)]) {
    let launch = aa_take(rig, request_id);
    let env = LaunchEnv(
        env.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    );
    let waits = rig.bridge.launch_prepared(
        request_id,
        Prepared::SignIn(Box::new(SignInWait {
            launch,
            env,
            bin: bin.map(PathBuf::from),
        })),
    );
    assert!(waits);
}

/// A login's directory: Atem's own private one, never the workspace.
fn aa_private_dir(rig: &LocalRig, cwd: &Path) {
    assert_eq!(
        cwd.parent(),
        Some(rig.bridge.sign_in_root().as_path()),
        "{cwd:?}"
    );
    assert!(!cwd.starts_with(rig.root.join("proj")), "{cwd:?}");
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
        // Only what host_profiles lists to the caller: every profile to
        // whoever may launch (pairing is the consent), none to a device
        // that may only view.
        let other = Sender::Remote(Box::new(aa_native("other")));
        let asked = req(&rig);
        let ResultBody::AgentOptions { options } = aa_ask(&mut rig, &other, &asked).unwrap() else {
            panic!("options");
        };
        let ids: Vec<&str> = options.iter().map(|o| o.profile_id.as_str()).collect();
        assert_eq!(ids, ["claude", "codex", "plain"]);
        let viewer = Sender::Remote(Box::new(aa_with_roles("viewer", &["view"])));
        let asked = req(&rig);
        assert_eq!(
            aa_ask(&mut rig, &viewer, &asked),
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
                (launch.auth, launch.model.as_deref()),
                (want_mode, want_model)
            );
            assert!(!launch.after_sign_in);
        }
    });
}

/// `auth`, `model` and `group_id` enter the launch's digest, the shared
/// core's (`Request::launch_digest`): the same request id with any of them
/// changed is `request_id_reused`, the same content answers the recorded
/// launch.
#[test]
fn aa_auth_model_and_group_enter_the_digest() {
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
        // The group it names, too.
        let mut req = again(&rig, Some(AuthMode::Oauth), Some("opus"));
        if let hw::Request::Launch { group_id, .. } = &mut req {
            *group_id = Some(aa_id());
        }
        assert_eq!(
            aa_ask(&mut rig, &phone, &req),
            Err(aa_refused("request_id_reused", None))
        );
        // The digest kept is the shared core's.
        let store = rig.bridge.work.store.as_ref().unwrap();
        assert_eq!(
            store.launch(&id).unwrap().unwrap().digest,
            first.launch_digest().unwrap()
        );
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
                .launch_prepared(&no_key, Prepared::Refused(Refusal::NoKey, None))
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
        rig.bridge.work.config = Config::loaded(&rig.root);
        let req = req(&rig, &key);
        assert_eq!(
            aa_ask(&mut rig, &phone, &req),
            Err(aa_refused("forbidden", None))
        );
    });
}

/// A resolver answering `answer` and keeping the places it was asked for.
struct AaCreds {
    answer: std::sync::Mutex<
        Result<
            crate::runtime::worker_protocol::WireCredential,
            crate::runtime::cred_launch::CredRefused,
        >,
    >,
    asked: std::sync::Mutex<Vec<crate::runtime::session_group::Place>>,
    /// Whose key each resolution was for.
    providers: std::sync::Mutex<Vec<crate::session::Provider>>,
    /// The credentials each launch's environment named.
    named: std::sync::Mutex<Vec<std::collections::BTreeMap<String, String>>>,
}

impl crate::runtime::cred_launch::CredResolver for AaCreds {
    fn resolve(
        &self,
        provider: crate::session::Provider,
        place: &crate::runtime::session_group::Place,
        _: &mut crate::creds::read::KeptRows,
    ) -> Result<
        crate::runtime::worker_protocol::WireCredential,
        crate::runtime::cred_launch::CredRefused,
    > {
        self.asked.lock().unwrap().push(place.clone());
        self.providers.lock().unwrap().push(provider);
        self.answer.lock().unwrap().clone()
    }

    /// The same answer's value for each.
    fn values(
        &self,
        place: &crate::runtime::session_group::Place,
        named: &std::collections::BTreeMap<String, String>,
    ) -> Result<
        std::collections::BTreeMap<String, zeroize::Zeroizing<String>>,
        crate::runtime::cred_launch::CredRefused,
    > {
        self.asked.lock().unwrap().push(place.clone());
        self.named.lock().unwrap().push(named.clone());
        let value = self.answer.lock().unwrap().clone()?.value;
        Ok(named.keys().map(|v| (v.clone(), value.clone())).collect())
    }
}

/// A credential the profile's `env_file` names (designs/agent-auth.md §1)
/// is looked up from the launch's place before anything reads the
/// environment, in every mode that keeps its variable; one that doesn't
/// resolve refuses the launch with its code and words.
#[test]
fn aa_a_launchs_environment_gets_the_credentials_it_names() {
    use crate::runtime::cred_launch::CredRefused;
    use crate::runtime::worker_protocol::{CredentialKind, WireCredential};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let mut profiles = String::new();
        for (id, provider, auth, name) in [
            ("oss", "codex", "none", "OSS_API_KEY"),
            ("key", "claude", "env", "ANTHROPIC_API_KEY"),
            ("args", "claude", "none", "CLAUDE_CLI_ARGS"),
            ("stripped", "codex", "credentials", "OPENAI_API_KEY"),
        ] {
            let file = rig.root.join(format!("{id}.env"));
            aa_private(&file, &format!("{name}=\"credential:OSS key\"\nPLAIN=x\n"));
            profiles += &format!(
                "[[profiles]]\nid = \"{id}\"\nrevision = 1\nlabel = \"{id}\"\nprovider = \
                 \"{provider}\"\nauth = [\"{auth}\"]\nenv_names = [\"{name}\", \"PLAIN\"]\n\
                 env_file = {file:?}\n"
            );
        }
        aa_configure_with(&mut rig, &profiles);
        let answer = |value: &str| {
            Ok(WireCredential {
                kind: CredentialKind::ApiKey,
                upstream: "https://api.openai.com/v1".into(),
                value: value.to_string().into(),
            })
        };
        let creds = Arc::new(AaCreds {
            answer: std::sync::Mutex::new(answer("sk-dummy-1")),
            asked: Default::default(),
            providers: Default::default(),
            named: Default::default(),
        });
        rig.bridge.work.creds = creds.clone();
        let phone = aa_phone(&mut rig);
        let prepare = |rig: &mut LocalRig, profile: &str, guard: bool| {
            let id = aa_launch(rig, &phone, profile, None, None);
            let mut launch = aa_take(rig, &id);
            if !guard {
                launch.guard = Arc::new(|| false);
            }
            let ready = launch
                .prepare(
                    crate::runtime::adopt::SpawnWorkspace::of(&launch.workspace),
                    crate::runtime::agent_auth::STATUS_TIMEOUT,
                )
                .unwrap();
            (id, launch, ready)
        };
        let var = |ready: &Ready, name: &str| {
            let found = ready.env.0.iter().find(|(n, _)| n == name);
            found.map(|(_, value)| value.clone())
        };
        for (profile, name, check) in [
            ("oss", "OSS_API_KEY", AuthCheck::NotChecked),
            ("key", "ANTHROPIC_API_KEY", AuthCheck::Key),
        ] {
            let (_, launch, ready) = prepare(&mut rig, profile, true);
            assert_eq!(ready.decision, Decision::Spawn(check), "{profile}");
            assert_eq!(var(&ready, name).as_deref(), Some("sk-dummy-1"));
            assert_eq!(var(&ready, "PLAIN").as_deref(), Some("x"));
            assert!(ready.credential.is_none() && !ready.unread);
            let named = [(name.to_string(), "OSS key".to_string())];
            assert_eq!(creds.named.lock().unwrap().pop().unwrap(), named.into());
            let place = launch.place.unwrap();
            assert_eq!(creds.asked.lock().unwrap().last(), Some(&place));
        }
        // The arguments are judged as the agent would get them.
        *creds.answer.lock().unwrap() = answer("--settings x");
        let (_, _, ready) = prepare(&mut rig, "args", true);
        assert_eq!(ready.decision, Decision::Refuse(Refusal::SettingsArgs));
        // A name its mode takes out isn't looked up.
        creds.named.lock().unwrap().clear();
        let (_, _, ready) = prepare(&mut rig, "stripped", true);
        assert_eq!(ready.decision, Decision::Spawn(AuthCheck::Key));
        assert!(creds.named.lock().unwrap().is_empty());

        // A guard that already refuses: nothing read, nothing to go with.
        // At the spawn it is fenced or fails as any launch, and waits to be
        // prepared again when it may go by then.
        let reads = creds.asked.lock().unwrap().len();
        let paths = crate::runtime::adopt::WorkerPaths {
            exe: rig.root.join("no-atem-here"),
            state: rig.root.join("runtime"),
            socket_dir: rig.root.join("ws"),
        };
        use crate::runtime::adopt::{NotSpawned, PreSpawn};
        for (passes, check, says) in [
            (false, None, None),
            (true, None, Some(NotSpawned::Wait)),
            (false, Some(PreSpawn::Go), Some(NotSpawned::Wait)),
            (true, Some(PreSpawn::Fence), None),
            (
                true,
                Some(PreSpawn::Fail("why")),
                Some(NotSpawned::Fail("why")),
            ),
        ] {
            let (_, mut launch, ready) = prepare(&mut rig, "oss", false);
            assert!(ready.unread);
            launch.guard = Arc::new(move || passes);
            launch.check = check.map(|says| Arc::new(move || says) as _);
            let launcher = crate::runtime::broker::Launcher::Process(paths.clone());
            let refused = crate::runtime::server::spawn_ready(launcher, &launch, ready).await;
            let refused = refused.err().expect("not spawned");
            assert_eq!(refused.downcast_ref::<NotSpawned>(), says.as_ref());
        }
        assert_eq!(creds.asked.lock().unwrap().len(), reads, "nothing read");

        *creds.answer.lock().unwrap() = Err(CredRefused::new(Refusal::CredLocked, "why"));
        let (id, _, ready) = prepare(&mut rig, "oss", true);
        assert_eq!(ready.decision, Decision::Refuse(Refusal::CredLocked));
        let detail = ready.refused.unwrap().detail();
        rig.bridge.launch_prepared(
            &id,
            Prepared::Refused(Refusal::CredLocked, Some(detail.clone())),
        );
        let report = aa_report(&mut rig, &phone, &id);
        assert_eq!(
            (report.auth.mode, report.auth.check, report.refusal),
            (
                AuthMode::None,
                AuthCheck::Refused,
                Some(Refusal::CredLocked)
            )
        );
        let store = rig.bridge.work.store.as_ref().unwrap();
        let failed = store.launch(&id).unwrap().unwrap().status;
        assert_eq!(failed.detail, Some(detail));
    });
}

/// The `credentials` mode as the bridge serves it (designs/agent-auth.md
/// §2, §3; e2e-encryption.md "The `credentials` launch mode"): listed in
/// the profile's options; a launch resolves the account's credential
/// before its spawn, looked up from its place, and hands it on with a
/// request in the mode (check `key`); each refusal (`no_key` and the
/// `cred_*` codes) spawns nothing, reports its code and fails the launch
/// with its words; a key in the settings refuses `settings_key` before any
/// read; a launch whose arguments pass `--settings` (`CLAUDE_CLI_ARGS`) is
/// refused `settings_args` before any read.
#[test]
fn aa_a_credentials_launch_resolves_its_key_before_the_spawn() {
    use crate::runtime::cred_launch::CredRefused;
    use crate::runtime::worker_protocol::{CredentialKind, WireCredential};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let claude_env = rig.root.join("claude.env");
        // A relative `HOME`: the agent resolves it in its workspace.
        let rel_env = rig.root.join("rel.env");
        aa_private(&rel_env, "HOME=relhome\n");
        let set_env = aa_settings_env(&rig);
        aa_configure_with(
            &mut rig,
            &format!(
                "[[profiles]]\nid = \"keyed\"\nrevision = 1\nlabel = \"Keyed\"\nprovider = \
                 \"claude\"\nauth = [\"credentials\", \
                 \"oauth\"]\nenv_names = [\"HOME\", \"CLAUDE_CLI_BIN\", \"FAKE_AUTH_FILE\", \
                 \"FAKE_LOGIN_CODE\"]\nenv_file = {claude_env:?}\n[[profiles]]\nid = \"set\"\nrevision \
                 = 1\nlabel = \"Set\"\nprovider = \"claude\"\nauth \
                 = [\"credentials\"]\nenv_names = [\"CLAUDE_CLI_ARGS\"]\nenv_file = {set_env:?}\n[[profiles]]\nid = \
                 \"rel\"\nrevision = 1\nlabel = \"Rel\"\nprovider = \"claude\"\nauth = [\"credentials\"]\nenv_names = [\"HOME\"]\nenv_file = \
                 {rel_env:?}\n",
                rel_env = rel_env
            ),
        );
        let creds = Arc::new(AaCreds {
            answer: std::sync::Mutex::new(Ok(WireCredential {
                kind: CredentialKind::ApiKey,
                upstream: "https://api.anthropic.com".into(),
                value: "sk-ant-dummy-aa-0001".to_string().into(),
            })),
            asked: Default::default(),
            providers: Default::default(),
            named: Default::default(),
        });
        rig.bridge.work.creds = creds.clone();
        let phone = aa_phone(&mut rig);
        let asked = hw::Request::AgentOptions {
            v: 1,
            id: aa_id(),
            host: rig.bridge.work_host(),
        };
        let options = aa_ask(&mut rig, &phone, &asked).unwrap();
        let ResultBody::AgentOptions { options } = options else {
            panic!("{options:?}")
        };
        let keyed = options.iter().find(|o| o.profile_id == "keyed").unwrap();
        assert_eq!(keyed.auth, [AuthMode::Credentials, AuthMode::Oauth]);

        let prepare = |rig: &mut LocalRig| {
            let id = aa_launch(rig, &phone, "keyed", None, None);
            let launch = aa_take(rig, &id);
            assert_eq!(launch.auth, AuthMode::Credentials, "the profile's default");
            let ready = launch
                .prepare(
                    crate::runtime::adopt::SpawnWorkspace::of(&launch.workspace),
                    crate::runtime::agent_auth::STATUS_TIMEOUT,
                )
                .unwrap();
            (id, launch, ready)
        };
        let (id, launch, ready) = prepare(&mut rig);
        assert_eq!(ready.decision, Decision::Spawn(AuthCheck::Key));
        assert!(ready.request.credentials);
        assert_eq!(
            ready.credential.as_ref().map(|c| c.value.as_str()),
            Some("sk-ant-dummy-aa-0001")
        );
        assert!(ready.refused.is_none());
        // From the launch's place, its session's; no key name in the
        // agent's environment.
        let place = launch.place.clone().unwrap();
        assert_eq!(creds.asked.lock().unwrap().last().unwrap(), &place);
        assert_eq!(place.session.as_ref(), Some(&launch.session_id));
        assert_eq!(
            creds.providers.lock().unwrap().last(),
            Some(&crate::session::Provider::Claude),
            "Claude Code's key"
        );
        for name in crate::runtime::agent_auth::CLAUDE_KEY_NAMES {
            assert!(ready.env.0.iter().all(|(k, _)| k != name), "{name}");
        }
        assert!(
            !rig.bridge
                .launch_prepared(&id, Prepared::Checked(AuthCheck::Key))
        );
        assert_eq!(aa_report(&mut rig, &phone, &id).auth.check, AuthCheck::Key);

        for refusal in [
            Refusal::NoKey,
            Refusal::CredLocked,
            Refusal::CredNoGrant,
            Refusal::CredIntegrity,
            Refusal::CredUnavailable,
        ] {
            *creds.answer.lock().unwrap() = Err(CredRefused::new(refusal, "the global scope: why"));
            let (id, _, ready) = prepare(&mut rig);
            assert_eq!(ready.decision, Decision::Refuse(refusal), "{refusal:?}");
            assert!(ready.credential.is_none());
            let detail = ready.refused.unwrap().detail();
            assert!(
                rig.bridge
                    .launch_prepared(&id, Prepared::Refused(refusal, Some(detail.clone())))
            );
            assert_eq!(aa_state(&rig, &id), LaunchState::Failed);
            let report = aa_report(&mut rig, &phone, &id);
            assert_eq!(
                (report.auth.mode, report.auth.check, report.refusal),
                (AuthMode::Credentials, AuthCheck::Refused, Some(refusal))
            );
            let store = rig.bridge.work.store.as_ref().unwrap();
            let failed = store.launch(&id).unwrap().unwrap().status.detail.unwrap();
            assert_eq!(failed, detail);
            assert!(failed.contains(refusal.as_str()), "{failed}");
        }

        // A key in the user's settings: refused before any read.
        let reads = creds.asked.lock().unwrap().len();
        std::fs::write(
            rig.root.join("home/.claude/settings.json"),
            r#"{"apiKeyHelper": "/opt/key"}"#,
        )
        .unwrap();
        let (_, _, ready) = prepare(&mut rig);
        assert_eq!(ready.decision, Decision::Refuse(Refusal::SettingsKey));
        assert_eq!(creds.asked.lock().unwrap().len(), reads, "nothing read");
        std::fs::remove_file(rig.root.join("home/.claude/settings.json")).unwrap();

        // A relative `HOME` (M5): the settings check reads the user
        // settings where the agent finds them, in its workspace.
        let rel_settings = rig.root.join("proj/relhome/.claude/settings.json");
        std::fs::create_dir_all(rel_settings.parent().unwrap()).unwrap();
        std::fs::write(&rel_settings, r#"{"apiKeyHelper": "/opt/key"}"#).unwrap();
        let id = aa_launch(&mut rig, &phone, "rel", None, None);
        let launch = aa_take(&mut rig, &id);
        let ready = launch
            .prepare(
                crate::runtime::adopt::SpawnWorkspace::of(&launch.workspace),
                crate::runtime::agent_auth::STATUS_TIMEOUT,
            )
            .unwrap();
        assert_eq!(ready.decision, Decision::Refuse(Refusal::SettingsKey));
        assert_eq!(creds.asked.lock().unwrap().len(), reads, "nothing read");
        std::fs::remove_file(&rel_settings).unwrap();

        // A guard that already refuses (its sender lost its authority):
        // no key read, and nothing handed on.
        let id = aa_launch(&mut rig, &phone, "keyed", None, None);
        let mut launch = aa_take(&mut rig, &id);
        launch.guard = Arc::new(|| false);
        let ready = launch
            .prepare(
                crate::runtime::adopt::SpawnWorkspace::of(&launch.workspace),
                crate::runtime::agent_auth::STATUS_TIMEOUT,
            )
            .unwrap();
        assert_eq!(ready.decision, Decision::Spawn(AuthCheck::Key));
        assert!(ready.credential.is_none());
        assert_eq!(creds.asked.lock().unwrap().len(), reads, "nothing read");

        // Each refresh's check: a pinned list (hosting on) and the profile
        // still listing `credentials`.
        assert!(rig.bridge.credentials_allowed(Some("keyed")));
        assert!(!rig.bridge.credentials_allowed(Some("claude")));
        assert!(!rig.bridge.credentials_allowed(Some("gone")));
        assert!(!rig.bridge.credentials_allowed(None));

        // The guard refusing at the preparation but passing by the spawn
        // (it re-reads `runtime.toml`): prepared again, the key read then.
        *creds.answer.lock().unwrap() = Ok(WireCredential {
            kind: CredentialKind::ApiKey,
            upstream: "https://api.anthropic.com".into(),
            value: "sk-ant-dummy-aa-0001".to_string().into(),
        });
        let id = aa_launch(&mut rig, &phone, "keyed", None, None);
        let mut launch = aa_take(&mut rig, &id);
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls = asked.clone();
        launch.guard =
            Arc::new(move || calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0);
        let workspace = crate::runtime::adopt::SpawnWorkspace::of(&launch.workspace);
        let ready = crate::runtime::server::prepare_remote(launch.clone(), workspace.clone(), None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ready.decision, Decision::Spawn(AuthCheck::Key));
        assert!(ready.credential.is_some(), "prepared again with its key");
        // Refused throughout: no key read, and its spawn waits (a v1
        // launch: its guard's own refusal there, as before; one whose
        // guard passes then, `NotSpawned::Wait`), queued again by
        // `launch_again`, never an unknown outcome.
        launch.guard = Arc::new(|| false);
        let reads = creds.asked.lock().unwrap().len();
        let ready = crate::runtime::server::prepare_remote(launch.clone(), workspace.clone(), None)
            .await
            .unwrap()
            .unwrap();
        assert!(ready.credential.is_none());
        assert_eq!(creds.asked.lock().unwrap().len(), reads, "nothing read");
        let paths = crate::runtime::adopt::WorkerPaths {
            exe: rig.root.join("no-atem-here"),
            state: rig.root.join("runtime"),
            socket_dir: rig.root.join("ws"),
        };
        let passes: crate::runtime::adopt::SpawnGuard = Arc::new(|| true);
        let waits = crate::runtime::adopt::spawn_guarded(
            &paths,
            &ready.request,
            crate::runtime::adopt::Start {
                env: Some(ready.env.clone()),
                credential: None,
            },
            Some(passes),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(
            waits.downcast_ref::<crate::runtime::adopt::NotSpawned>(),
            Some(&crate::runtime::adopt::NotSpawned::Wait)
        );
        // A delegated launch's check says go at the spawn (its guard, not
        // its check, refused at the preparation): it waits as well.
        let go: crate::runtime::adopt::PreSpawnCheck =
            Arc::new(|| crate::runtime::adopt::PreSpawn::Go);
        let waits = crate::runtime::adopt::spawn_guarded(
            &paths,
            &ready.request,
            crate::runtime::adopt::Start {
                env: Some(ready.env.clone()),
                credential: None,
            },
            Some(Arc::new(|| false)),
            Some(go),
        )
        .await
        .unwrap_err();
        assert_eq!(
            waits.downcast_ref::<crate::runtime::adopt::NotSpawned>(),
            Some(&crate::runtime::adopt::NotSpawned::Wait)
        );
        assert!(
            !crate::runtime::worker::spec_path(&paths.state, &launch.session_id).exists(),
            "nothing written"
        );
        rig.bridge.launch_again(launch.clone());
        assert_eq!(aa_take(&mut rig, &id).request_id, id, "queued again");
        assert_eq!(aa_state(&rig, &id), LaunchState::Starting);

        // `--settings` in its arguments (`CLAUDE_CLI_ARGS`): refused
        // `settings_args` before the spawn, nothing read.
        let reads = creds.asked.lock().unwrap().len();
        aa_settings_args(&mut rig, &phone, "set", AuthMode::Credentials);
        assert_eq!(creds.asked.lock().unwrap().len(), reads, "nothing read");
        // A mode the profile doesn't list.
        let req = aa_launch_req(&rig, &aa_id(), "claude", Some(AuthMode::Credentials), None);
        assert_eq!(
            aa_ask(&mut rig, &phone, &req),
            Err(aa_refused(
                "forbidden",
                Some("auth mode is not approved by the profile")
            ))
        );

        // No pinned list: no credential for any profile.
        rig.unpin();
        assert!(!rig.bridge.credentials_allowed(Some("keyed")));
    });
}

/// Codex in the `credentials` mode (designs/agent-auth.md §2): listed for
/// a Codex profile that approves it; a launch resolves the account's
/// OpenAI key (the resolver asked for Codex's) before its spawn, for its
/// workspace's group, and hands it on with check `key`, every variable
/// that could carry a key, a login or another endpoint gone from the
/// agent's environment; arguments that would take Codex past the key proxy
/// (`CODEX_CLI_ARGS` passing `-c`) refuse `codex_args` before any read,
/// the launch failed with its detail; an admin configuration of Codex's
/// forcing a model provider or a base URL refuses `settings_key` before any
/// read, and one that forces neither doesn't.
#[test]
fn aa_a_codex_credentials_launch_resolves_its_openai_key() {
    use crate::runtime::worker_protocol::{CredentialKind, WireCredential};
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let keyed_env = rig.root.join("cx.env");
        aa_private(
            &keyed_env,
            "OPENAI_API_KEY=sk-host-own\nOPENAI_BASE_URL=https://elsewhere.example\n\
             CODEX_API_KEY=sk-codex-own\nCODEX_ACCESS_TOKEN=pat\nCODEX_OSS_PORT=11434\n",
        );
        let args_env = rig.root.join("cx-args.env");
        aa_private(
            &args_env,
            "CODEX_CLI_ARGS=--search -c model_provider=corp\n",
        );
        aa_configure_with(
            &mut rig,
            &format!(
                "[[profiles]]\nid = \"cx\"\nrevision = 1\nlabel = \"Cx\"\nprovider = \
                 \"codex\"\nauth = [\"credentials\", \
                 \"oauth\"]\nenv_names = [\"OPENAI_API_KEY\", \"OPENAI_BASE_URL\", \
                 \"CODEX_API_KEY\", \"CODEX_ACCESS_TOKEN\", \"CODEX_OSS_PORT\"]\nenv_file = \
                 {keyed_env:?}\n[[profiles]]\nid = \"cx-args\"\nrevision = 1\nlabel = \
                 \"Cx args\"\nprovider = \"codex\"\nauth = \
                 [\"credentials\"]\nenv_names = [\"CODEX_CLI_ARGS\"]\nenv_file = {args_env:?}\n"
            ),
        );
        let creds = Arc::new(AaCreds {
            answer: std::sync::Mutex::new(Ok(WireCredential {
                kind: CredentialKind::OpenaiApiKey,
                upstream: "https://api.openai.com/v1".into(),
                value: "sk-openai-dummy-aa-0001".to_string().into(),
            })),
            asked: Default::default(),
            providers: Default::default(),
            named: Default::default(),
        });
        rig.bridge.work.creds = creds.clone();
        let phone = aa_phone(&mut rig);
        let asked = hw::Request::AgentOptions {
            v: 1,
            id: aa_id(),
            host: rig.bridge.work_host(),
        };
        let ResultBody::AgentOptions { options } = aa_ask(&mut rig, &phone, &asked).unwrap() else {
            panic!("not agent options")
        };
        let cx = options.iter().find(|o| o.profile_id == "cx").unwrap();
        assert_eq!(cx.auth, [AuthMode::Credentials, AuthMode::Oauth]);

        let prepare = |rig: &mut LocalRig, profile: &str| {
            let id = aa_launch(rig, &phone, profile, None, None);
            let launch = aa_take(rig, &id);
            assert_eq!(launch.auth, AuthMode::Credentials, "the profile's default");
            let ready = launch
                .prepare(
                    crate::runtime::adopt::SpawnWorkspace::of(&launch.workspace),
                    crate::runtime::agent_auth::STATUS_TIMEOUT,
                )
                .unwrap();
            (id, launch, ready)
        };
        let (id, launch, ready) = prepare(&mut rig, "cx");
        assert_eq!(ready.decision, Decision::Spawn(AuthCheck::Key));
        assert!(ready.request.credentials);
        assert_eq!(ready.request.provider, crate::session::Provider::Codex);
        let credential = ready.credential.as_ref().unwrap();
        assert_eq!(credential.kind, CredentialKind::OpenaiApiKey);
        assert_eq!(credential.value.as_str(), "sk-openai-dummy-aa-0001");
        assert_eq!(
            creds.providers.lock().unwrap().last(),
            Some(&crate::session::Provider::Codex),
            "Codex's OpenAI key"
        );
        assert_eq!(
            creds.asked.lock().unwrap().last(),
            launch.place.as_ref().ok()
        );
        for name in [
            "OPENAI_API_KEY",
            "OPENAI_BASE_URL",
            "CODEX_API_KEY",
            "CODEX_ACCESS_TOKEN",
            "CODEX_OSS_PORT",
        ] {
            assert!(ready.env.0.iter().all(|(k, _)| k != name), "{name}");
        }
        assert!(
            !rig.bridge
                .launch_prepared(&id, Prepared::Checked(AuthCheck::Key))
        );
        assert_eq!(aa_report(&mut rig, &phone, &id).auth.check, AuthCheck::Key);

        // `-c` in `CODEX_CLI_ARGS`: refused `codex_args`, nothing read.
        let reads = creds.asked.lock().unwrap().len();
        let (id, _, ready) = prepare(&mut rig, "cx-args");
        assert_eq!(ready.decision, Decision::Refuse(Refusal::CodexArgs));
        assert!(ready.credential.is_none() && ready.refused.is_none());
        assert_eq!(creds.asked.lock().unwrap().len(), reads, "nothing read");
        let detail = crate::runtime::agent_auth::CODEX_ARGS_DETAIL;
        assert!(rig.bridge.launch_prepared(
            &id,
            Prepared::Refused(Refusal::CodexArgs, Some(detail.into()))
        ));
        let report = aa_report(&mut rig, &phone, &id);
        assert_eq!(
            (report.auth.mode, report.auth.check, report.refusal),
            (
                AuthMode::Credentials,
                AuthCheck::Refused,
                Some(Refusal::CodexArgs)
            )
        );
        assert_eq!(aa_state(&rig, &id), LaunchState::Failed);
        let store = rig.bridge.work.store.as_ref().unwrap();
        let status = store.launch(&id).unwrap().unwrap().status;
        assert_eq!(status.detail.as_deref(), Some(detail));

        // An admin configuration forcing a model provider: refused
        // `settings_key` before any read; one forcing nothing launches.
        let admin = rig.root.join("etc/codex/requirements.toml");
        std::fs::create_dir_all(admin.parent().unwrap()).unwrap();
        rig.bridge.work.sign_ins.managed = vec![admin.clone()];
        for (text, forces) in [
            ("model_provider = \"corp\"\n", true),
            ("[model_providers.corp]\nname = \"Corp\"\n", true),
            ("openai_base_url = \"https://corp.example\"\n", true),
            ("[features]\nweb_search = true\n", false),
        ] {
            std::fs::write(&admin, text).unwrap();
            let reads = creds.asked.lock().unwrap().len();
            let (_, _, ready) = prepare(&mut rig, "cx");
            if forces {
                assert_eq!(
                    ready.decision,
                    Decision::Refuse(Refusal::SettingsKey),
                    "{text}"
                );
                assert_eq!(creds.asked.lock().unwrap().len(), reads, "nothing read");
            } else {
                assert_eq!(ready.decision, Decision::Spawn(AuthCheck::Key), "{text}");
            }
        }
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

/// A workspace whose agent configuration stays out (`no_repo_config`):
/// the status check runs in a private directory of Atem's, never the
/// workspace, so the project's settings reach neither it nor the login
/// (which always runs in one of its own).
#[test]
fn aa_no_repo_config_keeps_the_checks_and_the_login_out_of_the_workspace() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let script = aa_scripted(&mut rig);
        let phone = aa_phone(&mut rig);
        // A CLI that says where it ran, signed out.
        let pwd = rig.root.join("pwd");
        let cli = rig.root.join("claude-pwd");
        crate::runtime::agent_auth::write_executable(
            &cli,
            &format!(
                "#!/bin/sh\npwd -P > {:?}\nprintf '%s' '{{\"loggedIn\": false}}'\nexit 1\n",
                pwd.to_str().unwrap()
            ),
        );
        let env = rig.root.join("claude.env");
        let text = std::fs::read_to_string(&env).unwrap();
        let text: String = text
            .lines()
            .map(|line| match line.strip_prefix("CLAUDE_CLI_BIN=") {
                Some(_) => format!("CLAUDE_CLI_BIN={}\n", cli.display()),
                None => format!("{line}\n"),
            })
            .collect();
        aa_private(&env, &text);
        for no_repo_config in [false, true] {
            let id = aa_launch(&mut rig, &phone, "claude", None, None);
            let mut launch = aa_take(&mut rig, &id);
            launch.workspace.no_repo_config = no_repo_config;
            let ready = launch
                .prepare(
                    crate::runtime::adopt::SpawnWorkspace::of(&launch.workspace),
                    crate::runtime::agent_auth::STATUS_TIMEOUT,
                )
                .unwrap();
            assert_eq!(ready.decision, Decision::SignIn);
            let ran = PathBuf::from(std::fs::read_to_string(&pwd).unwrap().trim_end());
            if no_repo_config {
                aa_private_dir(&rig, &ran);
                assert!(!ran.exists(), "removed after the check");
            } else {
                assert_eq!(ran, rig.root.join("proj"));
            }
            assert!(rig.bridge.launch_prepared(
                &id,
                Prepared::SignIn(Box::new(SignInWait {
                    launch,
                    env: ready.env,
                    bin: ready.bin,
                })),
            ));
            aa_sign_in(
                &mut rig,
                &phone,
                &id,
                SignInAction::Start,
                Some(SignInKind::Claudeai),
                None,
            )
            .unwrap();
            let starts = aa_starts(&script, 1);
            aa_private_dir(&rig, &starts.last().unwrap().3);
            aa_sign_in(&mut rig, &phone, &id, SignInAction::Cancel, None, None).unwrap();
            script.lock().unwrap().starts.clear();
        }
        // The login's directory went with its sign-in.
        let left: Vec<_> = std::fs::read_dir(rig.bridge.sign_in_root())
            .unwrap()
            .collect();
        assert!(left.is_empty(), "{left:?}");
    });
}

/// An environment file whose `CLAUDE_CLI_ARGS` pass Claude Code a settings
/// file (a profile's own `args` passing one don't load).
fn aa_settings_env(rig: &LocalRig) -> PathBuf {
    let path = rig.root.join("settings.env");
    aa_private(
        &path,
        "CLAUDE_CLI_ARGS=--verbose --settings /etc/agent.json\n",
    );
    path
}

/// `a`'s launch of `profile` in `mode`, its arguments passing `--settings`
/// (`CLAUDE_CLI_ARGS`): accepted (`starting`), then refused `settings_args`
/// before its spawn (designs/agent-auth.md §1, §2; its own refusal, never a
/// text to match), whatever the mode: its report `refused` with the code,
/// the launch `failed` with its detail, nothing spawned.
fn aa_settings_args(rig: &mut LocalRig, a: &Sender, profile: &str, mode: AuthMode) {
    let id = aa_launch(rig, a, profile, Some(mode), None);
    let launch = aa_take(rig, &id);
    let ready = launch
        .prepare(
            crate::runtime::adopt::SpawnWorkspace::of(&launch.workspace),
            crate::runtime::agent_auth::STATUS_TIMEOUT,
        )
        .unwrap();
    assert_eq!(
        ready.decision,
        Decision::Refuse(Refusal::SettingsArgs),
        "{mode:?}"
    );
    assert!(ready.refused.is_none(), "{mode:?}");
    // As the runtime hands it back (`server.rs`): the code, and its detail.
    let detail = crate::runtime::agent_auth::SETTINGS_ARGS_DETAIL;
    assert!(rig.bridge.launch_prepared(
        &id,
        Prepared::Refused(Refusal::SettingsArgs, Some(detail.into()))
    ));
    let report = aa_report(rig, a, &id);
    assert_eq!(report.auth.mode, mode);
    assert_eq!(report.auth.check, AuthCheck::Refused);
    assert_eq!(report.refusal, Some(Refusal::SettingsArgs));
    assert_eq!(aa_state(rig, &id), LaunchState::Failed);
    let store = rig.bridge.work.store.as_ref().unwrap();
    let status = store.launch(&id).unwrap().unwrap().status;
    assert_eq!(status.detail.as_deref(), Some(detail));
}

/// A launch whose arguments pass Claude Code a settings file
/// (`CLAUDE_CLI_ARGS`: a profile's own `args` passing one don't load) is
/// refused `settings_args` before its spawn in every mode, named or the
/// profile's default: Atem passes Claude Code its own settings file, which
/// a second one would replace or be ignored beside.
#[test]
fn aa_a_launch_passing_settings_is_refused_settings_args_in_every_mode() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let set_env = aa_settings_env(&rig);
        aa_configure_with(
            &mut rig,
            &format!(
                "[[profiles]]\nid = \"set\"\nrevision = 1\nlabel = \"Set\"\nprovider = \
                 \"claude\"\nauth = [\"oauth\", \"none\", \
                 \"env\"]\nenv_names = [\"CLAUDE_CLI_ARGS\"]\nenv_file = {set_env:?}\n"
            ),
        );
        let phone = aa_phone(&mut rig);
        for mode in [AuthMode::Oauth, AuthMode::None, AuthMode::Env] {
            aa_settings_args(&mut rig, &phone, "set", mode);
        }
    });
}

/// A Claude sign-in (§4): `choose` with the three kinds until `start`
/// picks one, which starts the login with the launch's binary in a private
/// directory; `open` with the link and `code: "required"`; the code goes to
/// the terminal (`verifying`); a login that exited 0 lets the launch
/// through to its status check again, reported `verifying` until that
/// check says. A repeat of the last action (its reply lost) is answered
/// with the report and does nothing again; actions that don't fit the
/// state are `invalid_request`.
#[test]
fn aa_a_claude_sign_in_takes_its_choice_then_its_code() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let script = aa_scripted(&mut rig);
        let phone = aa_phone(&mut rig);
        let id = aa_launch(&mut rig, &phone, "claude", Some(AuthMode::Oauth), None);
        aa_signs_in(&mut rig, &id, Some("/fake/claude"));
        let report = aa_report(&mut rig, &phone, &id);
        assert_eq!(report.auth.check, AuthCheck::SigningIn);
        let sign_in = report.sign_in.unwrap();
        assert_eq!(sign_in.provider, ao::Provider::Claude);
        assert_eq!(sign_in.state, ao::SignInState::Choose);
        assert_eq!(sign_in.kinds, Some(SignInKind::ALL.to_vec()));
        let expires_at = sign_in.expires_at;
        assert!(expires_at > host_now().wall_ms + 9 * 60_000);
        assert!(script.lock().unwrap().starts.is_empty());
        let invalid = |detail| Err(aa_refused("invalid_request", Some(detail)));
        assert_eq!(
            aa_sign_in(&mut rig, &phone, &id, SignInAction::Code, None, Some("x")),
            invalid("the sign-in is not waiting for a code")
        );
        let start = |rig: &mut LocalRig, kind| {
            aa_sign_in(rig, &phone, &id, SignInAction::Start, Some(kind), None)
        };
        let report = start(&mut rig, SignInKind::Console).unwrap();
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Opening));
        assert_eq!(report.sign_in.unwrap().expires_at, expires_at);
        let starts = aa_starts(&script, 1);
        assert_eq!(
            (starts[0].0, starts[0].1, starts[0].2.clone()),
            (
                SignInProvider::Claude,
                Some(SignInKind::Console),
                PathBuf::from("/fake/claude")
            )
        );
        aa_private_dir(&rig, &starts[0].3);
        // The same `start` again: answered, nothing started again.
        assert!(start(&mut rig, SignInKind::Console).is_ok());
        assert_eq!(
            start(&mut rig, SignInKind::Claudeai),
            invalid("the sign-in is not waiting for a choice")
        );
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(script.lock().unwrap().starts.len(), 1);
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
        let report = aa_until(&mut rig, &phone, &id, |r| {
            aa_sign_in_state(r) == Some(ao::SignInState::Open)
        });
        let sign_in = report.sign_in.unwrap();
        assert_eq!(sign_in.url.as_deref(), Some(url));
        assert_eq!(sign_in.domain.as_deref(), Some("claude.ai"));
        assert_eq!(sign_in.code, Some(ao::CodeEntry::Required));
        assert_eq!(sign_in.user_code, None);
        let code = |rig: &mut LocalRig, code| {
            aa_sign_in(rig, &phone, &id, SignInAction::Code, None, Some(code))
        };
        let report = code(&mut rig, "page#code").unwrap();
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Verifying));
        // The same code again (its reply lost): the report, nothing written.
        let report = code(&mut rig, "page#code").unwrap();
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Verifying));
        assert_eq!(
            code(&mut rig, "again"),
            invalid("the sign-in is not waiting for a code")
        );
        let deadline = Instant::now() + WAIT;
        while script.lock().unwrap().codes.is_empty() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(script.lock().unwrap().codes, ["page#code"]);
        assert!(rig.bridge.take_remote_launches().is_empty());
        aa_set(&script, SignInState::Exited { success: true });
        aa_until_through(&mut rig, &id);
        let launch = aa_take(&mut rig, &id);
        assert!(launch.after_sign_in);
        // Let through: the same code or `start` again is still answered.
        let report = code(&mut rig, "page#code").unwrap();
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Verifying));
        assert!(start(&mut rig, SignInKind::Console).is_ok());
        assert_eq!(
            code(&mut rig, "other"),
            invalid("the launch is not signing in")
        );
        // Its check runs again: still `verifying`, the record `pending`.
        let report = aa_report(&mut rig, &phone, &id);
        assert_eq!(report.auth.check, AuthCheck::SigningIn);
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Verifying));
        let store = rig.bridge.work.store.as_ref().unwrap();
        let stored = store.launch(&id).unwrap().unwrap().report;
        assert_eq!(stored.check, AuthCheck::Pending);
        assert_eq!(aa_state(&rig, &id), LaunchState::Starting);
        assert!(
            !rig.bridge
                .launch_prepared(&id, Prepared::Checked(AuthCheck::SignedIn))
        );
        let report = aa_report(&mut rig, &phone, &id);
        assert_eq!(
            (report.auth.check, report.sign_in),
            (AuthCheck::SignedIn, None)
        );
        assert!(rig.bridge.work.sign_ins.is_empty());
        assert_eq!(script.lock().unwrap().dropped, 1);
        // Nothing to sign in any more.
        assert_eq!(
            aa_sign_in(&mut rig, &phone, &id, SignInAction::Cancel, None, None),
            invalid("the launch is not signing in")
        );
    });
}

/// A code the CLI turned down (its login exits without success after it):
/// the sign-in goes back to `choose`, and `start` asks for the login again
/// before its deadline, which stays. A `start` while the CLI still
/// verifies a code starts the login again too.
#[test]
fn aa_after_a_wrong_code_the_login_can_be_asked_again() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let script = aa_scripted(&mut rig);
        let phone = aa_phone(&mut rig);
        let id = aa_launch(&mut rig, &phone, "claude", None, None);
        aa_signs_in(&mut rig, &id, Some("/fake/claude"));
        let expires_at = aa_report(&mut rig, &phone, &id).sign_in.unwrap().expires_at;
        let open = || SignInState::Open {
            url: "https://claude.ai/oauth/authorize?state=s1".into(),
            domain: "claude.ai",
            code_required: true,
            user_code: None,
        };
        let start = |rig: &mut LocalRig| {
            aa_sign_in(
                rig,
                &phone,
                &id,
                SignInAction::Start,
                Some(SignInKind::Claudeai),
                None,
            )
            .unwrap()
        };
        let send_code = |rig: &mut LocalRig, code: &str| {
            aa_sign_in(rig, &phone, &id, SignInAction::Code, None, Some(code)).unwrap()
        };
        start(&mut rig);
        aa_set(&script, open());
        aa_until(&mut rig, &phone, &id, |r| {
            aa_sign_in_state(r) == Some(ao::SignInState::Open)
        });
        send_code(&mut rig, "wrong");
        aa_codes(&script, 1);
        aa_set(&script, SignInState::Exited { success: false });
        let report = aa_until(&mut rig, &phone, &id, |r| {
            aa_sign_in_state(r) == Some(ao::SignInState::Choose)
        });
        assert_eq!(report.sign_in.unwrap().expires_at, expires_at);
        assert_eq!(aa_state(&rig, &id), LaunchState::Starting);
        aa_set(&script, open());
        start(&mut rig);
        assert_eq!(aa_starts(&script, 2).len(), 2);
        aa_until(&mut rig, &phone, &id, |r| {
            aa_sign_in_state(r) == Some(ao::SignInState::Open)
        });
        // The same code after a new start is written: a new login.
        send_code(&mut rig, "wrong");
        aa_codes(&script, 2);
        // The CLI still verifying it: `start` asks for the login again.
        let report = start(&mut rig);
        assert_eq!(report.sign_in.unwrap().expires_at, expires_at);
        assert_eq!(aa_starts(&script, 3).len(), 3);
        aa_set(&script, open());
        aa_until(&mut rig, &phone, &id, |r| {
            aa_sign_in_state(r) == Some(ao::SignInState::Open)
        });
        send_code(&mut rig, "page-code");
        aa_codes(&script, 3);
        aa_set(&script, SignInState::Exited { success: true });
        aa_until_through(&mut rig, &id);
    });
}

/// One sign-in per login identity (I2): a launch of the same provider,
/// binary and credential location joins the one under way, whatever its
/// principal or profile; it sees the shared sign-in but only the launcher
/// whose launch started it drives it (`start`, `code`), and it may cancel
/// its own launch, which fails alone. A launch of another identity waits
/// for that sign-in to end, sees only `opening` meanwhile, then runs its
/// own. A sign-in for another provider is its own.
#[test]
fn aa_launches_share_a_sign_in_only_within_one_login_identity() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure_with(
            &mut rig,
            "[[profiles]]\nid = \"claude-other\"\nrevision = 1\nlabel = \"Claude \
             too\"\nprovider = \"claude\"\nauth = \
             [\"oauth\"]\n",
        );
        let script = aa_scripted(&mut rig);
        let phone = aa_phone(&mut rig);
        let other = Sender::Remote(Box::new(aa_native("other")));
        aa_open(&mut rig, "att-other", &other);
        let home = [("PATH", "/usr/bin:/bin"), ("HOME", "/home/agent")];
        let first = aa_launch(&mut rig, &phone, "claude", None, None);
        aa_signs_in_with(&mut rig, &first, Some("/fake/claude"), &home);
        aa_sign_in(
            &mut rig,
            &phone,
            &first,
            SignInAction::Start,
            Some(SignInKind::Claudeai),
            None,
        )
        .unwrap();
        let url = "https://claude.ai/oauth/authorize?state=s1";
        aa_set(
            &script,
            SignInState::Open {
                url: url.into(),
                domain: "claude.ai",
                code_required: true,
                user_code: None,
            },
        );
        aa_until(&mut rig, &phone, &first, |r| {
            aa_sign_in_state(r) == Some(ao::SignInState::Open)
        });
        // Another principal and profile, the same identity: it joins.
        let joined = aa_launch(&mut rig, &other, "claude-other", None, None);
        aa_signs_in_with(&mut rig, &joined, Some("/fake/claude"), &home);
        // It sees the shared sign-in only as `opening` (R2-1): no link.
        let report = aa_report(&mut rig, &other, &joined);
        let shown = report.sign_in.unwrap();
        assert_eq!(
            (shown.state, shown.url, shown.domain, shown.code),
            (ao::SignInState::Opening, None, None, None)
        );
        assert_eq!(aa_starts(&script, 1).len(), 1);
        // It doesn't drive it; it can't act on the first launch at all.
        for (action, kind, code) in [
            (SignInAction::Start, Some(SignInKind::Sso), None),
            (SignInAction::Code, None, Some("their-code")),
        ] {
            assert_eq!(
                aa_sign_in(&mut rig, &other, &joined, action, kind, code),
                Err(aa_refused("forbidden", None)),
                "{action:?}"
            );
        }
        assert_eq!(
            aa_sign_in(&mut rig, &other, &first, SignInAction::Cancel, None, None),
            Err(aa_refused("forbidden", None))
        );
        // Another identity (its HOME), the same principal: it waits, and
        // sees nothing of the sign-in under way.
        let elsewhere = aa_launch(&mut rig, &phone, "claude", None, Some("opus"));
        aa_signs_in_with(
            &mut rig,
            &elsewhere,
            Some("/fake/claude"),
            &[("PATH", "/usr/bin:/bin"), ("HOME", "/home/elsewhere")],
        );
        let report = aa_report(&mut rig, &phone, &elsewhere);
        assert_eq!(report.auth.check, AuthCheck::SigningIn);
        let waiting = report.sign_in.unwrap();
        assert_eq!(
            (waiting.state, waiting.url, waiting.kinds),
            (ao::SignInState::Opening, None, None)
        );
        assert_eq!(
            aa_sign_in(
                &mut rig,
                &phone,
                &elsewhere,
                SignInAction::Start,
                Some(SignInKind::Claudeai),
                None
            ),
            Err(aa_refused(
                "invalid_request",
                Some("the sign-in is not waiting for a choice")
            ))
        );
        // The co-waiter cancels its own launch: it fails alone.
        let report =
            aa_sign_in(&mut rig, &other, &joined, SignInAction::Cancel, None, None).unwrap();
        assert_eq!(
            (report.auth.check, report.refusal),
            (AuthCheck::Refused, Some(Refusal::SignInCanceled))
        );
        assert_eq!(aa_state(&rig, &joined), LaunchState::Failed);
        // Repeated (its reply lost): the same report.
        assert_eq!(
            aa_sign_in(&mut rig, &other, &joined, SignInAction::Cancel, None, None),
            Ok(report)
        );
        let report = aa_report(&mut rig, &phone, &first);
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Open));
        assert_eq!(script.lock().unwrap().dropped, 0);
        // The first ends (its launcher cancels): the other identity's own
        // sign-in starts, in `choose`, its own login once chosen.
        aa_sign_in(&mut rig, &phone, &first, SignInAction::Cancel, None, None).unwrap();
        let report = aa_report(&mut rig, &phone, &elsewhere);
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Choose));
        let deadline = Instant::now() + WAIT;
        while script.lock().unwrap().dropped == 0 {
            assert!(Instant::now() < deadline, "the first login ends");
            std::thread::sleep(Duration::from_millis(20));
        }
        aa_sign_in(
            &mut rig,
            &phone,
            &elsewhere,
            SignInAction::Start,
            Some(SignInKind::Sso),
            None,
        )
        .unwrap();
        assert_eq!(aa_starts(&script, 2)[1].1, Some(SignInKind::Sso));
        // A sign-in for another provider is its own, under way at once.
        let codex = aa_launch(&mut rig, &phone, "codex", None, None);
        aa_signs_in(&mut rig, &codex, Some("/fake/codex"));
        let starts = aa_starts(&script, 3);
        assert_eq!(starts[2].0, SignInProvider::Codex);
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
        let phone = aa_phone(&mut rig);
        let id = aa_launch(&mut rig, &phone, "codex", None, None);
        aa_signs_in(&mut rig, &id, Some("/fake/codex"));
        let starts = aa_starts(&script, 1);
        assert_eq!(
            (starts[0].0, starts[0].1, starts[0].2.clone()),
            (SignInProvider::Codex, None, PathBuf::from("/fake/codex"))
        );
        aa_private_dir(&rig, &starts[0].3);
        let report = aa_report(&mut rig, &phone, &id);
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
        let report = aa_report(&mut rig, &phone, &id);
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Opening));
        aa_set(&script, link(Some("ABCD-12345")));
        let report = aa_until(&mut rig, &phone, &id, |r| {
            aa_sign_in_state(r) == Some(ao::SignInState::Open)
        });
        let sign_in = report.sign_in.unwrap();
        assert_eq!(sign_in.code, Some(ao::CodeEntry::None));
        assert_eq!(sign_in.user_code.as_deref(), Some("ABCD-12345"));
        assert_eq!(sign_in.provider, ao::Provider::Codex);
        for (action, kind, code) in [
            (SignInAction::Start, Some(SignInKind::Claudeai), None),
            (SignInAction::Code, None, Some("ABCD-12345")),
        ] {
            assert_eq!(
                aa_sign_in(&mut rig, &phone, &id, action, kind, code)
                    .unwrap_err()
                    .code,
                "invalid_request"
            );
        }
    });
}

/// A sign-in that ends without a login exiting 0 refuses every launch
/// waiting on it with its reason, the launch `failed` with a detail naming
/// it: a rejected link, a failed or expired login, one that didn't start, a
/// missing binary, and a link a reader would refuse (its host's case) is
/// never sent.
#[test]
fn aa_a_sign_in_that_ends_badly_refuses_its_launches() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let script = aa_scripted(&mut rig);
        let phone = aa_phone(&mut rig);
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
            let id = aa_launch(&mut rig, &phone, "codex", None, None);
            aa_signs_in(&mut rig, &id, bin);
            let report = aa_until(&mut rig, &phone, &id, |r| {
                r.auth.check != AuthCheck::SigningIn
            });
            assert_eq!(
                (report.auth.check, report.refusal, report.sign_in),
                (AuthCheck::Refused, Some(refusal), None),
                "{state:?} {fail_start} {bin:?}"
            );
            assert_eq!(aa_state(&rig, &id), LaunchState::Failed);
            let store = rig.bridge.work.store.as_ref().unwrap();
            assert_eq!(
                store.launch(&id).unwrap().unwrap().status.detail,
                Some(format!("the agent's sign-in ended ({})", refusal.as_str()))
            );
            assert!(rig.bridge.work.sign_ins.is_empty());
        }
    });
}

/// Waits until the scripted terminals were polled `n` times.
fn aa_polled(script: &AaShared, n: usize) {
    let deadline = Instant::now() + WAIT;
    while script.lock().unwrap().polls < n {
        assert!(Instant::now() < deadline, "the terminal was never polled");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A link a reader would refuse never reaches a report, also one asked
/// after the login printed it and before a pass ended the sign-in for it
/// (the terminal's thread polls on its own time, so on a slow host a report
/// often comes in between): the sign-in shows `opening`, with no link or
/// user code, a report its reader takes; the next pass refuses the launch
/// `sign_in_link_rejected`.
#[test]
fn aa_a_link_a_reader_would_refuse_never_reaches_a_report() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let script = aa_scripted(&mut rig);
        let phone = aa_phone(&mut rig);
        let manager = Sender::Remote(Box::new(aa_native("tablet")));
        rig.bridge
            .work
            .sign_ins
            .managers
            .insert("member:tablet".into());
        aa_set(
            &script,
            SignInState::Open {
                url: "https://Auth.OpenAI.com/codex/device".into(),
                domain: "auth.openai.com",
                code_required: false,
                user_code: Some("ABCD-12345".into()),
            },
        );
        let id = aa_launch(&mut rig, &phone, "codex", None, None);
        aa_signs_in(&mut rig, &id, Some("/fake/codex"));
        // Its thread set what its first poll read before it polled again.
        aa_polled(&script, 2);
        for asker in [&phone, &manager] {
            let report = aa_report(&mut rig, asker, &id);
            assert_eq!(report.auth.check, AuthCheck::SigningIn);
            let sign_in = report.sign_in.unwrap();
            assert_eq!(sign_in.state, ao::SignInState::Opening);
            assert_eq!(
                (sign_in.url, sign_in.domain, sign_in.code, sign_in.user_code),
                (None, None, None, None)
            );
        }
        rig.bridge.sign_in_pass();
        let report = aa_report(&mut rig, &phone, &id);
        assert_eq!(
            (report.auth.check, report.refusal, report.sign_in),
            (AuthCheck::Refused, Some(Refusal::SignInLinkRejected), None)
        );
        assert_eq!(aa_state(&rig, &id), LaunchState::Failed);
        assert!(rig.bridge.work.sign_ins.is_empty());
    });
}

/// A launch fenced while it waits (its permit gone) is `sign_in_canceled`;
/// one past its `expires_at` `sign_in_expired`; a fence of its principal
/// (§H) fails it at once, `sign_in_canceled`, "its sender's control
/// changed". Nothing of theirs started. The sign-in a launch shows ends no
/// later than the launch.
#[test]
fn aa_a_fenced_or_expired_launch_stops_waiting() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let script = aa_scripted(&mut rig);
        let bot = aa_bot(&mut rig);
        let fenced = aa_launch(&mut rig, &bot, "claude", None, None);
        aa_signs_in(&mut rig, &fenced, Some("/fake/claude"));
        let expired = aa_launch(&mut rig, &bot, "claude", None, None);
        aa_signs_in(&mut rig, &expired, Some("/fake/claude"));
        let kept = aa_launch(&mut rig, &bot, "claude", None, None);
        aa_signs_in(&mut rig, &kept, Some("/fake/claude"));
        let soon = host_now().wall_ms + 60_000;
        rig.bridge.work.pending.get_mut(&kept).unwrap().expires_at = soon;
        let report = aa_report(&mut rig, &bot, &kept);
        assert_eq!(report.sign_in.unwrap().expires_at, soon);
        let report = aa_report(&mut rig, &bot, &fenced);
        let sign_in_ends = report.sign_in.unwrap().expires_at;
        assert!(sign_in_ends > soon && sign_in_ends <= host_now().wall_ms + 10 * 60_000);
        rig.bridge.work.pending[&fenced]
            .permit
            .store(false, Ordering::SeqCst);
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
            let report = aa_report(&mut rig, &bot, id);
            assert_eq!(report.refusal, Some(refusal));
            assert_eq!(aa_state(&rig, id), LaunchState::Failed);
        }
        let report = aa_report(&mut rig, &bot, &kept);
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Choose));
        assert!(script.lock().unwrap().starts.is_empty());
        // The service fenced through §H: `kept` fails at once.
        let effects = rig.bridge.host.fence_principal("service:svc-rig", 0);
        rig.bridge.exec(
            effects,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        rig.bridge.sign_in_pass();
        assert_eq!(aa_state(&rig, &kept), LaunchState::Failed);
        let store = rig.bridge.work.store.as_ref().unwrap();
        let record = store.launch(&kept).unwrap().unwrap();
        assert_eq!(
            record.status.detail.as_deref(),
            Some(SIGN_IN_CONTROL_CHANGED)
        );
        assert_eq!(record.report.refusal, Some(Refusal::SignInCanceled));
        assert!(rig.bridge.work.sign_ins.is_empty());
    });
}

/// A launch waiting on its sign-in outlives the channel it came on (I1):
/// fenced on its principal, never on that attachment. Its actions and
/// reports come over another channel of its principal; let through, it is
/// handed on only over one (it waits while none is open, and another
/// principal's never takes it), and fails `sign_in_expired` at its expiry
/// if none opens.
#[test]
fn aa_a_launch_signing_in_outlives_its_channel() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let script = aa_scripted(&mut rig);
        let bot = aa_bot(&mut rig);
        let other = Sender::Remote(Box::new(rig_service("svc-rig-2")));
        let id = aa_launch(&mut rig, &bot, "claude", None, None);
        aa_signs_in(&mut rig, &id, Some("/fake/claude"));
        // The channel closes: still signing in, fences and passes after.
        aa_close(&mut rig, "att-aa");
        rig.bridge.work_fence_launches();
        rig.bridge.sign_in_pass();
        assert!(rig.bridge.work.pending[&id].permit.load(Ordering::SeqCst));
        let report = aa_report(&mut rig, &bot, &id);
        assert_eq!(report.auth.check, AuthCheck::SigningIn);
        // Another channel of the service drives it on.
        aa_open(&mut rig, "att-aa-2", &bot);
        rig.bridge.work_fence_launches();
        assert_eq!(rig.bridge.work.pending[&id].attachment, "att-aa-2");
        aa_sign_in(
            &mut rig,
            &bot,
            &id,
            SignInAction::Start,
            Some(SignInKind::Claudeai),
            None,
        )
        .unwrap();
        aa_set(
            &script,
            SignInState::Open {
                url: "https://claude.ai/oauth/authorize?state=s1".into(),
                domain: "claude.ai",
                code_required: true,
                user_code: None,
            },
        );
        aa_until(&mut rig, &bot, &id, |r| {
            aa_sign_in_state(r) == Some(ao::SignInState::Open)
        });
        aa_sign_in(
            &mut rig,
            &bot,
            &id,
            SignInAction::Code,
            None,
            Some("page-code"),
        )
        .unwrap();
        aa_codes(&script, 1);
        // Signed in with no channel of the service open (another principal's
        // is): held, `verifying`, its record still `signing_in`.
        aa_close(&mut rig, "att-aa-2");
        aa_open(&mut rig, "att-other", &other);
        aa_set(&script, SignInState::Exited { success: true });
        aa_until_held(&mut rig, &id);
        let report = aa_report(&mut rig, &bot, &id);
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Verifying));
        for _ in 0..3 {
            rig.bridge.work_fence_launches();
            rig.bridge.sign_in_pass();
        }
        assert!(rig.bridge.take_remote_launches().is_empty());
        let store = rig.bridge.work.store.as_ref().unwrap();
        let stored = store.launch(&id).unwrap().unwrap().report;
        assert_eq!(stored.check, AuthCheck::SigningIn);
        assert_eq!(aa_state(&rig, &id), LaunchState::Starting);
        // A channel of the service opens: handed on over it.
        aa_open(&mut rig, "att-aa-3", &bot);
        aa_until_through(&mut rig, &id);
        assert_eq!(rig.bridge.work.pending[&id].attachment, "att-aa-3");
        let launch = aa_take(&mut rig, &id);
        assert!(launch.after_sign_in);
        assert!(rig.bridge.work.pending[&id].permit.load(Ordering::SeqCst));
        // Handed on, it is an ordinary launch again (m1): its channel
        // closing before the spawn fences it.
        assert!(!rig.bridge.work.pending[&id].signing_in);
        aa_close(&mut rig, "att-aa-3");
        rig.bridge.work_fence_launches();
        assert!(!rig.bridge.work.pending[&id].permit.load(Ordering::SeqCst));

        // Another one, signed in while no channel opens until its expiry.
        let late = aa_launch(&mut rig, &bot, "codex", None, None);
        aa_signs_in(&mut rig, &late, Some("/fake/codex"));
        aa_close(&mut rig, "att-aa");
        aa_close(&mut rig, "att-aa-3");
        aa_set(&script, SignInState::Exited { success: true });
        aa_until_held(&mut rig, &late);
        rig.bridge.work.pending.get_mut(&late).unwrap().expires_at = 0;
        rig.bridge.sign_in_pass();
        assert_eq!(aa_state(&rig, &late), LaunchState::Failed);
        let report = aa_report(&mut rig, &bot, &late);
        assert_eq!(report.refusal, Some(Refusal::SignInExpired));
    });
}

/// Passes until `request_id` was let through by its sign-in and waits for a
/// channel of its principal to be handed on.
fn aa_until_held(rig: &mut LocalRig, request_id: &str) {
    let deadline = Instant::now() + WAIT;
    loop {
        rig.bridge.sign_in_pass();
        let held = rig.bridge.work.sign_ins.held.iter();
        if held.clone().any(|l| l.request_id == request_id) {
            return;
        }
        assert!(Instant::now() < deadline, "{request_id} not held");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Waits until the scripted terminals were given `n` codes.
fn aa_codes(script: &AaShared, n: usize) {
    let deadline = Instant::now() + WAIT;
    while script.lock().unwrap().codes.len() < n {
        assert!(
            Instant::now() < deadline,
            "the code never reached the terminal"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A native manager holding `control` follows
/// and drives any launch's sign-in: its report while it signs in (and once
/// its sign-in ended it), never one that isn't signing in.
#[test]
fn aa_a_manager_follows_any_sign_in() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let script = aa_scripted(&mut rig);
        let phone = aa_phone(&mut rig);
        let manager = Sender::Remote(Box::new(aa_native("other")));
        let signing = aa_launch(&mut rig, &phone, "claude", None, None);
        aa_signs_in(&mut rig, &signing, Some("/fake/claude"));
        let plain = aa_launch(&mut rig, &phone, "claude", Some(AuthMode::Env), None);
        let report_req = |rig: &LocalRig, id: &str| hw::Request::LaunchReport {
            v: 1,
            id: aa_id(),
            host: rig.bridge.work_host(),
            request_id: id.into(),
        };
        // Not a manager yet: forbidden, whatever the launch.
        for id in [&signing, &plain] {
            let req = report_req(&rig, id);
            assert_eq!(
                aa_ask(&mut rig, &manager, &req),
                Err(aa_refused("forbidden", None))
            );
        }
        rig.bridge
            .work
            .sign_ins
            .managers
            .insert("member:other".into());
        let report = aa_report(&mut rig, &manager, &signing);
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Choose));
        let req = report_req(&rig, &plain);
        assert_eq!(
            aa_ask(&mut rig, &manager, &req),
            Err(aa_refused("forbidden", None))
        );
        // It drives the sign-in, and cancels it.
        aa_sign_in(
            &mut rig,
            &manager,
            &signing,
            SignInAction::Start,
            Some(SignInKind::Claudeai),
            None,
        )
        .unwrap();
        assert_eq!(aa_starts(&script, 1).len(), 1);
        aa_sign_in(
            &mut rig,
            &manager,
            &signing,
            SignInAction::Cancel,
            None,
            None,
        )
        .unwrap();
        let report = aa_report(&mut rig, &manager, &signing);
        assert_eq!(report.refusal, Some(Refusal::SignInCanceled));
    });
}

/// The page's code never reaches the host's records: neither the work
/// database nor the session journal holds it, nor `runtime/` at all.
#[test]
fn aa_the_code_is_never_stored() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let script = aa_scripted(&mut rig);
        let phone = aa_phone(&mut rig);
        let id = aa_launch(&mut rig, &phone, "claude", None, None);
        aa_signs_in(&mut rig, &id, Some("/fake/claude"));
        aa_sign_in(
            &mut rig,
            &phone,
            &id,
            SignInAction::Start,
            Some(SignInKind::Claudeai),
            None,
        )
        .unwrap();
        aa_set(
            &script,
            SignInState::Open {
                url: "https://claude.ai/oauth/authorize?state=s1".into(),
                domain: "claude.ai",
                code_required: true,
                user_code: None,
            },
        );
        aa_until(&mut rig, &phone, &id, |r| {
            aa_sign_in_state(r) == Some(ao::SignInState::Open)
        });
        let code = "Zq7-unique-sign-in-code#state-Xk2";
        aa_sign_in(&mut rig, &phone, &id, SignInAction::Code, None, Some(code)).unwrap();
        aa_codes(&script, 1);
        aa_set(&script, SignInState::Exited { success: true });
        aa_until_through(&mut rig, &id);
        rig.bridge
            .launch_prepared(&id, Prepared::Checked(AuthCheck::SignedIn));
        let mut files = vec![rig.root.join("runtime")];
        let mut seen = 0;
        while let Some(path) = files.pop() {
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                files.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap_or_default();
            seen += 1;
            assert!(
                !bytes.windows(code.len()).any(|w| w == code.as_bytes())
                    && !bytes.windows(9).any(|w| w == b"Zq7-uniqu"),
                "{} holds the code",
                path.display()
            );
        }
        assert!(seen > 0);
        assert!(rig.root.join("runtime/host-work.sqlite").exists());
        assert!(rig.root.join("runtime/journal").is_dir());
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
        let phone = aa_phone(&mut rig);
        for profile in ["claude", "codex"] {
            let id = aa_launch(&mut rig, &phone, profile, None, None);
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
                    &phone,
                    &id,
                    SignInAction::Start,
                    Some(SignInKind::Claudeai),
                    None,
                )
                .unwrap();
            }
            let report = aa_until(&mut rig, &phone, &id, |r| {
                aa_sign_in_state(r) == Some(ao::SignInState::Open)
            });
            let sign_in = report.sign_in.unwrap();
            if profile == "claude" {
                assert_eq!(sign_in.domain.as_deref(), Some("claude.ai"));
                assert_eq!(sign_in.code, Some(ao::CodeEntry::Required));
                aa_sign_in(
                    &mut rig,
                    &phone,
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
            let report = aa_report(&mut rig, &phone, &id);
            assert_eq!(report.auth.check, AuthCheck::SignedIn);
        }
    });
}

/// A launch whose channel closed while its status check ran (its permit
/// taken by the attachment fence) is bound to its principal once it waits
/// on its sign-in: its permit comes back, and it waits (I1). A §H fence of
/// its principal while no channel of it is open fails it at once,
/// `sign_in_canceled`, "its sender's control changed".
#[test]
fn aa_a_launch_fenced_by_its_closing_channel_still_signs_in() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let _script = aa_scripted(&mut rig);
        let bot = aa_bot(&mut rig);
        let id = aa_launch(&mut rig, &bot, "claude", None, None);
        let launch = aa_take(&mut rig, &id);
        // Its status check runs; its channel closes meanwhile.
        aa_close(&mut rig, "att-aa");
        rig.bridge.work_fence_launches();
        assert!(!rig.bridge.work.pending[&id].permit.load(Ordering::SeqCst));
        assert!(rig.bridge.launch_prepared(
            &id,
            Prepared::SignIn(Box::new(SignInWait {
                launch,
                env: LaunchEnv(vec![("PATH".into(), "/usr/bin:/bin".into())]),
                bin: Some("/fake/claude".into()),
            })),
        ));
        assert!(rig.bridge.work.pending[&id].permit.load(Ordering::SeqCst));
        for _ in 0..3 {
            rig.bridge.work_fence_launches();
            rig.bridge.sign_in_pass();
        }
        let report = aa_report(&mut rig, &bot, &id);
        assert_eq!(aa_sign_in_state(&report), Some(ao::SignInState::Choose));
        // The service fenced through §H while away.
        let effects = rig.bridge.host.fence_principal("service:svc-rig", 0);
        rig.bridge.exec(
            effects,
            &mut Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            },
        );
        rig.bridge.sign_in_pass();
        assert_eq!(aa_state(&rig, &id), LaunchState::Failed);
        let store = rig.bridge.work.store.as_ref().unwrap();
        let record = store.launch(&id).unwrap().unwrap();
        assert_eq!(
            record.status.detail.as_deref(),
            Some(SIGN_IN_CONTROL_CHANGED)
        );
        assert_eq!(record.report.refusal, Some(Refusal::SignInCanceled));
    });
}

/// A service's control state only `busy` for now (unchecked) counts as no
/// channel: its launch keeps waiting on its sign-in, as a created
/// workspace's launch does (m7). Revoked (`forbidden`), it fails at once.
#[test]
fn aa_a_busy_service_keeps_waiting_and_a_revoked_one_fails() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let _script = aa_scripted(&mut rig);
        let bot = aa_bot(&mut rig);
        let id = aa_launch(&mut rig, &bot, "claude", None, None);
        aa_signs_in(&mut rig, &id, Some("/fake/claude"));
        rig.bridge
            .work
            .sign_ins
            .refused
            .insert("service:svc-rig".into(), "busy");
        for _ in 0..3 {
            rig.bridge.work_fence_launches();
            rig.bridge.sign_in_pass();
        }
        assert!(rig.bridge.work.pending[&id].permit.load(Ordering::SeqCst));
        assert_eq!(aa_state(&rig, &id), LaunchState::Starting);
        rig.bridge
            .work
            .sign_ins
            .refused
            .insert("service:svc-rig".into(), "forbidden");
        rig.bridge.work_fence_launches();
        rig.bridge.sign_in_pass();
        assert_eq!(aa_state(&rig, &id), LaunchState::Failed);
        let report = aa_report(&mut rig, &bot, &id);
        assert_eq!(report.refusal, Some(Refusal::SignInCanceled));
    });
}

/// Only the sign-in's driver (the principal whose launch started it) and a
/// native manager see its link and user code (R2-1); a co-waiter of
/// another principal sees `opening` while it is open or verifying, and the
/// terminal states as they come.
#[test]
fn aa_only_the_driver_and_managers_see_the_link_and_user_code() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let script = aa_scripted(&mut rig);
        let phone = aa_phone(&mut rig);
        let other = Sender::Remote(Box::new(aa_native("other")));
        aa_open(&mut rig, "att-other", &other);
        let manager = Sender::Remote(Box::new(aa_native("tablet")));
        rig.bridge
            .work
            .sign_ins
            .managers
            .insert("member:tablet".into());
        let first = aa_launch(&mut rig, &phone, "codex", None, None);
        aa_signs_in(&mut rig, &first, Some("/fake/codex"));
        let joined = aa_launch(&mut rig, &other, "codex", None, None);
        aa_signs_in(&mut rig, &joined, Some("/fake/codex"));
        aa_set(
            &script,
            SignInState::Open {
                url: "https://auth.openai.com/codex/device".into(),
                domain: "auth.openai.com",
                code_required: false,
                user_code: Some("ABCD-12345".into()),
            },
        );
        aa_until(&mut rig, &phone, &first, |r| {
            aa_sign_in_state(r) == Some(ao::SignInState::Open)
        });
        for (who, id) in [(&phone, &first), (&manager, &joined), (&manager, &first)] {
            let shown = aa_report(&mut rig, who, id).sign_in.unwrap();
            assert_eq!(shown.state, ao::SignInState::Open);
            assert_eq!(shown.user_code.as_deref(), Some("ABCD-12345"));
            assert!(shown.url.is_some());
        }
        let shown = aa_report(&mut rig, &other, &joined).sign_in.unwrap();
        assert_eq!(
            (shown.state, shown.url, shown.user_code),
            (ao::SignInState::Opening, None, None)
        );
        // Verifying: the same.
        aa_set(&script, SignInState::Verifying);
        aa_until(&mut rig, &phone, &first, |r| {
            aa_sign_in_state(r) == Some(ao::SignInState::Verifying)
        });
        let shown = aa_report(&mut rig, &other, &joined).sign_in.unwrap();
        assert_eq!(shown.state, ao::SignInState::Opening);
        // It ends badly: everyone sees the refusal.
        aa_set(&script, SignInState::Exited { success: false });
        aa_until(&mut rig, &phone, &first, |r| {
            r.auth.check == AuthCheck::Refused
        });
        let report = aa_report(&mut rig, &other, &joined);
        assert_eq!(
            (report.auth.check, report.refusal),
            (AuthCheck::Refused, Some(Refusal::SignInFailed))
        );
    });
}

/// The managed settings come from the bridge (R2-2: tests set them, never
/// the host's): a key there refuses an `oauth` launch before its spawn.
/// A relative credential location reaches the checks and the login as the
/// launch directory's (m2).
#[test]
fn aa_managed_settings_and_relative_locations_reach_the_checks() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        aa_configure(&mut rig);
        let phone = aa_phone(&mut rig);
        std::fs::write(rig.root.join("claude-auth"), "signed_in\n").unwrap();
        let env_file = rig.root.join("claude.env");
        let text = std::fs::read_to_string(&env_file).unwrap();
        aa_private(
            &env_file,
            &format!("{text}CLAUDE_CONFIG_DIR=.claude-agent\n"),
        );
        let prepare = |rig: &mut LocalRig| {
            let id = aa_launch(rig, &phone, "claude", None, None);
            let launch = aa_take(rig, &id);
            assert!(launch.managed == rig.bridge.work.sign_ins.managed);
            launch
                .prepare(
                    crate::runtime::adopt::SpawnWorkspace::of(&launch.workspace),
                    crate::runtime::agent_auth::STATUS_TIMEOUT,
                )
                .unwrap()
        };
        let ready = prepare(&mut rig);
        assert_eq!(ready.decision, Decision::Spawn(AuthCheck::SignedIn));
        let config_dir = ready
            .env
            .0
            .iter()
            .find(|(k, _)| k == "CLAUDE_CONFIG_DIR")
            .map(|(_, v)| PathBuf::from(v));
        assert_eq!(config_dir, Some(rig.root.join("proj/.claude-agent")));
        let managed = rig.root.join("managed-settings.json");
        std::fs::write(&managed, r#"{"apiKeyHelper": "/opt/key"}"#).unwrap();
        rig.bridge.work.sign_ins.managed = vec![managed];
        let ready = prepare(&mut rig);
        assert_eq!(ready.decision, Decision::Refuse(Refusal::SettingsKey));
    });
}
