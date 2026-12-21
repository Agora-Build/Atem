//! Sign-in modes and models: the profile rules, `env_file`'s formats, each mode's
//! environment, the settings check and the status check (temp shell
//! scripts and the fake CLIs as the provider binaries).
use super::*;
use crate::runtime::host_work::Config;
use std::collections::BTreeMap;
use std::fs::Permissions;

const SECRET: &str = "sk-secret-value";

/// A version 2 file with one profile `agent` of `provider`, `extra`
/// appended to it.
fn config(provider: &str, extra: &str) -> String {
    format!(
        "version = 2\n[workspaces]\nroots = [\"~\"]\n\n[[profiles]]\nid = \"agent\"\nrevision = \
         1\nlabel = \"Agent\"\nprovider = \"{provider}\"\nprincipals = [\"member:owner\"]\n{extra}\n"
    )
}

fn problem(provider: &str, extra: &str) -> Option<String> {
    let config: Config = toml::from_str(&config(provider, extra)).unwrap();
    config.validate().err().map(|e| e.to_string())
}

fn profile(provider: &str, extra: &str) -> Profile {
    let mut config: Config = toml::from_str(&config(provider, extra)).unwrap();
    config.validate().unwrap();
    config.profiles.remove(0)
}

fn private(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

/// A shell script `name` in `dir` running `body` (`write_executable`: never
/// held open for writing by this process, so no exec of it fails `ETXTBSY`).
fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    write_executable(&path, &format!("#!/bin/sh\n{body}\n"));
    path
}

/// A name no other script of this process has: each answer its own
/// executable, never one just run.
fn fresh_name(stem: &str) -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!("{stem}-{}", NEXT.fetch_add(1, Ordering::SeqCst))
}

/// `provider`'s status check of a fresh script running `body`, with `env`,
/// in `dir`: each answer its own executable, never one just run.
fn answer_of(provider: Provider, dir: &Path, body: &str, env: &LaunchEnv) -> Check {
    let bin = script(dir, &fresh_name(provider.as_str()), body);
    status(provider, &bin, env, dir, Duration::from_secs(10))
}

fn env(pairs: &[(&str, &str)]) -> LaunchEnv {
    LaunchEnv(
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    )
}

/// `pairs` over the base a launch's environment takes from the runtime's
/// (`Profile::env`), here the test's own, never its `HOME` or `XDG_*`: a
/// provider CLI the checks start with a bare environment is no launch's
/// (the Python fakes read `not_checked` so on the Intel macOS runner).
fn base_env(pairs: &[(&str, &str)]) -> LaunchEnv {
    let base = [
        "PATH", "USER", "LOGNAME", "SHELL", "LANG", "LC_ALL", "TERM", "TMPDIR",
    ];
    let mut out: Vec<(String, String)> = base
        .iter()
        .filter(|name| !pairs.iter().any(|(k, _)| k == *name))
        .filter_map(|name| Some((name.to_string(), std::env::var(name).ok()?)))
        .collect();
    out.extend(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    LaunchEnv(out)
}

/// The fakes' status checks: these tests are about the answers; the hang
/// test keeps the timeout. (The Intel macOS runner's `not_checked` after
/// the whole timeout, first [`STATUS_TIMEOUT`], then this, while the fake
/// answered right when asked again, wasn't a slow start: the check waited
/// for its pipes' end, which a child another test spawned held open,
/// `a_status_check_never_waits_for_a_pipe_held_outside_its_group`.)
const PATIENT: Duration = Duration::from_secs(90);

/// [`oauth_check`] with [`PATIENT`], and how long it took.
fn timed_check(provider: Provider, env: &LaunchEnv, place: CheckPlace<'_>) -> (Check, Duration) {
    let started = Instant::now();
    let check = oauth_check(provider, env, place, PATIENT);
    (check, started.elapsed())
}

/// What `bin` says to the status check's arguments, run as `run` runs it
/// (only `env`, in `cwd`): for an assertion's message, so a check that
/// reads `not_checked` on a runner shows why.
fn cli_says(provider: Provider, bin: &Path, env: &LaunchEnv, cwd: &Path) -> String {
    let args: &[&str] = match provider {
        Provider::Claude => &["auth", "status", "--json"],
        Provider::Codex => &["login", "status"],
    };
    match std::process::Command::new(bin)
        .args(args)
        .env_clear()
        .envs(env.0.iter().map(|(k, v)| (k, v)))
        .current_dir(cwd)
        .output()
    {
        Ok(out) => format!(
            "exit {:?}; stdout {:?}; stderr {:?}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(error) => format!("not started: {error}"),
    }
}

/// The settings check with no managed settings: the host's own aren't the
/// test's.
fn settings_key(env: &LaunchEnv, workspace: &Path, repo_config_loads: bool) -> bool {
    super::settings_key(env, workspace, repo_config_loads, &[])
}

/// Where a test's checks run: no managed settings (never the host's).
fn place<'a>(workspace: &'a Path, repo_config_loads: bool, private: &'a Path) -> CheckPlace<'a> {
    CheckPlace {
        workspace,
        repo_config_loads,
        private,
        managed: &[],
    }
}

/// Where tests run Atem's private directories (`private_dir`).
fn private_root(dir: &Path) -> PathBuf {
    dir.join("private")
}

fn names(env: &LaunchEnv) -> BTreeSet<&str> {
    env.0.iter().map(|(k, _)| k.as_str()).collect()
}

#[test]
fn auth_lists_one_to_four_distinct_modes() {
    for auth in [
        r#"["env"]"#,
        r#"["oauth", "env"]"#,
        r#"["none", "oauth", "env"]"#,
        r#"["credentials"]"#,
        r#"["credentials", "oauth", "env", "none"]"#,
    ] {
        assert_eq!(problem("claude", &format!("auth = {auth}")), None, "{auth}");
    }
    let count =
        "profile `agent`: auth must list 1 to 4 modes of `env`, `oauth`, `none` and `credentials`";
    let modes = "`env`, `oauth`, `none` and `credentials`";
    for (auth, error) in [
        ("[]", count.to_string()),
        (
            r#"["env", "oauth", "none", "credentials", "env"]"#,
            count.to_string(),
        ),
        (
            r#"["native"]"#,
            format!("profile `agent`: auth mode \"native\" is not one of {modes}"),
        ),
        (
            r#"["default"]"#,
            format!("profile `agent`: auth mode \"default\" is not one of {modes}"),
        ),
        (
            r#"["Credentials"]"#,
            format!("profile `agent`: auth mode \"Credentials\" is not one of {modes}"),
        ),
        (
            r#"["env", "env"]"#,
            "profile `agent`: auth lists `env` twice".into(),
        ),
    ] {
        assert_eq!(
            problem("claude", &format!("auth = {auth}")).as_deref(),
            Some(error.as_str()),
            "{auth}"
        );
    }
}

#[test]
fn model_names_follow_the_rule() {
    let longest = "m".repeat(128);
    for model in [
        "sonnet",
        "opus[1m]",
        "us.anthropic.claude-x:0/v@1",
        &longest,
    ] {
        assert_eq!(
            problem("claude", &format!("model = {model:?}")),
            None,
            "{model}"
        );
    }
    let too_long = "m".repeat(129);
    for model in ["", "son net", "opus\u{e9}", "a;b", "a\"b", &too_long] {
        let error = problem("claude", &format!("model = {model:?}")).unwrap();
        assert!(
            error.starts_with("profile `agent`: model ") && error.contains("a model name is 1-128"),
            "{error}"
        );
        let error = problem("claude", &format!("models = [{model:?}]")).unwrap();
        assert!(error.contains("a model name is 1-128"), "{error}");
    }
}

#[test]
fn models_list_one_to_32_distinct_names_holding_model() {
    let many = |n: usize| {
        (0..n)
            .map(|i| format!("\"m{i}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    assert_eq!(problem("claude", &format!("models = [{}]", many(32))), None);
    for models in ["[]".to_string(), format!("[{}]", many(33))] {
        assert_eq!(
            problem("claude", &format!("models = {models}")).as_deref(),
            Some("profile `agent`: models must list 1 to 32 model names")
        );
    }
    assert_eq!(
        problem("claude", r#"models = ["sonnet", "opus", "sonnet"]"#).as_deref(),
        Some("profile `agent`: models lists `sonnet` twice")
    );
    assert_eq!(
        problem(
            "claude",
            "model = \"haiku\"\nmodels = [\"sonnet\", \"opus\"]"
        )
        .as_deref(),
        Some("profile `agent`: model `haiku` is not in models")
    );
    assert_eq!(
        problem(
            "claude",
            "model = \"opus\"\nmodels = [\"sonnet\", \"opus\"]"
        ),
        None
    );
}

/// With `model` or `models` set, `args` doesn't choose a model: `--model`
/// and `--model=…`, and for Codex `-m` and `-m…`. Without them it may.
#[test]
fn args_may_not_choose_a_model_beside_model_or_models() {
    for (provider, args, flag) in [
        ("claude", r#"["--model", "opus"]"#, "--model"),
        ("claude", r#"["--verbose", "--model=opus"]"#, "--model"),
        ("codex", r#"["--model", "o3"]"#, "--model"),
        ("codex", r#"["-m", "o3"]"#, "-m"),
        ("codex", r#"["-mo3"]"#, "-m"),
    ] {
        for setting in ["model = \"sonnet\"", "models = [\"sonnet\"]"] {
            assert_eq!(
                problem(provider, &format!("args = {args}\n{setting}")),
                Some(format!(
                    "profile `agent`: args may not choose a model (`{flag}`) when `model` or \
                     `models` is set"
                )),
                "{provider} {args} {setting}"
            );
        }
        assert_eq!(problem(provider, &format!("args = {args}")), None);
    }
    // Claude Code's `-m` isn't its model flag.
    assert_eq!(
        problem("claude", "args = [\"-m\"]\nmodel = \"sonnet\""),
        None
    );
    assert_eq!(
        problem("claude", "args = [\"--models\"]\nmodel = \"sonnet\""),
        None
    );
}

#[test]
fn a_mode_resolves_from_what_the_profile_approves() {
    let plain = profile("claude", "");
    assert_eq!(plain.auth_modes(), [AuthMode::None]);
    assert_eq!(plain.auth_mode(None), Ok(AuthMode::None));
    assert_eq!(plain.auth_mode(Some(AuthMode::None)), Ok(AuthMode::None));
    for mode in [AuthMode::Env, AuthMode::Oauth] {
        assert_eq!(plain.auth_mode(Some(mode)), Err(Unapproved::Auth));
    }
    let both = profile("claude", r#"auth = ["oauth", "env"]"#);
    assert_eq!(both.auth_modes(), [AuthMode::Oauth, AuthMode::Env]);
    assert_eq!(both.auth_mode(None), Ok(AuthMode::Oauth));
    assert_eq!(both.auth_mode(Some(AuthMode::Env)), Ok(AuthMode::Env));
    assert_eq!(both.auth_mode(Some(AuthMode::None)), Err(Unapproved::Auth));
    assert_eq!(
        Unapproved::Auth.to_string(),
        "auth mode is not approved by the profile"
    );
    for mode in [
        AuthMode::None,
        AuthMode::Env,
        AuthMode::Oauth,
        AuthMode::Credentials,
    ] {
        assert_eq!(AuthMode::parse(mode.as_str()), Some(mode));
    }
    let keyed = profile("claude", r#"auth = ["credentials", "oauth"]"#);
    assert_eq!(keyed.auth_mode(None), Ok(AuthMode::Credentials));
    assert_eq!(
        both.auth_mode(Some(AuthMode::Credentials)),
        Err(Unapproved::Auth)
    );
}

/// `credentials` is for both agents (the key proxy speaks the agent's
/// provider's API); a Codex profile approving it whose own `args` would
/// take Codex past the proxy doesn't load, while the same `args` load in
/// the other modes (`-c` is how a user picks Codex's settings there).
#[test]
fn credentials_loads_for_claude_and_codex() {
    assert_eq!(problem("claude", r#"auth = ["credentials"]"#), None);
    assert_eq!(problem("codex", r#"auth = ["oauth", "credentials"]"#), None);
    let refused = problem(
        "codex",
        "auth = [\"oauth\", \"credentials\"]\nargs = [\"-c\", \"model=o3\"]",
    )
    .expect("a credentials profile passing -c doesn't load");
    assert!(
        refused.starts_with("profile `agent`: args may not pass `-c` with auth mode `credentials`"),
        "{refused}"
    );
    assert_eq!(
        problem("codex", "auth = [\"oauth\"]\nargs = [\"-c\", \"model=o3\"]"),
        None
    );
    assert_eq!(problem("codex", "args = [\"--profile\", \"oss\"]"), None);
    assert_eq!(
        problem(
            "codex",
            "auth = [\"credentials\"]\nargs = [\"--search\", \"-s\", \"workspace-write\"]"
        ),
        None
    );
}

/// What a Codex `credentials` launch refuses in its arguments: every form
/// of `-c`/`--config`, `-p`/`--profile`, `--oss`, `--local-provider`,
/// `--remote`, `--remote-auth-token-env`, `--enable` and `--disable`, and a
/// subcommand (a lowercase word where Codex reads one), never a value of
/// another option or Codex's other flags.
#[test]
fn codex_args_that_route_past_the_proxy_are_refused() {
    let args = |list: &[&str]| list.iter().map(|a| a.to_string()).collect::<Vec<_>>();
    for (list, what) in [
        (&["-c", "model=o3"][..], "`-c`"),
        (&["-cmodel=o3"], "`-c`"),
        (&["--config", "k=v"], "`--config`"),
        (&["--config=k=v"], "`--config`"),
        (&["-p", "oss"], "`-p`"),
        (&["-poss"], "`-p`"),
        (&["--profile", "oss"], "`--profile`"),
        (&["--profile=oss"], "`--profile`"),
        (&["--oss"], "`--oss`"),
        (&["--local-provider", "ollama"], "`--local-provider`"),
        (&["--local-provider=lmstudio"], "`--local-provider`"),
        (&["--remote", "ws://h"], "`--remote`"),
        (&["--remote=unix:///s"], "`--remote`"),
        (
            &["--remote-auth-token-env", "T"],
            "`--remote-auth-token-env`",
        ),
        (&["--enable", "memories"], "`--enable`"),
        (&["--disable=x"], "`--disable`"),
        (&["exec", "do it"], "the subcommand `exec`"),
        (&["--search", "login"], "the subcommand `login`"),
        (&["-m", "o3", "app-server"], "the subcommand `app-server`"),
        (&["resume", "--last"], "the subcommand `resume`"),
        (&["e"], "the subcommand `e`"),
        (&["--", "review"], "`--`"),
        (&["--search", "--", "Fix it"], "`--`"),
    ] {
        assert_eq!(
            codex_args_refused(&args(list)).as_deref(),
            Some(what),
            "{list:?}"
        );
    }
    for list in [
        &[][..],
        &["--search"],
        &["-m", "o3"],
        &["-mo3"],
        &["--model=o3"],
        &["-s", "workspace-write", "-a", "never"],
        &["-C", "exec"],
        &["--add-dir", "login", "--full-auto"],
        &["--configure"],
        &["-i", "shot.png"],
        &["Fix the bug in main.rs"],
        &["--no-daemon"],
    ] {
        assert_eq!(codex_args_refused(&args(list)), None, "{list:?}");
    }
}

/// A Codex `credentials` launch's environment: every variable that could
/// carry a key, a login or another endpoint out (each `OPENAI_*`,
/// `CODEX_API_KEY`), the rest kept; its check is `credentials`, or
/// `codex_args` when `CODEX_CLI_ARGS` pass `-c` (refused before the spawn).
#[test]
fn a_codex_credentials_launch_drops_keys_and_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let (p, runtime) = keyed(dir.path(), "codex", r#"["credentials"]"#);
    let var = |name: &str| runtime.get(name).cloned();
    let env = p.launch_env_with(AuthMode::Credentials, var).unwrap();
    assert_eq!(
        (env.mode, env.check),
        (AuthMode::Credentials, ModeCheck::Credentials)
    );
    for name in CODEX_KEY_NAMES {
        assert!(!names(&env.env).contains(name), "{name}");
    }
    for name in CLAUDE_KEY_NAMES.iter().chain(&["OTHER", "HOME"]) {
        assert!(names(&env.env).contains(name), "{name}");
    }
    for (name, strips) in [
        ("OPENAI_API_KEY", true),
        ("OPENAI_PROJECT", true),
        ("CODEX_API_KEY", true),
        ("CODEX_ACCESS_TOKEN", true),
        ("CODEX_OSS_BASE_URL", true),
        ("CODEX_OSS_PORT", true),
        ("CODEX_EXEC_SERVER_URL", true),
        ("CODEX_GUARDIAN_DECISIONS_API_KEY", true),
        ("CODEX_AGENT_IDENTITY_JWT", true),
        ("CODEX_HOME", false),
        ("CODEX_CLI_ARGS", false),
        ("CODEX_CLI_BIN", false),
        ("HOME", false),
    ] {
        assert_eq!(codex_credentials_strips(name), strips, "{name}");
    }
    // `CODEX_CLI_ARGS` passing `-c`: refused `codex_args` before the spawn.
    let file = dir.path().join("args.env");
    private(&file, "CODEX_CLI_ARGS=--search -c model_provider=corp\n");
    let args = profile(
        "codex",
        &format!(
            "auth = [\"credentials\", \"none\"]\nenv_names = [\"CODEX_CLI_ARGS\"]\nenv_file = {:?}",
            file.to_str().unwrap()
        ),
    );
    let env = args
        .launch_env_with(AuthMode::Credentials, |_| None)
        .unwrap();
    assert_eq!(env.check, ModeCheck::CodexArgs);
    let place = CheckPlace {
        workspace: dir.path(),
        repo_config_loads: true,
        private: dir.path(),
        managed: &[],
    };
    assert_eq!(
        decide(Provider::Codex, &env, place, false, Duration::from_secs(1)),
        Decision::Refuse(Refusal::CodexArgs)
    );
    // Only `credentials` refuses them.
    let none = args.launch_env_with(AuthMode::None, |_| None).unwrap();
    assert_eq!(none.check, ModeCheck::None);
}

/// Codex's admin configuration (`/etc/codex/requirements.toml`,
/// `managed_config.toml`) outranks `-c`: one forcing a model provider or a
/// base URL refuses a Codex `credentials` launch `settings_key`, and so
/// does one that is there but can't be judged (not TOML); one that forces
/// neither, a missing one and Claude Code's JSON settings don't. Claude
/// Code's check reads only its `.json` files.
#[test]
fn codex_s_admin_configuration_forcing_a_provider_refuses_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let managed = managed_settings_under(Some(dir.path()));
    assert!(managed.contains(&dir.path().join("etc/codex/requirements.toml")));
    assert!(managed.contains(&dir.path().join("etc/codex/managed_config.toml")));
    assert!(managed.contains(&dir.path().join("etc/claude-code/managed-settings.json")));
    std::fs::create_dir_all(dir.path().join("etc/codex")).unwrap();
    let requirements = dir.path().join("etc/codex/requirements.toml");
    let managed_config = dir.path().join("etc/codex/managed_config.toml");
    assert!(!codex_admin_forces_route(&managed), "no files");
    for (file, text, forces) in [
        (&requirements, "model_provider = \"corp\"", true),
        (
            &managed_config,
            "[model_providers.corp]\nbase_url = \"https://c\"",
            true,
        ),
        (
            &managed_config,
            "openai_base_url = \"https://corp.example\"",
            true,
        ),
        (&requirements, "allowed_model_providers = [\"corp\"]", true),
        (
            &managed_config,
            "[profiles.x]\nchatgpt_base_url = \"https://c\"",
            true,
        ),
        (&requirements, "[features]\nweb_search = true", false),
        (&managed_config, "approval_policy = \"never\"", false),
        // Present but not judged: counts as forcing (Codex may read it).
        (&requirements, "not = toml = at all", true),
    ] {
        let _ = std::fs::remove_file(&requirements);
        let _ = std::fs::remove_file(&managed_config);
        std::fs::write(file, text).unwrap();
        assert_eq!(codex_admin_forces_route(&managed), forces, "{text}");
    }
    // Claude Code's settings check reads none of Codex's files.
    std::fs::write(&requirements, "model_provider = \"corp\"").unwrap();
    assert!(!super::settings_key(
        &env(&[("HOME", "/nonexistent")]),
        dir.path(),
        false,
        &managed
    ));
    // A `credentials` launch of Codex there: `settings_key`.
    let (p, runtime) = keyed(dir.path(), "codex", r#"["credentials"]"#);
    let launch = p
        .launch_env_with(AuthMode::Credentials, |name| runtime.get(name).cloned())
        .unwrap();
    let place = CheckPlace {
        workspace: dir.path(),
        repo_config_loads: true,
        private: dir.path(),
        managed: &managed,
    };
    let timeout = Duration::from_secs(1);
    assert_eq!(
        decide(Provider::Codex, &launch, place, false, timeout),
        Decision::Refuse(Refusal::SettingsKey)
    );
    std::fs::write(&requirements, "[features]\nweb_search = true").unwrap();
    assert_eq!(
        decide(Provider::Codex, &launch, place, false, timeout),
        Decision::Spawn(AuthCheck::Key)
    );
}

/// A `credentials` launch's environment (e2e-encryption.md "Before the
/// spawn"): every Claude Code provider key name out, whatever the profile's
/// environment holds (the worker adds the proxy's two); its check runs the
/// settings check, then the credential is resolved by its caller; a
/// profile passing `--settings` doesn't load (every mode's rule).
#[test]
fn a_credentials_launch_drops_the_key_names_and_checks_settings() {
    let dir = tempfile::tempdir().unwrap();
    let (p, runtime) = keyed(dir.path(), "claude", r#"["credentials"]"#);
    let var = |name: &str| runtime.get(name).cloned();
    let full = p.env_with(var).unwrap();
    for name in CLAUDE_KEY_NAMES {
        assert!(names(&full).contains(name), "{name}");
    }
    let env = p.launch_env_with(AuthMode::Credentials, var).unwrap();
    assert_eq!(
        (env.mode, env.check),
        (AuthMode::Credentials, ModeCheck::Credentials)
    );
    for name in CLAUDE_KEY_NAMES {
        assert!(!names(&env.env).contains(name), "{name}");
    }
    for name in CODEX_KEY_NAMES.iter().chain(&["OTHER", "HOME"]) {
        assert!(names(&env.env).contains(name), "{name}");
    }
    let refused = problem(
        "claude",
        "auth = [\"credentials\"]\nargs = [\"--settings\", \"/etc/agent.json\"]",
    )
    .expect("a profile passing --settings doesn't load");
    assert!(
        refused.contains("profile `agent`: args may not pass `--settings`"),
        "{refused}"
    );
}

#[test]
fn a_model_resolves_from_what_the_profile_offers() {
    let plain = profile("claude", "");
    assert!(plain.models_offered().is_empty());
    assert_eq!(plain.launch_model(None), Ok(None));
    assert_eq!(plain.launch_model(Some("sonnet")), Err(Unapproved::Model));
    // `model` alone offers itself.
    let one = profile("claude", "model = \"sonnet\"");
    assert_eq!(one.models_offered(), ["sonnet"]);
    assert_eq!(one.launch_model(None), Ok(Some("sonnet".into())));
    assert_eq!(one.launch_model(Some("sonnet")), Ok(Some("sonnet".into())));
    assert_eq!(one.launch_model(Some("opus")), Err(Unapproved::Model));
    let list = profile(
        "claude",
        "model = \"sonnet\"\nmodels = [\"sonnet\", \"opus\"]",
    );
    assert_eq!(list.launch_model(Some("opus")), Ok(Some("opus".into())));
    assert_eq!(list.launch_model(Some("haiku")), Err(Unapproved::Model));
    let no_default = profile("codex", "models = [\"o3\", \"o4-mini\"]");
    assert_eq!(no_default.launch_model(None), Ok(None));
    assert_eq!(no_default.launch_model(Some("o3")), Ok(Some("o3".into())));
    assert_eq!(
        Unapproved::Model.to_string(),
        "model is not approved by the profile"
    );
}

#[test]
fn the_model_argument_follows_the_profile_args() {
    assert_eq!(
        model_args(Provider::Claude, "opus[1m]"),
        ["--model", "opus[1m]"]
    );
    assert_eq!(model_args(Provider::Codex, "o3"), ["-m", "o3"]);
    let claude = profile("claude", "args = [\"--verbose\"]\nmodel = \"sonnet\"");
    assert_eq!(
        claude.launch_args(Some("sonnet")),
        ["--verbose", "--model", "sonnet"]
    );
    assert_eq!(claude.launch_args(None), ["--verbose"]);
    let codex = profile("codex", "args = [\"--profile\", \"oss\"]");
    assert_eq!(
        codex.launch_args(Some("o3")),
        ["--profile", "oss", "-m", "o3"]
    );
}

/// `launch_in` launches with the profile's defaults: its `model`, and its
/// first mode, refusing an `env` launch with no key.
#[test]
fn launch_in_takes_the_profile_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let launch = |p: &Profile| {
        p.launch_in(
            dir.path(),
            crate::session::SessionId::new().to_string(),
            uuid::Uuid::new_v4().to_string(),
            true,
        )
    };
    let (request, _) = launch(&profile("claude", "model = \"sonnet\"")).unwrap();
    assert_eq!(request.args, ["--model", "sonnet"]);
    let (request, _) = launch(&profile("claude", "")).unwrap();
    assert!(request.args.is_empty());
    // No key name is approved, so the environment holds none.
    let error = launch(&profile("claude", r#"auth = ["env"]"#))
        .unwrap_err()
        .to_string();
    assert!(error.starts_with("no_key: "), "{error}");
    assert!(launch(&profile("codex", r#"auth = ["env"]"#)).is_ok());
}

/// A `.env` file is read as dotenv unless it begins with `{` (JSON, as
/// files from before dotenv hold), any other name as JSON; both private.
#[test]
fn env_file_format_follows_its_name_and_first_byte() {
    let dir = tempfile::tempdir().unwrap();
    let dotenv = dir.path().join("agent.env");
    private(&dotenv, "# provider\nKEY=\"from dotenv\"\n");
    let json = dir.path().join("agent.json");
    private(&json, r#"{"KEY": "from json"}"#);
    let with_file = |path: &Path| {
        profile(
            "claude",
            &format!(
                "env_names = [\"KEY\"]\nenv_file = {:?}",
                path.to_str().unwrap()
            ),
        )
    };
    let runtime = |name: &str| (name == "KEY").then(|| "from runtime".to_string());
    let got = with_file(&dotenv).env_with(runtime).unwrap();
    assert!(got.0.contains(&("KEY".into(), "from dotenv".into())));
    let got = with_file(&json).env_with(runtime).unwrap();
    assert!(got.0.contains(&("KEY".into(), "from json".into())));
    // JSON in a `.env` file, whitespace before it too, is read as JSON.
    for text in [r#"{"KEY": "from json"}"#, " \n\t{\"KEY\": \"from json\"}\n"] {
        private(&dotenv, text);
        let got = with_file(&dotenv).env_with(runtime).unwrap();
        assert!(
            got.0.contains(&("KEY".into(), "from json".into())),
            "{text:?}"
        );
    }
    // A JSON file must be JSON whatever its name.
    private(&dotenv, "{KEY=v\n");
    let error = format!("{:#}", with_file(&dotenv).env_with(runtime).unwrap_err());
    assert!(error.contains("JSON object"), "{error}");
    // Dotenv after a comment, never JSON.
    private(&dotenv, "# {\nKEY={not json}\n");
    let got = with_file(&dotenv).env_with(runtime).unwrap();
    assert!(got.0.contains(&("KEY".into(), "{not json}".into())));
    private(&dotenv, "KEY=v\n");
    std::fs::set_permissions(&dotenv, Permissions::from_mode(0o644)).unwrap();
    let error = format!("{:#}", with_file(&dotenv).env_with(runtime).unwrap_err());
    assert!(error.contains("mode 0600"), "{error}");
}

/// A test profile approving every provider key name and `OTHER`, its
/// `.env` file holding some, the runtime the rest.
fn keyed(dir: &Path, provider: &str, auth: &str) -> (Profile, BTreeMap<String, String>) {
    let names: Vec<&str> = CLAUDE_KEY_NAMES
        .iter()
        .chain(CODEX_KEY_NAMES)
        .copied()
        .chain(["OTHER"])
        .collect();
    let file = dir.join(format!("{provider}.env"));
    let in_file: Vec<String> = names
        .iter()
        .step_by(2)
        .map(|n| format!("{n}={SECRET}"))
        .collect();
    private(&file, &in_file.join("\n"));
    let runtime: BTreeMap<String, String> = names
        .iter()
        .skip(1)
        .step_by(2)
        .map(|n| (n.to_string(), SECRET.to_string()))
        .chain([("HOME".to_string(), "/home/agent".to_string())])
        .collect();
    let profile = profile(
        provider,
        &format!(
            "auth = {auth}\nenv_names = {names:?}\nenv_file = {:?}",
            file.to_str().unwrap()
        ),
    );
    (profile, runtime)
}

/// `oauth` removes every provider key name of the profile's provider,
/// whether from the env file or the runtime's environment; `none` is
/// exactly `env()`.
#[test]
fn oauth_removes_the_provider_key_names() {
    let dir = tempfile::tempdir().unwrap();
    for (provider, removed, kept) in [
        ("claude", CLAUDE_KEY_NAMES, CODEX_KEY_NAMES),
        ("codex", CODEX_KEY_NAMES, CLAUDE_KEY_NAMES),
    ] {
        let (profile, runtime) = keyed(dir.path(), provider, r#"["oauth", "none"]"#);
        let var = |name: &str| runtime.get(name).cloned();
        let full = profile.env_with(var).unwrap();
        for name in removed.iter().chain(kept).chain(&["OTHER", "HOME"]) {
            assert!(names(&full).contains(name), "{provider} {name}");
        }
        let oauth = profile.launch_env_with(AuthMode::Oauth, var).unwrap();
        assert_eq!(
            (oauth.mode, oauth.check),
            (AuthMode::Oauth, ModeCheck::SignIn)
        );
        for name in removed {
            assert!(!names(&oauth.env).contains(name), "{provider} {name}");
        }
        for name in kept.iter().chain(&["OTHER", "HOME"]) {
            assert!(names(&oauth.env).contains(name), "{provider} {name}");
        }
        let none = profile.launch_env_with(AuthMode::None, var).unwrap();
        assert_eq!(none.check, ModeCheck::None);
        assert_eq!(none.env.0, full.0);
    }
}

/// A Claude profile whose `args` pass Claude Code a settings file
/// (`--settings`, `--settings=…`) doesn't load, whatever its modes (none
/// listed included): Atem passes Claude Code its own settings file, which a
/// second would replace or be ignored beside. The error names the profile,
/// the field and why, and what to use instead. A Codex profile isn't
/// concerned, nor other arguments.
#[test]
fn a_claude_profile_passing_settings_doesnt_load() {
    for args in [r#"["--settings", "/s.json"]"#, r#"["--settings=/s.json"]"#] {
        for auth in ["", "auth = [\"none\"]", "auth = [\"oauth\", \"env\"]"] {
            let error = problem("claude", &format!("{auth}\nargs = {args}"))
                .unwrap_or_else(|| panic!("{args} {auth}: loads"));
            assert!(
                error.starts_with("profile `agent`: args may not pass `--settings`: "),
                "{error}"
            );
            assert!(error.contains(super::SETTINGS_ARGS_WHY), "{error}");
            assert!(error.contains(super::SETTINGS_ARGS_INSTEAD), "{error}");
        }
        assert_eq!(problem("codex", &format!("args = {args}")), None, "{args}");
    }
    for args in [r#"["--setting-sources", "user"]"#, r#"["--verbose"]"#, "[]"] {
        let p = profile("claude", &format!("auth = [\"oauth\"]\nargs = {args}"));
        let oauth = p.launch_env_with(AuthMode::Oauth, |_| None).unwrap();
        assert_eq!(oauth.check, ModeCheck::SignIn, "{args}");
    }
}

/// `env` for Claude Code needs an Anthropic key (a third-party platform's
/// variable is none); Codex isn't checked.
#[test]
fn env_mode_needs_an_anthropic_key_for_claude() {
    let names = CLAUDE_KEY_NAMES
        .iter()
        .chain(CODEX_KEY_NAMES)
        .map(|n| format!("{n:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    let claude = profile(
        "claude",
        &format!("auth = [\"env\"]\nenv_names = [{names}]"),
    );
    let check = |p: &Profile, set: &[(&str, &str)]| {
        let set: BTreeMap<String, String> = set
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let got = p
            .launch_env_with(AuthMode::Env, |n| set.get(n).cloned())
            .unwrap();
        // `env` keeps the environment as built.
        assert_eq!(got.env.0, p.env_with(|n| set.get(n).cloned()).unwrap().0);
        got.check
    };
    for key in CLAUDE_ENV_KEYS {
        assert_eq!(check(&claude, &[(key, SECRET)]), ModeCheck::Key, "{key}");
        assert_eq!(check(&claude, &[(key, "")]), ModeCheck::NoKey, "{key}");
    }
    for name in [
        "CLAUDE_CODE_USE_BEDROCK",
        "CLAUDE_CODE_USE_VERTEX",
        "CLAUDE_CODE_USE_FOUNDRY",
        "ANTHROPIC_BASE_URL",
        "OPENAI_API_KEY",
    ] {
        assert_eq!(check(&claude, &[(name, "1")]), ModeCheck::NoKey, "{name}");
    }
    assert_eq!(check(&claude, &[]), ModeCheck::NoKey);
    let codex = profile("codex", &format!("auth = [\"env\"]\nenv_names = [{names}]"));
    assert_eq!(check(&codex, &[]), ModeCheck::NotChecked);
    assert_eq!(
        check(&codex, &[("OPENAI_API_KEY", SECRET)]),
        ModeCheck::NotChecked
    );
}

/// A home with `.claude/settings.json` holding `settings`, and a workspace.
fn settings_home(settings: Option<&str>) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    if let Some(settings) = settings {
        std::fs::write(home.join(".claude/settings.json"), settings).unwrap();
    }
    let workspace = dir.path().join("ws");
    std::fs::create_dir_all(workspace.join(".claude")).unwrap();
    (dir, home, workspace)
}

#[test]
fn user_settings_that_set_a_key_are_found() {
    for (settings, found) in [
        (r#"{"env": {"ANTHROPIC_API_KEY": "x"}}"#, true),
        (r#"{"env": {"CLAUDE_CODE_USE_BEDROCK": "1"}}"#, true),
        (
            r#"{"env": {"ANTHROPIC_BASE_URL": "https://example.com"}}"#,
            true,
        ),
        (r#"{"apiKeyHelper": "/usr/local/bin/key"}"#, true),
        (r#"{"apiKeyHelper": null}"#, false),
        (
            r#"{"env": {"DISABLE_TELEMETRY": "1"}, "model": "opus"}"#,
            false,
        ),
        (r#"{"env": ["ANTHROPIC_API_KEY"]}"#, false),
        (r#"["apiKeyHelper"]"#, false),
        (r#"{"apiKeyHelper": "#, false),
        ("", false),
    ] {
        let (_dir, home, workspace) = settings_home(Some(settings));
        let env = env(&[("HOME", home.to_str().unwrap())]);
        assert_eq!(settings_key(&env, &workspace, false), found, "{settings}");
    }
    for name in CLAUDE_KEY_NAMES {
        let (_dir, home, workspace) =
            settings_home(Some(&format!(r#"{{"env": {{"{name}": ""}}}}"#)));
        let env = env(&[("HOME", home.to_str().unwrap())]);
        assert!(settings_key(&env, &workspace, false), "{name}");
    }
}

/// The workspace's settings count only when its configuration loads.
#[test]
fn workspace_settings_count_when_repo_config_loads() {
    for file in ["settings.json", "settings.local.json"] {
        let (_dir, home, workspace) = settings_home(None);
        std::fs::write(
            workspace.join(".claude").join(file),
            r#"{"apiKeyHelper": "k"}"#,
        )
        .unwrap();
        let env = env(&[("HOME", home.to_str().unwrap())]);
        assert!(!settings_key(&env, &workspace, false), "{file}");
        assert!(settings_key(&env, &workspace, true), "{file}");
    }
}

/// `CLAUDE_CONFIG_DIR` in the agent's environment replaces `~/.claude`.
#[test]
fn claude_config_dir_replaces_the_home_settings() {
    let (dir, home, workspace) = settings_home(Some(r#"{"apiKeyHelper": "k"}"#));
    let config = dir.path().join("claude-config");
    std::fs::create_dir_all(&config).unwrap();
    let with_config = env(&[
        ("HOME", home.to_str().unwrap()),
        ("CLAUDE_CONFIG_DIR", config.to_str().unwrap()),
    ]);
    assert!(!settings_key(&with_config, &workspace, false));
    std::fs::write(
        config.join("settings.json"),
        r#"{"env": {"ANTHROPIC_AUTH_TOKEN": "t"}}"#,
    )
    .unwrap();
    assert!(settings_key(&with_config, &workspace, false));
    // An empty one is unset.
    let empty = env(&[("HOME", home.to_str().unwrap()), ("CLAUDE_CONFIG_DIR", "")]);
    assert!(settings_key(&empty, &workspace, false));
}

#[test]
fn oversized_and_unreadable_settings_are_skipped() {
    let padding = " ".repeat(1024 * 1024);
    let (_dir, home, workspace) =
        settings_home(Some(&format!(r#"{{"apiKeyHelper": "k"}}{padding}"#)));
    let env = env(&[("HOME", home.to_str().unwrap())]);
    assert!(!settings_key(&env, &workspace, false));
    let head = r#"{"apiKeyHelper": "k"}"#;
    let fits = format!("{head}{}", " ".repeat(1024 * 1024 - head.len()));
    std::fs::write(home.join(".claude/settings.json"), &fits).unwrap();
    assert!(settings_key(&env, &workspace, false));
    std::fs::set_permissions(
        home.join(".claude/settings.json"),
        Permissions::from_mode(0o000),
    )
    .unwrap();
    // Root reads it anyway.
    if unsafe { libc::geteuid() } != 0 {
        assert!(!settings_key(&env, &workspace, false));
    }
    std::fs::remove_file(home.join(".claude/settings.json")).unwrap();
    std::fs::create_dir(home.join(".claude/settings.json")).unwrap();
    assert!(!settings_key(&env, &workspace, false));
}

/// Claude Code's managed settings count whatever the setting sources: a
/// key or helper there refuses an `oauth` launch too.
#[test]
fn managed_settings_that_set_a_key_are_found() {
    let (dir, home, workspace) = settings_home(None);
    let managed = dir.path().join("managed-settings.json");
    let missing = dir.path().join("missing.json");
    let env = env(&[("HOME", home.to_str().unwrap())]);
    let paths = [missing.clone(), managed.clone()];
    let found = |loads: bool| super::settings_key(&env, &workspace, loads, &paths);
    assert!(!found(false));
    for settings in [
        r#"{"apiKeyHelper": "/opt/key"}"#,
        r#"{"env": {"ANTHROPIC_API_KEY": "x"}}"#,
    ] {
        std::fs::write(&managed, settings).unwrap();
        assert!(found(false) && found(true), "{settings}");
    }
    std::fs::write(&managed, r#"{"permissions": {}}"#).unwrap();
    assert!(!found(false));
    assert_eq!(
        MANAGED_SETTINGS,
        [
            "/etc/claude-code/managed-settings.json",
            "/Library/Application Support/ClaudeCode/managed-settings.json",
        ]
    );
}

/// A settings file that is a FIFO (or any file not regular) is skipped at
/// once: nothing opened blocks a launch's preparation.
#[test]
fn a_fifo_in_place_of_settings_never_blocks() {
    let (_dir, home, workspace) = settings_home(None);
    let fifo = home.join(".claude/settings.json");
    let path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    // SAFETY: a valid path for the call.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let env = env(&[("HOME", home.to_str().unwrap())]);
    let started = Instant::now();
    assert!(!settings_key(&env, &workspace, false));
    assert!(read_bounded(&fifo, 1024).is_none());
    assert!(started.elapsed() < Duration::from_secs(5));
}

const SIGNED_IN: &str =
    r#"{"loggedIn": true, "authMethod": "claude.ai", "apiProvider": "firstParty"}"#;

fn claude_answer(dir: &Path, json: &str, code: i32) -> Check {
    answer_of(
        Provider::Claude,
        dir,
        &format!("printf '%s\\n' '{json}'\nexit {code}"),
        &env(&[]),
    )
}

#[test]
fn claude_status_is_read_from_its_json() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    assert_eq!(claude_answer(d, SIGNED_IN, 0), Check::SignedIn);
    assert_eq!(
        claude_answer(d, r#"{"loggedIn": true, "authMethod": "oauth_token"}"#, 0),
        Check::SignedIn
    );
    // Signed out at any exit.
    for code in [0, 1] {
        assert_eq!(
            claude_answer(
                d,
                r#"{"loggedIn": false, "authMethod": "none", "apiProvider": "firstParty"}"#,
                code
            ),
            Check::SignedOut
        );
    }
    for json in [
        r#"{"loggedIn": true, "authMethod": "api_key", "apiKeySource": "ANTHROPIC_API_KEY"}"#,
        r#"{"loggedIn": true, "authMethod": "api_key_helper", "apiKeySource": "apiKeyHelper"}"#,
        r#"{"loggedIn": true, "authMethod": "third_party", "apiProvider": "bedrock"}"#,
        r#"{"loggedIn": true, "authMethod": "third_party", "apiKeySource": "/login managed key"}"#,
    ] {
        assert_eq!(claude_answer(d, json, 0), Check::SettingsKey, "{json}");
    }
    // Any other key source is the CLI's own sign-in: a Console login's
    // managed key, or a source Atem doesn't know.
    for json in [
        r#"{"loggedIn": true, "apiKeySource": null}"#,
        r#"{"loggedIn": true, "authMethod": "console", "apiKeySource": "/login managed key"}"#,
        r#"{"loggedIn": true, "authMethod": "claude.ai", "apiKeySource": "none"}"#,
        r#"{"loggedIn": true, "apiKeySource": "anthropic_api_key"}"#,
        r#"{"loggedIn": true, "apiKeySource": 1}"#,
    ] {
        assert_eq!(claude_answer(d, json, 0), Check::SignedIn, "{json}");
    }
    for (json, code) in [
        (SIGNED_IN, 1),
        (SIGNED_IN, 2),
        (r#"{"authMethod": "claude.ai"}"#, 0),
        (r#"{"loggedIn": "yes"}"#, 0),
        (r#"["loggedIn"]"#, 0),
        ("Logged in", 0),
        ("", 0),
    ] {
        assert_eq!(
            claude_answer(d, json, code),
            Check::NotChecked,
            "{json} {code}"
        );
    }
}

#[test]
fn codex_status_is_read_from_its_exit_and_first_line() {
    let dir = tempfile::tempdir().unwrap();
    let answer = |body: &str| answer_of(Provider::Codex, dir.path(), body, &env(&[]));
    assert_eq!(
        answer("echo 'Logged in using ChatGPT' >&2"),
        Check::SignedIn
    );
    // A key the host set up, not a sign-in.
    assert_eq!(
        answer("echo 'Logged in using an API key - sk-proj-***ABCDE' >&2"),
        Check::SettingsKey
    );
    assert_eq!(answer("echo 'Not logged in' >&2\nexit 1"), Check::SignedOut);
    assert_eq!(answer("echo 'Not logged in'\nexit 1"), Check::SignedOut);
    for body in [
        "echo 'Not logged in' >&2\nexit 2",
        "exit 0",
        "echo 'Logged in using something else' >&2",
        "echo 'Logged in using ChatGPT (team)' >&2",
        "echo 'Logged in using ChatGPT' >&2\nexit 1",
        "echo 'Logged in using an API key' >&2\nexit 2",
        "echo 'Error checking login status: denied' >&2\nexit 1",
        "printf 'warning\\nNot logged in\\n' >&2\nexit 1",
        "exit 1",
        "kill -9 $$",
    ] {
        assert_eq!(answer(body), Check::NotChecked, "{body}");
    }
}

/// The child gets exactly the given environment (nothing of this
/// process's), runs in the given directory, and reads no stdin.
#[test]
fn status_runs_with_exactly_the_given_environment() {
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("ws");
    std::fs::create_dir(&workspace).unwrap();
    let workspace = workspace.canonicalize().unwrap();
    let exported = dir.path().join("exported");
    let pwd = dir.path().join("pwd");
    let bin = script(
        dir.path(),
        "claude",
        &format!(
            "export -p > \"$EXPORTED\"\npwd -P > \"$PWD_FILE\"\nif read line; then exit 3; fi\n\
             printf '%s' '{SIGNED_IN}'"
        ),
    );
    let given = env(&[
        ("EXPORTED", exported.to_str().unwrap()),
        ("PWD_FILE", pwd.to_str().unwrap()),
        ("GIVEN", "yes"),
    ]);
    assert_eq!(
        status(
            Provider::Claude,
            &bin,
            &given,
            &workspace,
            Duration::from_secs(10)
        ),
        Check::SignedIn
    );
    let seen: BTreeSet<String> = std::fs::read_to_string(&exported)
        .unwrap()
        .lines()
        .filter_map(|l| l.strip_prefix("export ").or(l.strip_prefix("declare -x ")))
        .map(|rest| rest.split('=').next().unwrap().to_string())
        .collect();
    assert!(seen.contains("GIVEN"), "{seen:?}");
    // What the shell sets itself.
    let shell = ["PWD", "OLDPWD", "SHLVL", "_", "PATH"];
    let ours: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .filter(|k| !shell.contains(&k.as_str()) && !names(&given).contains(k.as_str()))
        .collect();
    assert!(!ours.is_empty());
    for name in ours {
        assert!(!seen.contains(&name), "{name} leaked into the status check");
    }
    assert_eq!(
        std::fs::read_to_string(&pwd).unwrap().trim(),
        workspace.to_str().unwrap()
    );
}

/// A status command that doesn't finish is killed with what it started,
/// within the timeout: not checked.
#[test]
fn a_status_check_that_hangs_is_not_checked() {
    let dir = tempfile::tempdir().unwrap();
    let path = env(&[("PATH", "/usr/bin:/bin")]);
    let bin = script(dir.path(), "claude", "sleep 30");
    let started = Instant::now();
    assert_eq!(
        status(
            Provider::Claude,
            &bin,
            &path,
            dir.path(),
            Duration::from_millis(300)
        ),
        Check::NotChecked
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    // It answered, but left a child holding its output open. A fresh
    // script's first exec can take a while on a busy macOS host.
    let pid_file = dir.path().join("pid");
    let bin = script(
        dir.path(),
        "codex",
        &format!(
            "sleep 30 &\necho $! > {:?}\nexit 0",
            pid_file.to_str().unwrap()
        ),
    );
    let started = Instant::now();
    assert_eq!(
        status(
            Provider::Codex,
            &bin,
            &path,
            dir.path(),
            Duration::from_secs(3)
        ),
        Check::NotChecked
    );
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "{:?}",
        started.elapsed()
    );
    let pid: libc::pid_t = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let gone = (0..200).any(|_| {
        let gone = unsafe { libc::kill(pid, 0) } != 0;
        if !gone {
            std::thread::sleep(Duration::from_millis(10));
        }
        gone
    });
    assert!(gone, "the status check's child {pid} outlived it");
}

/// The CI flake behind `the_fake_clis_answer_the_status_check` (Intel
/// macOS, `not_checked` after the whole timeout): a process outside the
/// status command's group that holds its output pipes open (there, a child
/// another test's thread spawned while the pipes were being made, which
/// inherited them before close-on-exec was set; here, a child of the
/// command that left its group) is never waited for: once the command
/// exited and nothing of its group is left, its answer is read from what
/// the pipes hold, at once.
#[test]
fn a_status_check_never_waits_for_a_pipe_held_outside_its_group() {
    crate::test_profile::python_ready();
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("pid");
    // `setsid` with no utility of its own on macOS: Python's.
    let holder = "import os, time; os.setsid(); time.sleep(30)";
    let bin = script(
        dir.path(),
        "claude",
        &format!(
            "python3 -c '{holder}' &\necho $! > {:?}\nprintf '%s' '{SIGNED_IN}'",
            pid_file.to_str().unwrap()
        ),
    );
    let started = Instant::now();
    let check = status(
        Provider::Claude,
        &bin,
        &base_env(&[]),
        dir.path(),
        Duration::from_secs(20),
    );
    let took = started.elapsed();
    let pid: libc::pid_t = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // Still holding the pipes: no end ever came.
    let alive = unsafe { libc::kill(pid, 0) } == 0;
    unsafe { libc::kill(pid, libc::SIGKILL) };
    assert_eq!(check, Check::SignedIn, "after {took:?}");
    assert!(took < Duration::from_secs(10), "{took:?}");
    assert!(alive, "the holder outlived the check, as a stranger does");
}

#[test]
fn status_output_is_capped() {
    let dir = tempfile::tempdir().unwrap();
    // 160 KB, then the answer: past the cap, so not read.
    let bin = script(
        dir.path(),
        "claude",
        &format!(
            "i=0\nwhile [ $i -lt 20000 ]; do printf '        '; i=$((i+1)); done\nprintf '%s' \
             '{SIGNED_IN}'"
        ),
    );
    assert_eq!(
        status(
            Provider::Claude,
            &bin,
            &env(&[]),
            dir.path(),
            Duration::from_secs(20)
        ),
        Check::NotChecked
    );
    let missing = dir.path().join("missing");
    assert_eq!(
        status(
            Provider::Claude,
            &missing,
            &env(&[]),
            dir.path(),
            Duration::from_secs(1)
        ),
        Check::NotChecked
    );
}

#[test]
fn the_binary_comes_from_the_agent_environment() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    std::fs::write(a.join("claude"), "not executable").unwrap();
    let claude = script(&b, "claude", "exit 0");
    let codex = script(&b, "codex", "exit 0");
    let path = format!("{}::{}", a.display(), b.display());
    assert_eq!(
        bin(Provider::Claude, &env(&[("PATH", &path)])),
        Some(claude)
    );
    assert_eq!(bin(Provider::Codex, &env(&[("PATH", &path)])), Some(codex));
    assert_eq!(
        bin(Provider::Claude, &env(&[("PATH", a.to_str().unwrap())])),
        None
    );
    assert_eq!(bin(Provider::Claude, &env(&[])), None);
    let custom = env(&[
        ("PATH", &path),
        ("CLAUDE_CLI_BIN", "/opt/agent/claude-wrapper"),
        ("CODEX_CLI_BIN", "my-codex"),
    ]);
    assert_eq!(
        bin(Provider::Claude, &custom),
        Some(PathBuf::from("/opt/agent/claude-wrapper"))
    );
    // A bare name is looked up on PATH too.
    assert_eq!(bin(Provider::Codex, &custom), None);
    script(&b, "my-codex", "exit 0");
    assert_eq!(bin(Provider::Codex, &custom), Some(b.join("my-codex")));
}

/// A settings key refuses before the status check runs (Claude Code);
/// Codex has no settings check; no binary is not checked.
#[test]
fn oauth_check_runs_the_settings_check_first() {
    let (dir, home, workspace) = settings_home(Some(r#"{"apiKeyHelper": "k"}"#));
    let ran = dir.path().join("ran");
    let claude = script(
        dir.path(),
        "claude",
        &format!(": > {:?}\nprintf '%s' '{SIGNED_IN}'", ran.to_str().unwrap()),
    );
    let codex = script(dir.path(), "codex", "echo 'Logged in using ChatGPT' >&2");
    let agent = env(&[
        ("HOME", home.to_str().unwrap()),
        ("CLAUDE_CLI_BIN", claude.to_str().unwrap()),
        ("CODEX_CLI_BIN", codex.to_str().unwrap()),
    ]);
    let private = private_root(dir.path());
    let check = |provider| {
        oauth_check(
            provider,
            &agent,
            place(&workspace, true, &private),
            Duration::from_secs(10),
        )
    };
    assert_eq!(check(Provider::Claude), Check::SettingsKey);
    assert!(!ran.exists());
    assert_eq!(check(Provider::Codex), Check::SignedIn);
    std::fs::remove_file(home.join(".claude/settings.json")).unwrap();
    assert_eq!(check(Provider::Claude), Check::SignedIn);
    assert!(ran.exists());
    let nothing = env(&[("HOME", home.to_str().unwrap()), ("PATH", "/nonexistent")]);
    assert_eq!(
        oauth_check(
            Provider::Claude,
            &nothing,
            place(&workspace, true, &private),
            Duration::from_secs(1)
        ),
        Check::NotChecked
    );
}

/// The fake CLIs the tests launch answer the status check as the real ones
/// do, by `FAKE_AUTH_STATUS`.
#[test]
fn the_fake_clis_answer_the_status_check() {
    crate::test_profile::python_ready();
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let (dir, home, workspace) = settings_home(None);
    let private = private_root(dir.path());
    let fakes = [
        (Provider::Claude, "CLAUDE_CLI_BIN", "chat/fake-claude.sh"),
        (
            Provider::Claude,
            "CLAUDE_CLI_BIN",
            "approvals/fake-agent.py",
        ),
        (Provider::Codex, "CODEX_CLI_BIN", "chat/fake-codex.py"),
        (Provider::Codex, "CODEX_CLI_BIN", "approvals/fake-agent.py"),
    ];
    for (provider, var, fake) in fakes {
        let fake = fixtures.join(fake);
        for (state, want) in [
            ("signed_in", Check::SignedIn),
            ("signed_out", Check::SignedOut),
            ("key", Check::SettingsKey),
            ("third_party", Check::SettingsKey),
        ] {
            let agent = base_env(&[
                ("HOME", home.to_str().unwrap()),
                (var, fake.to_str().unwrap()),
                ("FAKE_AUTH_STATUS", state),
            ]);
            let (got, took) = timed_check(provider, &agent, place(&workspace, true, &private));
            assert_eq!(
                got,
                want,
                "{} {state} after {took:?}: {}",
                fake.display(),
                cli_says(provider, &fake, &agent, &workspace)
            );
        }
    }
    let hang = env(&[
        ("PATH", "/usr/bin:/bin"),
        (
            "CLAUDE_CLI_BIN",
            fixtures.join("chat/fake-claude.sh").to_str().unwrap(),
        ),
        ("FAKE_AUTH_STATUS", "hang"),
    ]);
    let started = Instant::now();
    assert_eq!(
        oauth_check(
            Provider::Claude,
            &hang,
            place(&workspace, false, &private),
            Duration::from_millis(500)
        ),
        Check::NotChecked
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// The status check runs in the workspace only while its configuration
/// loads (a project's settings could run a key helper); otherwise in a
/// fresh private directory under Atem's root (0700, removed after).
#[test]
fn the_status_check_runs_in_the_workspace_only_when_its_configuration_loads() {
    let (dir, home, workspace) = settings_home(None);
    let workspace = workspace.canonicalize().unwrap();
    let pwd = dir.path().join("pwd");
    let claude = script(
        dir.path(),
        "claude",
        &format!(
            "pwd -P > {:?}\nprintf '%s' '{SIGNED_IN}'",
            pwd.to_str().unwrap()
        ),
    );
    let agent = env(&[
        ("HOME", home.to_str().unwrap()),
        ("CLAUDE_CLI_BIN", claude.to_str().unwrap()),
    ]);
    let private = private_root(dir.path());
    let ran_in = |loads: bool| {
        let check = oauth_check(
            Provider::Claude,
            &agent,
            place(&workspace, loads, &private),
            Duration::from_secs(10),
        );
        assert_eq!(check, Check::SignedIn);
        PathBuf::from(std::fs::read_to_string(&pwd).unwrap().trim_end())
    };
    assert_eq!(ran_in(true), workspace);
    assert!(
        !private.exists(),
        "nothing made for the workspace's own check"
    );
    let elsewhere = ran_in(false);
    let root = private.canonicalize().unwrap();
    assert_eq!(elsewhere.parent(), Some(root.as_path()));
    assert!(!elsewhere.exists(), "removed after the check");
    let mode = std::fs::metadata(&private).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    // A root that isn't private is no place for it: not checked.
    std::fs::set_permissions(&private, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        oauth_check(
            Provider::Claude,
            &agent,
            place(&workspace, false, &private),
            Duration::from_secs(10)
        ),
        Check::NotChecked
    );
    assert!(private_dir(&private).is_err());
}

/// Each mode's check carried out (§2): `none` and Codex `env` launch
/// unchecked, Claude `env` launches with a key and is refused without;
/// `oauth` launches signed in, refuses a settings key, signs in when signed
/// out and launches unchecked when the status is unknown; after a sign-in
/// only `signed_in` launches.
#[test]
fn decide_carries_out_each_modes_check() {
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let (dir, home, workspace) = settings_home(None);
    let private = private_root(dir.path());
    let place = place(&workspace, true, &private);
    let fake = fixtures.join("chat/fake-claude.sh");
    let mode_env = |mode: AuthMode, check: ModeCheck, pairs: &[(&str, &str)]| ModeEnv {
        mode,
        env: env(pairs),
        check,
    };
    let quick = Duration::from_millis(500);
    for (check, want) in [
        (ModeCheck::None, Decision::Spawn(AuthCheck::NotChecked)),
        (
            ModeCheck::NotChecked,
            Decision::Spawn(AuthCheck::NotChecked),
        ),
        (ModeCheck::Key, Decision::Spawn(AuthCheck::Key)),
        (ModeCheck::NoKey, Decision::Refuse(Refusal::NoKey)),
        (
            ModeCheck::SettingsArg,
            Decision::Refuse(Refusal::SettingsArgs),
        ),
    ] {
        let env = mode_env(AuthMode::Env, check, &[]);
        for after in [false, true] {
            assert_eq!(
                decide(Provider::Claude, &env, place, after, quick),
                want,
                "{check:?}"
            );
        }
    }
    for (state, want, after_sign_in) in [
        (
            "signed_in",
            Decision::Spawn(AuthCheck::SignedIn),
            Decision::Spawn(AuthCheck::SignedIn),
        ),
        (
            "signed_out",
            Decision::SignIn,
            Decision::Refuse(Refusal::SignInFailed),
        ),
        (
            "key",
            Decision::Refuse(Refusal::SettingsKey),
            Decision::Refuse(Refusal::SignInFailed),
        ),
        (
            "hang",
            Decision::Spawn(AuthCheck::NotChecked),
            Decision::Refuse(Refusal::SignInFailed),
        ),
    ] {
        let env = mode_env(
            AuthMode::Oauth,
            ModeCheck::SignIn,
            &[
                ("HOME", home.to_str().unwrap()),
                ("CLAUDE_CLI_BIN", fake.to_str().unwrap()),
                ("FAKE_AUTH_STATUS", state),
            ],
        );
        // Only the hang waits out its (short) timeout; a loaded runner may
        // take a while to answer.
        let timeout = if state == "hang" {
            quick
        } else {
            STATUS_TIMEOUT
        };
        assert_eq!(
            decide(Provider::Claude, &env, place, false, timeout),
            want,
            "{state}"
        );
        assert_eq!(
            decide(Provider::Claude, &env, place, true, timeout),
            after_sign_in,
            "{state} after a sign-in"
        );
    }
}

/// `credentials` (§2): the settings check as `oauth`'s, no status check
/// (the credential is resolved by the launch next): `key`, or
/// `settings_key` for a settings file that sets a key or a base URL (which
/// would take the agent past its proxy); after a sign-in the same.
#[test]
fn decide_checks_a_credentials_launchs_settings() {
    for (settings, want) in [
        (None, Decision::Spawn(AuthCheck::Key)),
        (
            Some(r#"{"env": {"ANTHROPIC_BASE_URL": "https://elsewhere.example"}}"#),
            Decision::Refuse(Refusal::SettingsKey),
        ),
        (
            Some(r#"{"apiKeyHelper": "/opt/key"}"#),
            Decision::Refuse(Refusal::SettingsKey),
        ),
    ] {
        let (dir, home, workspace) = settings_home(settings);
        let private = private_root(dir.path());
        let env = ModeEnv {
            mode: AuthMode::Credentials,
            env: env(&[("HOME", home.to_str().unwrap())]),
            check: ModeCheck::Credentials,
        };
        for after in [false, true] {
            assert_eq!(
                decide(
                    Provider::Claude,
                    &env,
                    place(&workspace, true, &private),
                    after,
                    Duration::from_millis(500),
                ),
                want,
                "{settings:?}"
            );
        }
    }
}

/// The fake CLIs sign in as `runtime::sign_in` expects of the real ones
/// (designs/agent-auth.md §4): Claude's link on claude.ai, its code pasted
/// back; Codex's device link with its user code, then approved; each then
/// reports signed in. A wrong code doesn't sign in.
#[test]
fn the_fake_clis_sign_in() {
    crate::test_profile::python_ready();
    use crate::runtime::sign_in::{SignIn, SignInConfig, SignInProvider, SignInState};
    use atem_client::session::agent_options::SignInKind;
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let wait = |sign_in: &mut SignIn, done: &dyn Fn(&SignInState) -> bool| {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let state = sign_in.poll().clone();
            if done(&state) {
                return state;
            }
            assert!(Instant::now() < deadline, "still {state:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let config = |expiry: Duration| SignInConfig {
        link_timeout: Duration::from_secs(60),
        expiry,
        cols: 1000,
    };
    let claude_fakes = ["chat/fake-claude.sh", "approvals/fake-agent.py"];
    let codex_fakes = ["chat/fake-codex.py", "approvals/fake-agent.py"];
    let cases = claude_fakes
        .iter()
        .map(|f| (SignInProvider::Claude, *f))
        .chain(codex_fakes.iter().map(|f| (SignInProvider::Codex, *f)));
    for (provider, fake) in cases {
        for right in [true, false] {
            let (dir, home, workspace) = settings_home(None);
            let private = private_root(dir.path());
            let auth = home.join("auth");
            std::fs::write(&auth, "signed_out\n").unwrap();
            let approve = home.join("approve");
            let bin = fixtures.join(fake);
            let var = match provider {
                SignInProvider::Claude => "CLAUDE_CLI_BIN",
                SignInProvider::Codex => "CODEX_CLI_BIN",
            };
            let agent = base_env(&[
                ("PATH", "/usr/bin:/bin"),
                ("HOME", home.to_str().unwrap()),
                (var, bin.to_str().unwrap()),
                ("FAKE_AUTH_FILE", auth.to_str().unwrap()),
                ("FAKE_LOGIN_CODE", "page-code-1"),
                ("FAKE_LOGIN_APPROVE", approve.to_str().unwrap()),
                ("FAKE_DIR", home.to_str().unwrap()),
                ("CODEX_HOME", home.to_str().unwrap()),
            ]);
            let p = match provider {
                SignInProvider::Claude => Provider::Claude,
                SignInProvider::Codex => Provider::Codex,
            };
            let (got, took) = timed_check(p, &agent, place(&workspace, true, &private));
            assert_eq!(
                got,
                Check::SignedOut,
                "{fake} after {took:?}: {}",
                cli_says(p, &bin, &agent, &workspace)
            );
            // A Codex sign-in nobody approves ends at its expiry.
            let expiry = match (provider, right) {
                (SignInProvider::Codex, false) => Duration::from_secs(2),
                _ => Duration::from_secs(120),
            };
            let mut sign_in = SignIn::start_with(
                config(expiry),
                provider,
                Some(SignInKind::Console),
                bin.to_str().unwrap(),
                &agent,
                &workspace,
            )
            .unwrap();
            let open = wait(&mut sign_in, &|s| {
                matches!(
                    s,
                    SignInState::Open {
                        user_code: Some(_),
                        ..
                    }
                ) || matches!(
                    s,
                    SignInState::Open {
                        code_required: true,
                        ..
                    }
                ) || s.is_finished()
            });
            match provider {
                SignInProvider::Claude => {
                    let SignInState::Open { url, domain, .. } = open else {
                        panic!("{fake}: {open:?}");
                    };
                    assert_eq!(domain, "claude.ai");
                    assert_eq!(
                        url,
                        "https://claude.ai/oauth/authorize?code=true&client_id=fake&state=fake-state"
                    );
                    let code = if right { "page-code-1" } else { "wrong" };
                    sign_in.submit_code(code).unwrap();
                }
                SignInProvider::Codex => {
                    assert_eq!(
                        open,
                        SignInState::Open {
                            url: "https://auth.openai.com/codex/device".into(),
                            domain: "auth.openai.com",
                            code_required: false,
                            user_code: Some("FAKE-12345".into()),
                        },
                        "{fake}"
                    );
                    if right {
                        std::fs::write(&approve, "").unwrap();
                    }
                }
            }
            let end = wait(&mut sign_in, &SignInState::is_finished);
            let want = if right {
                Check::SignedIn
            } else {
                Check::SignedOut
            };
            let (got, took) = timed_check(p, &agent, place(&workspace, true, &private));
            assert_eq!(
                got,
                want,
                "{fake} {end:?} after {took:?}: {}",
                cli_says(p, &bin, &agent, &workspace)
            );
            assert_eq!(
                end == (SignInState::Exited { success: true }),
                right,
                "{fake}: {end:?}"
            );
        }
    }
}

/// The managed settings (Claude Code's, and Codex's admin configuration)
/// sit under the debug hook's directory in place of `/` (R2-2), or where
/// each agent reads them.
#[test]
fn managed_settings_move_under_the_hook_directory() {
    let root = Path::new("/tmp/managed-root");
    assert_eq!(
        managed_settings_under(Some(root)),
        [
            root.join("etc/claude-code/managed-settings.json"),
            root.join("Library/Application Support/ClaudeCode/managed-settings.json"),
            root.join("etc/codex/requirements.toml"),
            root.join("etc/codex/managed_config.toml"),
        ]
    );
    let real: Vec<PathBuf> = MANAGED_SETTINGS
        .iter()
        .chain(CODEX_ADMIN_CONFIG)
        .map(PathBuf::from)
        .collect();
    assert_eq!(managed_settings_under(None), real);
}

/// A relative credential location means the launch directory's, as the
/// agent reads it (m2): made absolute there; an absolute or empty one, and
/// every other name, stays as it is.
#[test]
fn relative_credential_locations_resolve_against_the_launch_directory() {
    let mut launch = env(&[
        ("HOME", "home"),
        ("CLAUDE_CONFIG_DIR", ".claude-agent"),
        ("CODEX_HOME", "/abs/codex"),
        ("XDG_CONFIG_HOME", ""),
        ("OTHER", "relative"),
    ]);
    resolve_identity_paths(&mut launch, Path::new("/work/proj"));
    assert_eq!(
        launch.0,
        env(&[
            ("HOME", "/work/proj/home"),
            ("CLAUDE_CONFIG_DIR", "/work/proj/.claude-agent"),
            ("CODEX_HOME", "/abs/codex"),
            ("XDG_CONFIG_HOME", ""),
            ("OTHER", "relative"),
        ])
        .0
    );
}

/// The arguments the worker puts first (`CLAUDE_CLI_ARGS`,
/// `CODEX_CLI_ARGS`) count as the profile's `args` do (m3): `--settings`
/// there refuses a Claude launch in every mode (`settings_args`), and a
/// model flag there is refused beside `model` or `models`, naming the
/// variable, never its value.
#[test]
fn the_cli_args_variables_count_as_args() {
    let dir = tempfile::tempdir().unwrap();
    let with_file = |provider: &str, extra: &str, file: &str| {
        let path = dir.path().join(format!("{provider}.json"));
        private(&path, file);
        profile(
            provider,
            &format!(
                "{extra}\nenv_names = [\"CLAUDE_CLI_ARGS\", \"CODEX_CLI_ARGS\"]\nenv_file = {:?}",
                path.to_str().unwrap()
            ),
        )
    };
    for flag in ["--settings=/etc/agent.json", "--settings /etc/agent.json"] {
        let settings = with_file(
            "claude",
            r#"auth = ["oauth", "none", "env", "credentials"]"#,
            &format!(r#"{{"CLAUDE_CLI_ARGS": "--verbose {flag}"}}"#),
        );
        for mode in [
            AuthMode::Oauth,
            AuthMode::None,
            AuthMode::Env,
            AuthMode::Credentials,
        ] {
            let env = settings.launch_env_with(mode, |_| None).unwrap();
            assert_eq!(env.check, ModeCheck::SettingsArg, "{flag} {mode:?}");
        }
    }
    let plain = with_file(
        "claude",
        r#"auth = ["none"]"#,
        r#"{"CLAUDE_CLI_ARGS": "--verbose --setting-sources user"}"#,
    );
    let none = plain.launch_env_with(AuthMode::None, |_| None).unwrap();
    assert_eq!(none.check, ModeCheck::None);
    for (provider, var, flag) in [
        ("claude", "CLAUDE_CLI_ARGS", "--model=opus"),
        ("codex", "CODEX_CLI_ARGS", "-mo3"),
    ] {
        let p = with_file(
            provider,
            r#"model = "sonnet""#,
            &format!(r#"{{"{var}": "--x {flag}"}}"#),
        );
        let error = format!("{:#}", p.env_with(|_| None).unwrap_err());
        assert!(
            error.contains(&format!("{var} may not choose a model")),
            "{error}"
        );
        assert!(!error.contains("opus") && !error.contains("o3"), "{error}");
        // Without `model` or `models` the CLI chooses as it likes.
        let free = with_file(provider, "", &format!(r#"{{"{var}": "{flag}"}}"#));
        assert!(free.env_with(|_| None).is_ok());
    }
}

/// A runtime that stopped without cleaning up leaves `run-*` directories:
/// cleared when the bridge opens, nothing else touched.
#[test]
fn stale_private_directories_are_cleared() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("sign-in");
    let stale = private_dir(&root).unwrap().keep();
    std::fs::write(stale.join("left"), "x").unwrap();
    std::fs::write(root.join("run-file"), "a file, not ours").unwrap();
    std::fs::create_dir(root.join("other")).unwrap();
    clear_private_dirs(&root);
    assert!(!stale.exists());
    assert!(root.join("run-file").exists() && root.join("other").exists());
    clear_private_dirs(&dir.path().join("missing"));
}

/// `atem runtime check` (`host_work::validate`) flags `--settings` in a
/// Claude profile's `CLAUDE_CLI_ARGS`, with the launch's own text and never
/// the value; a Codex profile's, and a Claude profile without it, pass.
#[test]
fn runtime_check_flags_settings_in_cli_args() {
    let check = |provider: &str, var: &str, value: &str| {
        let dir = tempfile::tempdir().unwrap();
        let vars = dir.path().join("vars.json");
        private(&vars, &format!(r#"{{"{var}": "{value}"}}"#));
        let extra = format!(
            "env_names = [\"{var}\"]\nenv_file = {:?}",
            vars.to_str().unwrap()
        );
        private(&dir.path().join("runtime.toml"), &config(provider, &extra));
        crate::runtime::host_work::validate(dir.path())
            .err()
            .map(|e| format!("{e:#}"))
    };
    let error = check(
        "claude",
        "CLAUDE_CLI_ARGS",
        "--verbose --settings /secret/x.json",
    )
    .expect("refused");
    assert!(error.contains("checking profile `agent`"), "{error}");
    assert!(error.contains(SETTINGS_ARGS_DETAIL), "{error}");
    assert!(!error.contains("/secret"), "{error}");
    assert!(check("claude", "CLAUDE_CLI_ARGS", "--verbose").is_none());
    assert!(check("codex", "CODEX_CLI_ARGS", "--settings x").is_none());
}

/// `atem runtime check` flags a Codex profile approving `credentials`
/// whose `CODEX_CLI_ARGS` would take Codex past the key proxy (every such
/// launch is refused `codex_args`), with the launch's own text and never
/// the value; the same arguments in a profile without `credentials`, and
/// harmless ones, pass.
#[test]
fn runtime_check_flags_codex_args_in_a_credentials_profile() {
    let check = |auth: &str, value: &str| {
        let dir = tempfile::tempdir().unwrap();
        let vars = dir.path().join("vars.json");
        private(&vars, &format!(r#"{{"CODEX_CLI_ARGS": "{value}"}}"#));
        let extra = format!(
            "auth = {auth}\nenv_names = [\"CODEX_CLI_ARGS\"]\nenv_file = {:?}",
            vars.to_str().unwrap()
        );
        private(&dir.path().join("runtime.toml"), &config("codex", &extra));
        crate::runtime::host_work::validate(dir.path())
            .err()
            .map(|e| format!("{e:#}"))
    };
    let error = check(r#"["credentials"]"#, "-c model_provider=secretcorp").expect("refused");
    assert!(error.contains("checking profile `agent`"), "{error}");
    assert!(error.contains(CODEX_ARGS_DETAIL), "{error}");
    assert!(!error.contains("secretcorp"), "{error}");
    assert!(check(r#"["credentials"]"#, "--search").is_none());
    assert!(check(r#"["oauth"]"#, "-c model_provider=secretcorp").is_none());
}

/// Codex loads `$CODEX_HOME/.env` (else `$HOME/.codex/.env`) over its
/// environment, every name but the `CODEX_` ones: one naming a proxy
/// variable (`NO_PROXY`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, any case,
/// `export` or not) would replace Atem's `NO_PROXY` or send the session
/// token through a proxy, and refuses a Codex `credentials` launch
/// `settings_key`; other names (its token is `CODEX_`-prefixed, so the
/// file can't set it), comments and a missing file don't; one that can't
/// be read (a directory) does.
#[test]
fn codex_s_env_file_naming_a_proxy_refuses_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("codex-home");
    std::fs::create_dir_all(&home).unwrap();
    let launch = |codex_home: Option<&Path>| {
        let mut pairs = vec![("HOME", dir.path().to_str().unwrap())];
        if let Some(h) = codex_home {
            pairs.push(("CODEX_HOME", h.to_str().unwrap()));
        }
        env(&pairs)
    };
    assert!(!codex_env_file_routes(&launch(Some(&home))), "no file");
    for (text, routes) in [
        ("NO_PROXY=corp.example\n", true),
        ("no_proxy=corp.example\n", true),
        ("export HTTPS_PROXY=http://proxy:3128\n", true),
        ("# a comment\n  http_proxy = http://proxy:3128\n", true),
        ("ALL_PROXY=socks5://proxy\n", true),
        ("export\tNO_PROXY=corp.example\n", true),
        ("export    https_proxy=http://proxy:3128\n", true),
        ("  export \t ALL_PROXY=socks5://proxy\n", true),
        ("export=1\nexportNO_PROXY=x\nexport\n", false),
        (
            "OPENAI_API_KEY=sk-user\nCODEX_ATEM_PROXY_TOKEN=other\n",
            false,
        ),
        ("# NO_PROXY=corp.example\n\nRUST_LOG=info\n", false),
    ] {
        std::fs::write(home.join(".env"), text).unwrap();
        assert_eq!(
            codex_env_file_routes(&launch(Some(&home))),
            routes,
            "{text}"
        );
    }
    // Without `CODEX_HOME`: `$HOME/.codex/.env`.
    std::fs::remove_file(home.join(".env")).unwrap();
    assert!(!codex_env_file_routes(&launch(None)));
    std::fs::create_dir_all(dir.path().join(".codex")).unwrap();
    std::fs::write(dir.path().join(".codex/.env"), "NO_PROXY=x\n").unwrap();
    assert!(codex_env_file_routes(&launch(None)));
    // There but unreadable as a file: counts as naming one.
    std::fs::create_dir_all(home.join(".env")).unwrap();
    assert!(codex_env_file_routes(&launch(Some(&home))));
    // A Codex `credentials` launch there: `settings_key`.
    std::fs::remove_dir(home.join(".env")).unwrap();
    std::fs::write(home.join(".env"), "HTTPS_PROXY=http://proxy:3128\n").unwrap();
    let file = dir.path().join("cx.env");
    private(&file, &format!("CODEX_HOME={}\n", home.display()));
    let p = profile(
        "codex",
        &format!(
            "auth = [\"credentials\"]\nenv_names = [\"CODEX_HOME\"]\nenv_file = {:?}",
            file.to_str().unwrap()
        ),
    );
    let mode = p.launch_env_with(AuthMode::Credentials, |_| None).unwrap();
    let place = CheckPlace {
        workspace: dir.path(),
        repo_config_loads: true,
        private: dir.path(),
        managed: &[],
    };
    let timeout = Duration::from_secs(1);
    assert_eq!(
        decide(Provider::Codex, &mode, place, false, timeout),
        Decision::Refuse(Refusal::SettingsKey)
    );
    std::fs::write(home.join(".env"), "RUST_LOG=info\n").unwrap();
    assert_eq!(
        decide(Provider::Codex, &mode, place, false, timeout),
        Decision::Spawn(AuthCheck::Key)
    );
}
