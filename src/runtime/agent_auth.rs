//! Agent sign-in modes and models (designs/agent-auth.md §1, §2): what a
//! profile approves, the environment each mode gives the agent, the checks
//! an `oauth` launch runs on the host first, and the model argument.
//!
//! Nothing here logs, stores or returns a value from an environment, a
//! settings file or a provider CLI's output.
use super::host_work::Profile;
use super::protocol::LaunchEnv;
use crate::session::Provider;
use anyhow::{Result, anyhow};
use atem_client::session::agent_options::{AuthCheck, Refusal, is_model_name};
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Claude Code's provider key names: removed from an `oauth` launch's
/// environment, and looked for in its settings files' `env`.
pub const CLAUDE_KEY_NAMES: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
];

/// Codex's provider key names, removed from an `oauth` launch's environment.
pub const CODEX_KEY_NAMES: &[&str] = &["OPENAI_API_KEY", "OPENAI_BASE_URL", "CODEX_API_KEY"];

/// An `env` launch of Claude Code needs one of these, non-empty (`no_key`
/// without). Third-party platforms (`CLAUDE_CODE_USE_*`) don't count: a
/// host set up for them uses `none`.
pub const CLAUDE_ENV_KEYS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN",
];

/// The status check's default timeout.
pub const STATUS_TIMEOUT: Duration = Duration::from_secs(15);
/// The most of each output stream the status check keeps.
pub const STATUS_OUTPUT_CAP: usize = 64 * 1024;
/// A larger settings file is skipped.
const SETTINGS_CAP: u64 = 1024 * 1024;

const MODEL_NAME_RULE: &str =
    "a model name is 1-128 bytes of letters, digits, `.`, `_`, `:`, `/`, `@`, `[`, `]` or `-`";

pub fn key_names(provider: Provider) -> &'static [&'static str] {
    match provider {
        Provider::Claude => CLAUDE_KEY_NAMES,
        Provider::Codex => CODEX_KEY_NAMES,
    }
}

/// How a launched agent authenticates to its provider: the core's one type
/// (`runtime.toml`, the wire and the runtime share it).
pub use atem_client::session::agent_options::AuthMode;

/// A launch option the profile doesn't approve: host-work's `forbidden`,
/// with this text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unapproved {
    Auth,
    Model,
}

impl Unapproved {
    pub fn text(self) -> &'static str {
        match self {
            Unapproved::Auth => "auth mode is not approved by the profile",
            Unapproved::Model => "model is not approved by the profile",
        }
    }
}

impl std::fmt::Display for Unapproved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.text())
    }
}

impl std::error::Error for Unapproved {}

/// `host_launch`'s `forbidden` detail for an `oauth` launch of a profile
/// whose `args` pass `--settings`: a settings file the agent reads that no
/// settings check sees, which can set a key or `apiKeyHelper`.
pub const OAUTH_SETTINGS_ARG: &str =
    "auth mode `oauth` is not available: the profile's args pass `--settings`";

/// What a mode's environment leaves the launch to do (§2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeCheck {
    /// `none`: launch, nothing checked.
    None,
    /// `env`, Claude Code: the environment holds a key (check `key`).
    Key,
    /// `env`, Claude Code: it holds none; refuse the launch (`no_key`).
    NoKey,
    /// `env`, Codex: launch (check `not_checked`).
    NotChecked,
    /// `oauth`: run [`oauth_check`] before launching.
    SignIn,
    /// `oauth` for a profile whose `args` pass `--settings`
    /// ([`Profile::passes_settings`]): refused (`settings_key`).
    SettingsArg,
}

/// The agent's environment under a mode, and what is left to check.
#[derive(Clone, Debug)]
pub struct ModeEnv {
    #[cfg_attr(not(test), allow(dead_code))]
    pub mode: AuthMode,
    pub env: LaunchEnv,
    pub check: ModeCheck,
}

/// The `oauth` checks' outcome (§2): `SignedOut` starts sign-in,
/// `SettingsKey` refuses the launch, the others launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    SignedIn,
    SignedOut,
    SettingsKey,
    NotChecked,
}

impl Profile {
    /// The modes this profile approves, the first its default; `[none]`
    /// without `auth`.
    pub fn auth_modes(&self) -> Vec<AuthMode> {
        match &self.auth {
            Some(modes) => modes.iter().filter_map(|m| AuthMode::parse(m)).collect(),
            None => vec![AuthMode::None],
        }
    }

    /// The mode a launch runs in: `requested`, which the profile must
    /// approve, or with none requested the profile's default.
    pub fn auth_mode(&self, requested: Option<AuthMode>) -> Result<AuthMode, Unapproved> {
        let approved = self.auth_modes();
        match requested {
            Some(mode) if approved.contains(&mode) => Ok(mode),
            Some(_) => Err(Unapproved::Auth),
            None => approved.first().copied().ok_or(Unapproved::Auth),
        }
    }

    /// The models a launch may pick and a session may switch to: `models`,
    /// else `[model]`, else none.
    pub fn models_offered(&self) -> Vec<String> {
        match (&self.models, &self.model) {
            (Some(models), _) => models.clone(),
            (None, Some(model)) => vec![model.clone()],
            (None, None) => Vec::new(),
        }
    }

    /// The model a launch runs with: `requested`, which the profile must
    /// offer, or with none requested the profile's `model` (if any).
    pub fn launch_model(&self, requested: Option<&str>) -> Result<Option<String>, Unapproved> {
        match requested {
            Some(model) if self.models_offered().iter().any(|m| m == model) => {
                Ok(Some(model.to_owned()))
            }
            Some(_) => Err(Unapproved::Model),
            None => Ok(self.model.clone()),
        }
    }

    /// The agent's arguments: the profile's `args`, then `model`'s
    /// ([`model_args`]).
    pub fn launch_args(&self, model: Option<&str>) -> Vec<String> {
        let mut args = self.args.clone();
        if let (Some(model), Some(provider)) = (model, Provider::from_alias(&self.provider)) {
            args.extend(model_args(provider, model));
        }
        args
    }

    /// Whether its `args` pass Claude Code a settings file (`--settings`,
    /// `--settings=…`): one no settings check reads, so an `oauth` launch
    /// is refused.
    pub fn passes_settings(&self) -> bool {
        self.args
            .iter()
            .any(|arg| arg == "--settings" || arg.starts_with("--settings="))
    }

    /// The agent's environment under `mode` (from [`Profile::auth_mode`]):
    /// [`Profile::env`], with the provider key names removed for `oauth`,
    /// and the check the mode leaves. `none` is exactly [`Profile::env`].
    pub fn launch_env(&self, mode: AuthMode) -> Result<ModeEnv> {
        self.launch_env_with(mode, |name| std::env::var(name).ok())
    }

    /// [`Profile::launch_env`] with `var` for the runtime's environment.
    pub(super) fn launch_env_with(
        &self,
        mode: AuthMode,
        var: impl Fn(&str) -> Option<String>,
    ) -> Result<ModeEnv> {
        let provider =
            Provider::from_alias(&self.provider).ok_or_else(|| anyhow!("unknown provider"))?;
        let mut env = self.env_with(var)?;
        let check = match mode {
            AuthMode::None => ModeCheck::None,
            AuthMode::Env => match provider {
                Provider::Claude if holds_key(&env) => ModeCheck::Key,
                Provider::Claude => ModeCheck::NoKey,
                Provider::Codex => ModeCheck::NotChecked,
            },
            AuthMode::Oauth => {
                let names = key_names(provider);
                env.0.retain(|(name, _)| !names.contains(&name.as_str()));
                if self.passes_settings() {
                    ModeCheck::SettingsArg
                } else {
                    ModeCheck::SignIn
                }
            }
        };
        Ok(ModeEnv { mode, env, check })
    }
}

fn holds_key(env: &LaunchEnv) -> bool {
    env.0
        .iter()
        .any(|(name, value)| CLAUDE_ENV_KEYS.contains(&name.as_str()) && !value.is_empty())
}

/// What is wrong with a profile's `auth`, `model` and `models`, if
/// anything (`Config::validate` names the profile).
pub(super) fn profile_problem(p: &Profile) -> Option<String> {
    if let Some(auth) = &p.auth {
        if auth.is_empty() || auth.len() > 3 {
            return Some("auth must list 1 to 3 modes of `env`, `oauth` and `none`".into());
        }
        let mut seen = BTreeSet::new();
        for mode in auth {
            if mode == "credentials" {
                return Some("auth mode `credentials` is not available yet".into());
            }
            if AuthMode::parse(mode).is_none() {
                return Some(format!(
                    "auth mode {mode:?} is not one of `env`, `oauth` and `none`"
                ));
            }
            if !seen.insert(mode) {
                return Some(format!("auth lists `{mode}` twice"));
            }
        }
    }
    if let Some(models) = &p.models
        && (models.is_empty() || models.len() > 32)
    {
        return Some("models must list 1 to 32 model names".into());
    }
    if let Some(name) = p
        .model
        .iter()
        .chain(p.models.iter().flatten())
        .find(|name| !is_model_name(name))
    {
        return Some(format!("model {name:?}: {MODEL_NAME_RULE}"));
    }
    if let Some(models) = &p.models {
        let mut seen = BTreeSet::new();
        if let Some(name) = models.iter().find(|m| !seen.insert(m.as_str())) {
            return Some(format!("models lists `{name}` twice"));
        }
        if let Some(model) = &p.model
            && !models.contains(model)
        {
            return Some(format!("model `{model}` is not in models"));
        }
    }
    if p.model.is_some() || p.models.is_some() {
        let codex = p.provider == "codex";
        let flag = p.args.iter().find_map(|arg| {
            if arg == "--model" || arg.starts_with("--model=") {
                Some("--model")
            } else if codex && arg.starts_with("-m") {
                Some("-m")
            } else {
                None
            }
        });
        if let Some(flag) = flag {
            return Some(format!(
                "args may not choose a model (`{flag}`) when `model` or `models` is set"
            ));
        }
    }
    None
}

/// The arguments that choose `model`, appended after the profile's
/// `args`: `--model <m>` for Claude Code, `-m <m>` for Codex.
pub fn model_args(provider: Provider, model: &str) -> Vec<String> {
    let flag = match provider {
        Provider::Claude => "--model",
        Provider::Codex => "-m",
    };
    vec![flag.to_owned(), model.to_owned()]
}

fn var<'a>(env: &'a LaunchEnv, name: &str) -> Option<&'a str> {
    env.0
        .iter()
        .rev()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

/// Claude Code's managed settings, which every session reads whatever its
/// setting sources: Linux's, then macOS's.
pub const MANAGED_SETTINGS: &[&str] = &[
    "/etc/claude-code/managed-settings.json",
    "/Library/Application Support/ClaudeCode/managed-settings.json",
];

/// Whether a Claude Code settings file the agent would read sets a key
/// itself (the settings check, §2): its `env` object names a provider key
/// name, or it sets `apiKeyHelper`. Read: the managed settings
/// ([`MANAGED_SETTINGS`]), the user settings
/// (`$CLAUDE_CONFIG_DIR/settings.json` when `env` sets it, else
/// `$HOME/.claude/settings.json`) and, when `repo_config_loads`,
/// `<workspace>/.claude/settings.json` and `settings.local.json`. A missing,
/// unreadable, non-JSON, over-1 MiB or not regular file is skipped. Pass
/// whether the workspace's configuration actually loads in the agent.
pub fn settings_key(env: &LaunchEnv, workspace: &Path, repo_config_loads: bool) -> bool {
    let managed: Vec<&Path> = MANAGED_SETTINGS.iter().map(Path::new).collect();
    settings_key_in(env, workspace, repo_config_loads, &managed)
}

/// [`settings_key`] with `managed` for the managed settings' paths.
pub(super) fn settings_key_in(
    env: &LaunchEnv,
    workspace: &Path,
    repo_config_loads: bool,
    managed: &[&Path],
) -> bool {
    let user = match var(env, "CLAUDE_CONFIG_DIR") {
        Some(dir) => Some(workspace.join(dir)),
        None => var(env, "HOME")
            .map(PathBuf::from)
            .or_else(dirs::home_dir)
            .map(|home| home.join(".claude")),
    };
    let mut files: Vec<PathBuf> = managed.iter().map(|path| path.to_path_buf()).collect();
    files.extend(user.map(|dir| dir.join("settings.json")));
    if repo_config_loads {
        let project = workspace.join(".claude");
        files.push(project.join("settings.json"));
        files.push(project.join("settings.local.json"));
    }
    files.iter().any(|file| sets_key(file))
}

fn sets_key(file: &Path) -> bool {
    let Some(bytes) = read_bounded(file, SETTINGS_CAP) else {
        return false;
    };
    let Ok(Value::Object(settings)) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    settings.get("apiKeyHelper").is_some_and(|v| !v.is_null())
        || settings
            .get("env")
            .and_then(Value::as_object)
            .is_some_and(|env| env.keys().any(|k| CLAUDE_KEY_NAMES.contains(&k.as_str())))
}

/// At most `limit` bytes of the regular file at `path`. Anything else (a
/// FIFO, a device, a directory) is never read: checked before it is opened,
/// opened non-blocking, and checked again on what was opened, so nothing
/// can hold a launch's preparation.
fn read_bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    let regular = |meta: &std::fs::Metadata| meta.is_file() && meta.len() <= limit;
    if !std::fs::metadata(path).is_ok_and(|meta| regular(&meta)) {
        return None;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !file.metadata().is_ok_and(|meta| regular(&meta)) {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

/// The provider binary the agent would run: `CLAUDE_CLI_BIN` or
/// `CODEX_CLI_BIN` from `env` (as the worker reads them), else `claude` or
/// `codex`; a name without `/` is looked up on `env`'s `PATH`. None when it
/// isn't found.
pub fn bin(provider: Provider, env: &LaunchEnv) -> Option<PathBuf> {
    let os = env.to_os();
    let name = match provider {
        Provider::Claude => crate::claude_client::ClaudeClient::from_env(&os)
            .binary()
            .to_owned(),
        Provider::Codex => crate::codex_client::CodexClient::from_env(&os)
            .binary()
            .to_owned(),
    };
    if name.is_empty() {
        return None;
    }
    if name.contains('/') {
        return Some(PathBuf::from(name));
    }
    var(env, "PATH")?
        .split(':')
        .filter(|dir| !dir.is_empty())
        .map(|dir| Path::new(dir).join(&name))
        .find(|candidate| {
            std::fs::metadata(candidate)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

/// The status check (§2): `bin auth status --json` (Claude Code) or `bin
/// login status` (Codex) in `cwd`, with exactly `env`, stdin closed, each
/// output stream capped at [`STATUS_OUTPUT_CAP`], killed with its process
/// group after `timeout` ([`STATUS_TIMEOUT`] by default). The output is
/// reduced to a [`Check`] and dropped. Blocking: run it off the async
/// threads.
pub fn status(
    provider: Provider,
    bin: &Path,
    env: &LaunchEnv,
    cwd: &Path,
    timeout: Duration,
) -> Check {
    let args: &[&str] = match provider {
        Provider::Claude => &["auth", "status", "--json"],
        Provider::Codex => &["login", "status"],
    };
    let Some(out) = run(bin, args, env, cwd, timeout) else {
        return Check::NotChecked;
    };
    match provider {
        Provider::Claude => claude_status(out.code, &out.stdout),
        Provider::Codex => codex_status(out.code, &out.stdout, &out.stderr),
    }
}

/// Where Atem runs a provider CLI apart from a workspace (§2, §4): a fresh
/// private directory under `root` (made 0700 if missing), removed when
/// dropped. The status check of a workspace whose configuration stays out
/// runs there, and so does every login, so no project's settings reach
/// either.
pub fn private_dir(root: &Path) -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::DirBuilder::new().mode(0o700).create(root) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    // The root as Atem made it: a directory of this user's, private.
    let meta = std::fs::symlink_metadata(root)?;
    if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
        return Err(std::io::Error::other(
            "the sign-in directory is not private",
        ));
    }
    tempfile::Builder::new().prefix("run-").tempdir_in(root)
}

/// An `oauth` launch's checks (§2) with its environment
/// ([`ModeEnv::env`]): the settings check (Claude Code), then the status
/// check, in the workspace when `repo_config_loads`, else in a private
/// directory under `private` ([`private_dir`]; none made: `not_checked`).
/// Blocking, up to `timeout` and the settings files' reads.
pub fn oauth_check(
    provider: Provider,
    env: &LaunchEnv,
    workspace: &Path,
    repo_config_loads: bool,
    private: &Path,
    timeout: Duration,
) -> Check {
    if provider == Provider::Claude && settings_key(env, workspace, repo_config_loads) {
        return Check::SettingsKey;
    }
    let Some(bin) = bin(provider, env) else {
        return Check::NotChecked;
    };
    if repo_config_loads {
        return status(provider, &bin, env, workspace, timeout);
    }
    match private_dir(private) {
        Ok(dir) => status(provider, &bin, env, dir.path(), timeout),
        Err(_) => Check::NotChecked,
    }
}

/// The `apiKeySource` values that mean a key the host set up (an
/// environment variable or a settings helper), not a sign-in. Any other
/// (a Console login's managed key) is the CLI's own sign-in.
const KEY_SOURCES: &[&str] = &["ANTHROPIC_API_KEY", "apiKeyHelper"];

/// What a launch's mode decides before its spawn (§2; §4 step 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Spawn it; its report's check (`key`, `signed_in` or `not_checked`).
    Spawn(AuthCheck),
    /// Refused, nothing started.
    Refuse(Refusal),
    /// Signed out: it waits for a sign-in (§4).
    SignIn,
}

/// Where a launch's checks run (§2): its workspace, whether the
/// workspace's own agent configuration loads in the agent
/// (`!no_repo_config`), and the root of Atem's private directories
/// ([`private_dir`]).
#[derive(Clone, Copy, Debug)]
pub struct CheckPlace<'a> {
    pub workspace: &'a Path,
    pub repo_config_loads: bool,
    pub private: &'a Path,
}

/// The check `env` leaves ([`ModeEnv::check`]) carried out for a launch at
/// `place`: an `oauth` launch's [`oauth_check`] runs here (blocking, up to
/// `timeout`). `after_sign_in`: a sign-in for it just ended, so only
/// `signed_in` launches and anything else is `sign_in_failed`.
pub fn decide(
    provider: Provider,
    env: &ModeEnv,
    place: CheckPlace<'_>,
    after_sign_in: bool,
    timeout: Duration,
) -> Decision {
    match env.check {
        ModeCheck::None | ModeCheck::NotChecked => Decision::Spawn(AuthCheck::NotChecked),
        ModeCheck::Key => Decision::Spawn(AuthCheck::Key),
        ModeCheck::NoKey => Decision::Refuse(Refusal::NoKey),
        ModeCheck::SettingsArg => Decision::Refuse(Refusal::SettingsKey),
        ModeCheck::SignIn => match oauth_check(
            provider,
            &env.env,
            place.workspace,
            place.repo_config_loads,
            place.private,
            timeout,
        ) {
            Check::SignedIn => Decision::Spawn(AuthCheck::SignedIn),
            _ if after_sign_in => Decision::Refuse(Refusal::SignInFailed),
            Check::SettingsKey => Decision::Refuse(Refusal::SettingsKey),
            Check::SignedOut => Decision::SignIn,
            Check::NotChecked => Decision::Spawn(AuthCheck::NotChecked),
        },
    }
}

/// Claude Code: JSON with `loggedIn: false` (any exit) is signed out; exit
/// 0 with `loggedIn: true` is signed in, unless its `apiKeySource` is one
/// of [`KEY_SOURCES`] or it reports `authMethod: "third_party"`.
fn claude_status(code: Option<i32>, stdout: &[u8]) -> Check {
    let Ok(Value::Object(json)) = serde_json::from_slice::<Value>(stdout) else {
        return Check::NotChecked;
    };
    match json.get("loggedIn").and_then(Value::as_bool) {
        Some(false) => Check::SignedOut,
        Some(true) if code == Some(0) => {
            let key = json
                .get("apiKeySource")
                .and_then(Value::as_str)
                .is_some_and(|source| KEY_SOURCES.contains(&source))
                || json.get("authMethod").and_then(Value::as_str) == Some("third_party");
            if key {
                Check::SettingsKey
            } else {
                Check::SignedIn
            }
        }
        _ => Check::NotChecked,
    }
}

/// Codex (its status goes to stderr): exit 0 with a first line of `Logged
/// in using ChatGPT` is signed in, and with one of `Logged in using an API
/// key…` a key the host set up (`settings_key`); exit 1 with `Not logged
/// in` is signed out. Anything else (another login, a custom provider) is
/// not checked.
fn codex_status(code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> Check {
    let first_line = |bytes: &'_ [u8]| -> Vec<u8> {
        bytes
            .split(|&b| b == b'\n')
            .next()
            .unwrap_or_default()
            .trim_ascii()
            .to_vec()
    };
    let lines = [first_line(stdout), first_line(stderr)];
    let any = |test: &dyn Fn(&[u8]) -> bool| lines.iter().any(|line| test(line));
    match code {
        Some(0) if any(&|line| line == b"Logged in using ChatGPT") => Check::SignedIn,
        Some(0) if any(&|line| line.starts_with(b"Logged in using an API key")) => {
            Check::SettingsKey
        }
        Some(1) if any(&|line| line == b"Not logged in") => Check::SignedOut,
        _ => Check::NotChecked,
    }
}

struct Output {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// `bin args` as [`status`] runs it; none when it can't start or doesn't
/// finish, its output included, within `timeout`.
fn run(
    bin: &Path,
    args: &[&str],
    env: &LaunchEnv,
    cwd: &Path,
    timeout: Duration,
) -> Option<Output> {
    use std::os::unix::process::CommandExt;
    let deadline = Instant::now() + timeout;
    let mut child = Command::new(bin)
        .args(args)
        .env_clear()
        .envs(env.0.iter().map(|(k, v)| (k, v)))
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Its own group, so a timeout kills what it started too.
        .process_group(0)
        .spawn()
        .ok()?;
    let group = child.id() as libc::pid_t;
    let kill_group = || unsafe {
        libc::killpg(group, libc::SIGKILL);
    };
    let (tx, rx) = mpsc::channel();
    if let Some(out) = child.stdout.take() {
        read_capped(out, 0, tx.clone());
    }
    if let Some(err) = child.stderr.take() {
        read_capped(err, 1, tx);
    }
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                // Not reaped yet, so the group id can't have been reused.
                kill_group();
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let mut streams = [None, None];
    for _ in 0..2 {
        // A moment past the deadline for output already written.
        let left = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(250));
        match rx.recv_timeout(left) {
            Ok((which, bytes)) => streams[which] = Some(bytes),
            Err(_) => {
                // Something it started still holds the output open.
                kill_group();
                return None;
            }
        }
    }
    let [Some(stdout), Some(stderr)] = streams else {
        return None;
    };
    Some(Output {
        code: status.code(),
        stdout,
        stderr,
    })
}

/// Reads `pipe` to its end on a thread of its own, keeping its first
/// [`STATUS_OUTPUT_CAP`] bytes, and sends them tagged `which`.
fn read_capped(
    mut pipe: impl Read + Send + 'static,
    which: usize,
    tx: mpsc::Sender<(usize, Vec<u8>)>,
) {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let room = STATUS_OUTPUT_CAP.saturating_sub(kept.len());
                    kept.extend_from_slice(&buf[..n.min(room)]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = tx.send((which, kept));
    });
}

#[cfg(test)]
#[path = "agent_auth_tests.rs"]
mod tests;
