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
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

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

/// Codex's variables a `credentials` launch removes besides every
/// `OPENAI_*` and `CODEX_OSS_*`/`CODEX_AGENT_IDENTITY_*` one
/// ([`codex_credentials_strips`]): each carries a key, a login or an
/// endpoint that could take Codex past its key proxy (research on Codex
/// 0.173: `CODEX_API_KEY` beats a stored login where Codex reads it,
/// `CODEX_ACCESS_TOKEN` is a login, the rest are endpoints and an API key
/// of their own).
pub const CODEX_CREDENTIALS_NAMES: &[&str] = &[
    "CODEX_API_KEY",
    "CODEX_ACCESS_TOKEN",
    "CODEX_GUARDIAN_DECISIONS_API_KEY",
    "CODEX_EXEC_SERVER_URL",
    "CODEX_AUTHAPI_BASE_URL",
    "CODEX_REFRESH_TOKEN_URL_OVERRIDE",
    "CODEX_REVOKE_TOKEN_URL_OVERRIDE",
];

/// Whether a Codex `credentials` launch removes `name` from the agent's
/// environment: `OPENAI_*` (keys, base URLs, workload identity),
/// `CODEX_OSS_*` (the OSS provider's endpoint), `CODEX_AGENT_IDENTITY_*`,
/// and [`CODEX_CREDENTIALS_NAMES`]. Atem never sets `CODEX_API_KEY` or
/// `forced_login_method` in their place: on a mismatch with the user's
/// stored login Codex deletes it.
pub fn codex_credentials_strips(name: &str) -> bool {
    name.starts_with("OPENAI_")
        || name.starts_with("CODEX_OSS_")
        || name.starts_with("CODEX_AGENT_IDENTITY_")
        || CODEX_CREDENTIALS_NAMES.contains(&name)
}

/// An `env` launch of Claude Code needs one of these, non-empty (`no_key`
/// without). Third-party platforms (`CLAUDE_CODE_USE_*`) don't count: a
/// host set up for them uses `none`.
pub const CLAUDE_ENV_KEYS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN",
];

/// The agent environment's entries that locate a provider CLI's
/// credentials and settings. Launches share a sign-in only when these (and
/// their binary) are equal; a relative one is made absolute against the
/// launch's directory before Atem runs the CLI elsewhere
/// ([`resolve_identity_paths`]).
pub const IDENTITY_NAMES: &[&str] = &["HOME", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "XDG_CONFIG_HOME"];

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

/// Why Claude Code takes no `--settings` from Atem's callers (§1): Atem
/// passes it its own settings file (the chat and approval hooks), and a
/// second `--settings` would replace that file (the session silently
/// without chat and approvals) or be ignored; Atem merges no settings
/// files. A profile's `args` passing one don't load ([`profile_problem`]);
/// a launch whose arguments pass one (the environment's `CLAUDE_CLI_ARGS`,
/// a local launch's own) is refused before its spawn, in every mode
/// (`settings_args`).
pub const SETTINGS_ARGS_WHY: &str = "Atem passes Claude Code its own settings file (`--settings`, its chat and approval hooks), which a second one would replace or be ignored beside";

/// What to use instead of `--settings` ([`SETTINGS_ARGS_WHY`]).
pub const SETTINGS_ARGS_INSTEAD: &str =
    "use `model`/`models`, `env_file` or Claude Code's user settings instead";

/// The `detail` of a remote launch refused `settings_args` before its
/// spawn (`host_launch_query`; its report names the code).
pub const SETTINGS_ARGS_DETAIL: &str = "the agent's arguments pass `--settings` (`CLAUDE_CLI_ARGS`): Atem passes Claude Code its own settings file for chat and approvals";

/// A local launch of Claude Code whose arguments pass `--settings` (its
/// own, or `CLAUDE_CLI_ARGS` in its environment): refused, nothing started.
pub const LOCAL_SETTINGS_ARGS: &str = "Claude Code can't be launched with `--settings` (in its arguments or `CLAUDE_CLI_ARGS`): Atem passes it its own settings file for chat and approvals; use Claude Code's user settings instead";

/// Whether a Claude Code launch with `env` (its launch environment, whose
/// `CLAUDE_CLI_ARGS` the worker puts first) and `args` passes Claude Code a
/// settings file ([`SETTINGS_ARGS_WHY`]): refused before its spawn.
pub fn claude_args_pass_settings(env: &LaunchEnv, args: &[String]) -> bool {
    let first = crate::claude_client::ClaudeClient::from_env(&env.to_os())
        .launch_args()
        .to_vec();
    passes_settings(&first) || passes_settings(args)
}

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
    /// Claude Code, any mode, its arguments passing `--settings` (the
    /// environment's `CLAUDE_CLI_ARGS`: a profile's `args` passing it don't
    /// load): refused (`settings_args`, [`SETTINGS_ARGS_WHY`]).
    SettingsArg,
    /// `credentials`: the settings check (§2; Codex's: its admin
    /// configuration, [`codex_admin_forces_route`]), then the account's
    /// credential resolved before the spawn (`runtime::cred_launch`);
    /// check `key`.
    Credentials,
    /// `credentials`, Codex: its arguments (`CODEX_CLI_ARGS` first, then
    /// the profile's) would take it past the key proxy or change its
    /// configuration ([`codex_args_refused`]): refused (`codex_args`).
    CodexArgs,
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

    /// The agent's environment under `mode` (from [`Profile::auth_mode`]):
    /// the profile's own (`Profile::env_with`), with the provider key names
    /// removed for `oauth`, and the check the mode leaves. `none` is exactly
    /// the profile's own.
    pub fn launch_env(&self, mode: AuthMode) -> Result<ModeEnv> {
        self.launch_env_with(mode, |name| std::env::var(name).ok())
    }

    /// [`Profile::launch_env`] with `var` for the runtime's environment.
    pub(super) fn launch_env_with(
        &self,
        mode: AuthMode,
        var: impl Fn(&str) -> Option<String>,
    ) -> Result<ModeEnv> {
        self.mode_env(mode, self.env_with(var)?)
    }

    /// `env` with the credentials it names filled in (`values`), and the
    /// check `mode` leaves of it.
    pub fn filled_env(
        &self,
        mode: AuthMode,
        mut env: LaunchEnv,
        mut values: BTreeMap<String, Zeroizing<String>>,
    ) -> Result<ModeEnv> {
        for (name, value) in &mut env.0 {
            if let Some(mut filled) = values.remove(name) {
                *value = std::mem::take(&mut *filled);
            }
        }
        self.mode_env(mode, self.checked_env(env)?)
    }

    fn mode_env(&self, mode: AuthMode, mut env: LaunchEnv) -> Result<ModeEnv> {
        let provider =
            Provider::from_alias(&self.provider).ok_or_else(|| anyhow!("unknown provider"))?;
        // Claude Code's `--settings` in the arguments the worker puts first
        // (a profile's own don't load): refused in every mode (§1).
        let settings = provider == Provider::Claude && passes_settings(&effective_args(self, &env));
        let check = match mode {
            _ if settings => ModeCheck::SettingsArg,
            AuthMode::None => ModeCheck::None,
            AuthMode::Env => match provider {
                Provider::Claude if holds_key(&env) => ModeCheck::Key,
                Provider::Claude => ModeCheck::NoKey,
                Provider::Codex => ModeCheck::NotChecked,
            },
            AuthMode::Oauth => {
                let names = key_names(provider);
                env.0.retain(|(name, _)| !names.contains(&name.as_str()));
                ModeCheck::SignIn
            }
            // As `oauth` (e2e-encryption.md "The `credentials` launch
            // mode", "Before the spawn"): the provider key names out,
            // whatever `env_file` or the runtime's environment holds; the
            // worker gives the agent the key proxy's two in their place.
            AuthMode::Credentials if provider == Provider::Claude => {
                env.0
                    .retain(|(name, _)| !CLAUDE_KEY_NAMES.contains(&name.as_str()));
                ModeCheck::Credentials
            }
            // Codex: every variable that could carry a key, a login or
            // another endpoint out; the worker gives it its custom
            // provider's token and the proxy's address (in `-c`). Its
            // arguments that would take it past the proxy refuse it.
            AuthMode::Credentials => {
                env.0.retain(|(name, _)| !codex_credentials_strips(name));
                if codex_args_refused(&effective_args(self, &env)).is_some() {
                    ModeCheck::CodexArgs
                } else {
                    ModeCheck::Credentials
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
/// anything (the loader, `host_work::Config::load`, names the profile and
/// skips it).
pub(super) fn profile_problem(p: &Profile) -> Option<String> {
    if let Some(auth) = &p.auth {
        if auth.is_empty() || auth.len() > 4 {
            return Some(
                "auth must list 1 to 4 modes of `env`, `oauth`, `none` and `credentials`".into(),
            );
        }
        let mut seen = BTreeSet::new();
        for mode in auth {
            if AuthMode::parse(mode).is_none() {
                return Some(format!(
                    "auth mode {mode:?} is not one of `env`, `oauth`, `none` and `credentials`"
                ));
            }
            if !seen.insert(mode) {
                return Some(format!("auth lists `{mode}` twice"));
            }
        }
        // A Codex profile approving `credentials` whose own `args` would
        // take Codex past the key proxy could never launch in that mode:
        // it doesn't load (the environment's `CODEX_CLI_ARGS` is refused
        // at a launch, `codex_args`). Other modes keep `-c` and the rest.
        if p.provider == "codex"
            && auth
                .iter()
                .any(|m| AuthMode::parse(m) == Some(AuthMode::Credentials))
            && let Some(what) = codex_args_refused(&p.args)
        {
            return Some(format!(
                "args may not pass {what} with auth mode `credentials`: {CODEX_ARGS_WHY}"
            ));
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
    if p.provider == "claude" && passes_settings(&p.args) {
        return Some(format!(
            "args may not pass `--settings`: {SETTINGS_ARGS_WHY}; {SETTINGS_ARGS_INSTEAD}"
        ));
    }
    if (p.model.is_some() || p.models.is_some())
        && let Some(flag) = model_flag(&p.args, p.provider == "codex")
    {
        return Some(format!(
            "args may not choose a model (`{flag}`) when `model` or `models` is set"
        ));
    }
    None
}

/// The flag in `args` that chooses a model, if any: `--model`,
/// `--model=…`, and for Codex `-m` and `-m…`.
fn model_flag(args: &[String], codex: bool) -> Option<&'static str> {
    args.iter().find_map(|arg| {
        if arg == "--model" || arg.starts_with("--model=") {
            Some("--model")
        } else if codex && arg.starts_with("-m") {
            Some("-m")
        } else {
            None
        }
    })
}

/// Whether `args` pass Claude Code a settings file.
fn passes_settings(args: &[String]) -> bool {
    args.iter()
        .any(|arg| arg == "--settings" || arg.starts_with("--settings="))
}

/// Why a Codex `credentials` launch takes none of [`codex_args_refused`]'s
/// arguments (designs/agent-auth.md §2): Atem points Codex at its key
/// proxy with a model provider of its own in `-c`, last, and `--no-daemon`;
/// these would replace that provider or its endpoint, change Codex's
/// configuration past it, or run Codex as something else than its
/// interactive TUI.
pub const CODEX_ARGS_WHY: &str = "Atem points Codex at its key proxy with a model provider of its own (`-c`, `--no-daemon`), which these could replace or route around";

/// The `detail` of a remote launch refused `codex_args` before its spawn
/// (`host_launch_query`; its report names the code).
pub const CODEX_ARGS_DETAIL: &str = "the agent's arguments (`CODEX_CLI_ARGS` or the profile's) pass `-c`/`--config`, `-p`/`--profile`, `--oss`, `--local-provider`, `--remote`, `--remote-auth-token-env`, `--enable`, `--disable`, `--` or a subcommand (a prompt of one lowercase word reads as one): Atem points Codex at its key proxy with a model provider of its own";

/// Codex's options that take a value in the next argument (Codex 0.173's
/// `--help`), so a scan for a subcommand never reads a value as one.
const CODEX_VALUE_FLAGS: &[&str] = &[
    "-m",
    "--model",
    "-c",
    "--config",
    "-p",
    "--profile",
    "-s",
    "--sandbox",
    "-a",
    "--ask-for-approval",
    "-C",
    "--cd",
    "-i",
    "--image",
    "--add-dir",
    "--local-provider",
    "--remote",
    "--remote-auth-token-env",
    "--enable",
    "--disable",
];

/// The first of `args` (Codex's, in order) a `credentials` launch refuses,
/// as words for a message (a flag's own name, never an argument's text):
/// `--` (Atem's own arguments go last, and after it
/// Codex would read them as its prompt), `-c`/`--config` (`-cK=V`,
/// `--config=K=V`),
/// `-p`/`--profile` (`-pNAME`, `--profile=NAME`), `--oss`,
/// `--local-provider`, `--remote`, `--remote-auth-token-env`, `--enable`
/// and `--disable` (each also with `=…`), or a subcommand: the first
/// argument that is neither an option nor the value of one
/// ([`CODEX_VALUE_FLAGS`]), when it is a lowercase word (`exec`, `login`,
/// `app-server`, `resume`, … and any later one), which Codex would run in
/// place of its interactive TUI. A prompt of one lowercase word reads as
/// one too (refused, fail closed).
pub fn codex_args_refused(args: &[String]) -> Option<String> {
    const LONG: &[&str] = &[
        "--config",
        "--profile",
        "--oss",
        "--local-provider",
        "--remote",
        "--remote-auth-token-env",
        "--enable",
        "--disable",
    ];
    for arg in args {
        // Atem's own arguments go last: after a `--` Codex would read them
        // as its prompt.
        if arg == "--" {
            return Some("`--`".into());
        }
        if let Some(flag) = LONG
            .iter()
            .find(|f| arg == **f || arg.strip_prefix(**f).is_some_and(|r| r.starts_with('=')))
        {
            return Some(format!("`{flag}`"));
        }
        if !arg.starts_with("--") && (arg.starts_with("-c") || arg.starts_with("-p")) {
            return Some(format!("`{}`", &arg[..2]));
        }
    }
    let mut words = args.iter();
    while let Some(arg) = words.next() {
        if arg.starts_with('-') && arg.len() > 1 {
            if CODEX_VALUE_FLAGS.contains(&arg.as_str()) {
                words.next();
            }
            continue;
        }
        let word = !arg.is_empty()
            && arg.as_bytes()[0].is_ascii_lowercase()
            && arg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        // Named, never shown: an argument can hold a secret.
        return word.then(|| "a subcommand (a word that is no option's value)".to_string());
    }
    None
}

/// Codex's admin configuration, which outranks every other layer, `-c`
/// included (research on Codex 0.173): `requirements.toml` and
/// `managed_config.toml` under `/etc/codex`.
pub const CODEX_ADMIN_CONFIG: &[&str] = &[
    "/etc/codex/requirements.toml",
    "/etc/codex/managed_config.toml",
];

/// Whether one of Codex's admin configuration files among `managed`
/// ([`managed_settings`]: those named `.toml`) forces a model provider or a
/// base URL, which Atem's own provider can't override (a Codex
/// `credentials` launch is refused `settings_key`, as Claude Code's
/// managed settings with a key are): a key, at any depth, naming a model
/// provider (`model_provider`, `model_providers`, any key holding
/// `model_provider`) or ending in `base_url` (`openai_base_url`,
/// `chatgpt_base_url`, a provider's `base_url`). Conservative: only
/// `model_provider` could replace Atem's provider of a random id, but any
/// of them refuses. A missing file is passed over; one that is there and
/// can't be judged (not a regular file, over 1 MiB, unreadable, not UTF-8
/// or not TOML) counts as forcing, since Codex may read what Atem can't.
/// Not read: macOS's managed preferences (MDM, `com.openai.codex`) and a
/// ChatGPT business login's cloud requirements (residuals, agent-auth.md
/// §2).
pub fn codex_admin_forces_route(managed: &[PathBuf]) -> bool {
    fn forces(value: &toml::Value) -> bool {
        match value {
            toml::Value::Table(table) => table.iter().any(|(key, value)| {
                key.contains("model_provider") || key.ends_with("base_url") || forces(value)
            }),
            toml::Value::Array(items) => items.iter().any(forces),
            _ => false,
        }
    }
    managed
        .iter()
        .filter(|path| path.extension().is_some_and(|e| e == "toml"))
        .filter(|path| std::fs::symlink_metadata(path).is_ok())
        .any(|path| {
            read_bounded(path, SETTINGS_CAP)
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .and_then(|text| toml::from_str::<toml::Table>(&text).ok())
                .is_none_or(|table| forces(&toml::Value::Table(table)))
        })
}

/// The proxy variables Codex's `.env` could set over Atem's: a value there
/// sends the session token through an HTTP proxy, or takes the loopback out
/// of `NO_PROXY`.
const PROXY_NAMES: &[&str] = &["NO_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"];

/// `line` without a leading `export` word followed by any whitespace (as
/// dotenvy reads it); `export` alone, or glued to a name, is no prefix.
fn export_stripped(line: &str) -> &str {
    match line.strip_prefix("export") {
        Some(rest) if rest.starts_with(char::is_whitespace) => rest.trim_start(),
        _ => line,
    }
}

/// Whether Codex's own `.env` (`$CODEX_HOME/.env`, else `$HOME/.codex/.env`
/// of the agent's environment `env`), which Codex loads over its
/// environment before it starts (every name but those starting `CODEX_`),
/// names a proxy variable ([`PROXY_NAMES`], any case): it would replace the
/// `NO_PROXY` Atem gives Codex, or add a proxy the session token goes
/// through. A Codex `credentials` launch is refused `settings_key` then. A
/// missing file is passed over; one that is there and can't be read (not
/// a regular file, over 1 MiB, unreadable) counts as naming one. Names are
/// read as dotenv's (`[export<whitespace>]NAME=…`, comments and blank lines skipped);
/// no value is kept.
pub fn codex_env_file_routes(env: &LaunchEnv) -> bool {
    let home = match var(env, "CODEX_HOME") {
        Some(home) => Some(PathBuf::from(home)),
        None => var(env, "HOME").map(|home| Path::new(home).join(".codex")),
    };
    #[cfg(not(test))]
    let home = home.or_else(|| dirs::home_dir().map(|home| home.join(".codex")));
    let Some(file) = home.map(|home| home.join(".env")) else {
        return false;
    };
    if std::fs::symlink_metadata(&file).is_err() {
        return false;
    }
    let Some(bytes) = read_bounded(&file, SETTINGS_CAP) else {
        return true;
    };
    String::from_utf8_lossy(&bytes).lines().any(|line| {
        let line = line.trim_start();
        let line = export_stripped(line);
        line.split_once('=').is_some_and(|(name, _)| {
            PROXY_NAMES
                .iter()
                .any(|proxy| name.trim().eq_ignore_ascii_case(proxy))
        })
    })
}

/// The arguments the agent is spawned with before the model's, as the
/// worker builds them: `CLAUDE_CLI_ARGS` (or `CODEX_CLI_ARGS`) from `env`
/// first, then the profile's `args`.
pub(super) fn effective_args(p: &Profile, env: &LaunchEnv) -> Vec<String> {
    let os = env.to_os();
    let first = match Provider::from_alias(&p.provider) {
        Some(Provider::Codex) => crate::codex_client::CodexClient::from_env(&os)
            .launch_args()
            .to_vec(),
        _ => crate::claude_client::ClaudeClient::from_env(&os)
            .launch_args()
            .to_vec(),
    };
    first.into_iter().chain(p.args.iter().cloned()).collect()
}

/// What is wrong with the arguments a profile's environment `env` gives
/// the agent, if anything: with `model` or `models` set, `CLAUDE_CLI_ARGS`
/// (or `CODEX_CLI_ARGS`) may not choose a model either (the rule `args`
/// follows, [`profile_problem`]). Names the variable, never its value.
pub(super) fn env_args_problem(p: &Profile, env: &LaunchEnv) -> Option<String> {
    if p.model.is_none() && p.models.is_none() {
        return None;
    }
    let codex = p.provider == "codex";
    let name = if codex {
        "CODEX_CLI_ARGS"
    } else {
        "CLAUDE_CLI_ARGS"
    };
    let os = env.to_os();
    let first = if codex {
        crate::codex_client::CodexClient::from_env(&os)
            .launch_args()
            .to_vec()
    } else {
        crate::claude_client::ClaudeClient::from_env(&os)
            .launch_args()
            .to_vec()
    };
    model_flag(&first, codex).map(|flag| {
        format!("{name} may not choose a model (`{flag}`) when `model` or `models` is set")
    })
}

/// `env`'s relative [`IDENTITY_NAMES`] made absolute against `cwd`, the
/// launch's directory, where the agent resolves them: the status check and
/// the login run elsewhere, and must find the same credentials.
pub fn resolve_identity_paths(env: &mut LaunchEnv, cwd: &Path) {
    for (name, value) in &mut env.0 {
        if IDENTITY_NAMES.contains(&name.as_str())
            && !value.is_empty()
            && Path::new(value.as_str()).is_relative()
        {
            *value = cwd.join(value.as_str()).to_string_lossy().into_owned();
        }
    }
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

/// [`MANAGED_SETTINGS`] and Codex's [`CODEX_ADMIN_CONFIG`] under `root` in
/// place of `/` (the debug-build hook `ATEM_TEST_MANAGED_SETTINGS`), else
/// as they are. Each check reads its own provider's: Claude Code's the
/// `.json` ones ([`settings_key`]), Codex's the `.toml` ones
/// ([`codex_admin_forces_route`]).
pub fn managed_settings_under(root: Option<&Path>) -> Vec<PathBuf> {
    MANAGED_SETTINGS
        .iter()
        .chain(CODEX_ADMIN_CONFIG)
        .map(|path| match root {
            Some(root) => root.join(path.trim_start_matches('/')),
            None => PathBuf::from(path),
        })
        .collect()
}

/// The managed settings this runtime reads: [`MANAGED_SETTINGS`], or in a
/// debug build under the hook's directory (`runtime::test_hooks`), so no
/// test reads the host's own.
#[cfg(not(test))]
pub fn managed_settings() -> Vec<PathBuf> {
    managed_settings_under(super::test_hooks::managed_settings_root().as_deref())
}

/// Whether a Claude Code settings file the agent would read sets a key
/// itself (the settings check, §2): its `env` object names a provider key
/// name, or it sets `apiKeyHelper`. Read: the managed settings (`managed`,
/// [`managed_settings`]), the user settings
/// (`$CLAUDE_CONFIG_DIR/settings.json` when `env` sets it, else
/// `$HOME/.claude/settings.json`) and, when `repo_config_loads`,
/// `<workspace>/.claude/settings.json` and `settings.local.json`. A missing,
/// unreadable, non-JSON, over-1 MiB or not regular file is skipped. Pass
/// whether the workspace's configuration actually loads in the agent.
pub fn settings_key(
    env: &LaunchEnv,
    workspace: &Path,
    repo_config_loads: bool,
    managed: &[PathBuf],
) -> bool {
    let user = match var(env, "CLAUDE_CONFIG_DIR") {
        Some(dir) => Some(workspace.join(dir)),
        None => var(env, "HOME")
            .map(PathBuf::from)
            .or_else(dirs::home_dir)
            .map(|home| home.join(".claude")),
    };
    let mut files: Vec<PathBuf> = managed
        .iter()
        .filter(|path| path.extension().is_some_and(|e| e == "json"))
        .map(|path| path.to_path_buf())
        .collect();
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
    if name.contains('/') {
        return Some(PathBuf::from(name));
    }
    program(env, &name)
}

/// The program `name`, a path or one looked up on `env`'s `PATH`. None when
/// it isn't there, or can't be run.
pub fn program(env: &LaunchEnv, name: &str) -> Option<PathBuf> {
    let runs = |candidate: &PathBuf| {
        std::fs::metadata(candidate)
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    if name.is_empty() {
        return None;
    }
    if name.contains('/') {
        return Some(PathBuf::from(name)).filter(runs);
    }
    var(env, "PATH")?
        .split(':')
        .filter(|dir| !dir.is_empty())
        .map(|dir| Path::new(dir).join(name))
        .find(runs)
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

/// The private directories a runtime that stopped without cleaning up left
/// under `root` (`run-*`, [`private_dir`]): removed when the bridge opens,
/// before any sign-in can make a new one. Nothing else there is touched.
pub fn clear_private_dirs(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
        if is_dir && entry.file_name().to_string_lossy().starts_with("run-") {
            let _ = std::fs::remove_dir_all(entry.path());
        }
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
/// ([`ModeEnv::env`]) at `place`: the settings check (Claude Code, the
/// managed settings `place.managed` included), then the status check, in
/// the workspace when `place.repo_config_loads`, else in a private
/// directory under `place.private` ([`private_dir`]; none made:
/// `not_checked`). Blocking, up to `timeout` and the settings files' reads.
pub fn oauth_check(
    provider: Provider,
    env: &LaunchEnv,
    place: CheckPlace<'_>,
    timeout: Duration,
) -> Check {
    let CheckPlace {
        workspace,
        repo_config_loads,
        private,
        managed,
    } = place;
    if provider == Provider::Claude && settings_key(env, workspace, repo_config_loads, managed) {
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
/// (`!no_repo_config`), the root of Atem's private directories
/// ([`private_dir`]), and the managed settings to read
/// ([`managed_settings`]).
#[derive(Clone, Copy, Debug)]
pub struct CheckPlace<'a> {
    pub workspace: &'a Path,
    pub repo_config_loads: bool,
    pub private: &'a Path,
    pub managed: &'a [PathBuf],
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
        ModeCheck::SettingsArg => Decision::Refuse(Refusal::SettingsArgs),
        ModeCheck::CodexArgs => Decision::Refuse(Refusal::CodexArgs),
        // The settings check as `oauth`'s (a key or a base URL in a
        // settings file would take the agent past its proxy; for Codex,
        // its admin configuration forcing a provider or a base URL); the
        // credential itself is resolved by the caller
        // (`RemoteLaunch::prepare`), which refuses with its code.
        ModeCheck::Credentials => {
            let past_the_proxy = match provider {
                Provider::Claude => settings_key(
                    &env.env,
                    place.workspace,
                    place.repo_config_loads,
                    place.managed,
                ),
                Provider::Codex => {
                    codex_admin_forces_route(place.managed) || codex_env_file_routes(&env.env)
                }
            };
            if past_the_proxy {
                Decision::Refuse(Refusal::SettingsKey)
            } else {
                Decision::Spawn(AuthCheck::Key)
            }
        }
        ModeCheck::SignIn => match oauth_check(provider, &env.env, place, timeout) {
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
///
/// Its output is read on this thread to the pipes' end, or, once it exited
/// and nothing of its process group is left, to what the pipes hold then:
/// whatever still holds a pipe open is outside its group and is never
/// waited for. One can be: on macOS Rust's `pipe()` sets close-on-exec
/// only after the pipe exists, so a child another thread spawns in that
/// window inherits the write ends and keeps them open as long as it runs
/// (under a test suite's start-up load, a fake agent for minutes: the
/// check waited out its whole timeout for an end that never came, then
/// read `not_checked`). A process it started that is still in its group
/// and holds them is waited for until the timeout, then killed with the
/// group (none: not checked).
fn run(
    bin: &Path,
    args: &[&str],
    env: &LaunchEnv,
    cwd: &Path,
    timeout: Duration,
) -> Option<Output> {
    use std::os::fd::{AsRawFd, OwnedFd};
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
    let pipe = |fd: Option<OwnedFd>| fd.map(std::fs::File::from);
    let mut pipes = [
        pipe(child.stdout.take().map(OwnedFd::from)),
        pipe(child.stderr.take().map(OwnedFd::from)),
    ];
    let mut kept = [Vec::new(), Vec::new()];
    let mut exited: Option<(std::process::ExitStatus, Instant)> = None;
    loop {
        // What the pipes hold now, or their end (a read after `poll` said
        // so never blocks).
        let mut polled: Vec<(usize, libc::pollfd)> = pipes
            .iter()
            .enumerate()
            .filter_map(|(i, p)| {
                p.as_ref().map(|p| {
                    let fd = libc::pollfd {
                        fd: p.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    (i, fd)
                })
            })
            .collect();
        let mut fds: Vec<libc::pollfd> = polled.iter().map(|(_, fd)| *fd).collect();
        if fds.is_empty() {
            std::thread::sleep(Duration::from_millis(10));
        } else {
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 10) };
        }
        for ((i, _), fd) in polled.iter_mut().zip(&fds) {
            if fd.revents != 0
                && let Some(p) = pipes[*i].as_mut()
                && !read_some(p, &mut kept[*i])
            {
                pipes[*i] = None;
            }
        }
        if exited.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => exited = Some((status, Instant::now())),
                Ok(None) => {}
                Err(_) => {
                    kill_group();
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
        if let Some((status, at)) = exited {
            // Its group is gone (reaped, so its id can't be another
            // group's while one of its members lives): what still holds a
            // pipe isn't its. Everything it wrote is in the pipes now.
            let group_gone = pipes.iter().any(Option::is_some)
                && unsafe { libc::killpg(group, 0) } != 0
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
            if group_gone {
                for (p, kept) in pipes.iter_mut().zip(kept.iter_mut()) {
                    if let Some(p) = p.as_mut() {
                        drain_queued(p, kept);
                    }
                }
                pipes = [None, None];
            }
            if pipes.iter().all(Option::is_none) {
                let [stdout, stderr] = kept;
                return Some(Output {
                    code: status.code(),
                    stdout,
                    stderr,
                });
            }
            // A moment past the deadline for output already written.
            if Instant::now() >= deadline.max(at + Duration::from_millis(250)) {
                // Something it started still holds the output open.
                kill_group();
                return None;
            }
        } else if Instant::now() >= deadline {
            // Not reaped yet, so the group id can't have been reused.
            kill_group();
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    }
}

/// One read of `pipe` into `kept` (its first [`STATUS_OUTPUT_CAP`]
/// bytes): `false` at its end (or an error).
fn read_some(pipe: &mut std::fs::File, kept: &mut Vec<u8>) -> bool {
    let mut buf = [0u8; 8192];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => return false,
            Ok(n) => {
                let room = STATUS_OUTPUT_CAP.saturating_sub(kept.len());
                kept.extend_from_slice(&buf[..n.min(room)]);
                return true;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
}

/// What `pipe` holds now, read into `kept`, never waiting for more (its
/// writers that remain aren't the status command's: [`run`]).
fn drain_queued(pipe: &mut std::fs::File, kept: &mut Vec<u8>) {
    use std::os::fd::AsRawFd;
    let mut queued: libc::c_int = 0;
    if unsafe { libc::ioctl(pipe.as_raw_fd(), libc::FIONREAD, &mut queued) } < 0 {
        return;
    }
    let mut left = queued.max(0) as usize;
    let mut buf = [0u8; 8192];
    while left > 0 {
        let want = left.min(buf.len());
        match pipe.read(&mut buf[..want]) {
            Ok(0) => return,
            Ok(n) => {
                let room = STATUS_OUTPUT_CAP.saturating_sub(kept.len());
                kept.extend_from_slice(&buf[..n.min(room)]);
                left -= n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// Tests: `text` as the executable `path`. Copied into place by `cp`, so this
/// process never holds an executable open for writing: a fork by another
/// test's thread while it did would carry that descriptor until the child's
/// exec, and an exec of the file meanwhile fails (`ETXTBSY`). Renamed over
/// `path`, never rewriting a file that may be running.
#[cfg(test)]
pub(crate) fn write_executable(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let name = path.file_name().unwrap().to_string_lossy();
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let source = path.with_file_name(format!(".{name}.{n}.text"));
    let fresh = path.with_file_name(format!(".{name}.{n}"));
    std::fs::write(&source, text).unwrap();
    let copied = std::process::Command::new("cp")
        .arg(&source)
        .arg(&fresh)
        .status()
        .unwrap();
    assert!(copied.success(), "cp {}", fresh.display());
    std::fs::set_permissions(&fresh, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::rename(&fresh, path).unwrap();
    let _ = std::fs::remove_file(&source);
}

#[cfg(test)]
#[path = "agent_auth_tests.rs"]
mod tests;
