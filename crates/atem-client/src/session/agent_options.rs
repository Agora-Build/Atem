//! Agent sign-in modes and models on the wire (designs/agent-auth.md §3 and
//! §4, feature `host.agent_options`; the session side, §5, is
//! [`super::wire`]'s `model` kind and descriptor fields):
//!
//! - the modes and the model name rule a launch, a profile and a session
//!   share ([`AuthMode`], [`is_model_name`]);
//! - what `host_agent_options` answers ([`AgentOption`]);
//! - the report `host_launch_report` and `host_launch_sign_in` answer
//!   ([`LaunchReport`], with the sign-in in progress, [`SignIn`]);
//! - the strict validators every reader and builder shares.
//!
//! The requests and results themselves are host work's
//! ([`super::host_work::Request`], [`super::host_work::ResultBody`]). A
//! valid request says nothing of what the host's profile approves.
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use super::wire::{is_opaque_id, is_uuid_v4};
use crate::canonical::MAX_SAFE_INTEGER;

/// The longest model name, in bytes.
pub const MAX_MODEL_BYTES: usize = 128;
/// The most models a profile offers, an option lists or a descriptor
/// carries.
pub const MAX_MODELS: usize = 32;
/// The most profiles one `agent_options` result lists (as `profiles`).
pub const MAX_OPTIONS: usize = 64;
/// The longest code a `host_launch_sign_in` writes, in bytes.
pub const MAX_SIGN_IN_CODE_BYTES: usize = 4096;
/// The longest sign-in `url`, in bytes (**Atem's reading**).
pub const MAX_URL_BYTES: usize = 4096;
/// The longest device-sign-in `user_code`, in bytes.
pub const MAX_USER_CODE_BYTES: usize = 64;

/// A model name: 1–128 bytes of `[A-Za-z0-9._:/@\[\]-]` (`opus[1m]` fits).
pub fn is_model_name(name: &str) -> bool {
    (1..=MAX_MODEL_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:/@[]-".contains(&c))
}

/// 0–32 distinct model names.
pub fn models_valid(models: &[String]) -> bool {
    models.len() <= MAX_MODELS && models.iter().all(|m| is_model_name(m)) && distinct(models)
}

fn distinct<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .all(|(i, item)| !items[..i].contains(item))
}

/// How a launched agent authenticates to its provider (§1, §2). The one
/// type the wire, `runtime.toml` and the runtime share.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    /// The profile's environment, checked for a key (`claude`).
    Env,
    /// The provider CLI's own browser sign-in on the host.
    Oauth,
    /// Atem doesn't handle sign-in: the CLI runs as the host has it set up
    /// (a profile without `auth`).
    None,
    /// The account's provider key from Atem Credentials (Claude Code's
    /// Anthropic key, Codex's OpenAI key), through a per-session key proxy
    /// on the host (e2e-encryption.md "The `credentials` launch mode").
    Credentials,
}

impl AuthMode {
    /// Its name on the wire and in `runtime.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMode::Env => "env",
            AuthMode::Oauth => "oauth",
            AuthMode::None => "none",
            AuthMode::Credentials => "credentials",
        }
    }

    /// `env`, `oauth`, `none` or `credentials`; anything else is none.
    pub fn parse(name: &str) -> Option<Self> {
        [
            AuthMode::Env,
            AuthMode::Oauth,
            AuthMode::None,
            AuthMode::Credentials,
        ]
        .into_iter()
        .find(|mode| mode.as_str() == name)
    }
}

/// One profile's modes and models, as `host_agent_options` lists them.
/// `auth` is never empty (`["none"]` for a profile without `auth`); `models`
/// is `[]` with no models; `model`, the default, is one of `models`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentOption {
    pub profile_id: String,
    pub profile_revision: u64,
    pub auth: Vec<AuthMode>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub model: Option<String>,
    pub models: Vec<String>,
}

impl AgentOption {
    pub fn valid(&self) -> bool {
        is_opaque_id(&self.profile_id)
            && (1..=MAX_SAFE_INTEGER).contains(&self.profile_revision)
            && !self.auth.is_empty()
            && distinct(&self.auth)
            && models_valid(&self.models)
            && self.model.as_ref().is_none_or(|m| self.models.contains(m))
    }
}

/// An `agent_options` result's list: at most [`MAX_OPTIONS`], each valid,
/// each profile once (in `host_profiles`' order, so not sorted).
pub fn options_valid(options: &[AgentOption]) -> bool {
    options.len() <= MAX_OPTIONS
        && options.iter().all(AgentOption::valid)
        && options
            .iter()
            .enumerate()
            .all(|(i, o)| options[..i].iter().all(|p| p.profile_id != o.profile_id))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthCheck {
    /// Not run yet.
    Pending,
    Key,
    SignedIn,
    SigningIn,
    NotChecked,
    Refused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    NoKey,
    /// `oauth` or `credentials`: a key, a key helper or (`credentials`) a
    /// base URL in a settings file the settings check reads, or (`oauth`)
    /// a status check finding a key the host set up; Codex's
    /// `credentials`: an admin configuration file (`/etc/codex/`) that
    /// forces a model provider or a base URL.
    SettingsKey,
    /// Any mode, Claude Code: its arguments (the ones the agent's
    /// environment puts first, `CLAUDE_CLI_ARGS`; a profile's own `args`
    /// passing one don't load) pass it a settings file (`--settings`,
    /// `--settings=…`), which would replace Atem's own (its chat and
    /// approval hooks) or be ignored (designs/agent-auth.md §1).
    SettingsArgs,
    /// `credentials`, Codex: its arguments (the profile's, or the ones the
    /// agent's environment puts first, `CODEX_CLI_ARGS`) would take it past
    /// the key proxy or change its configuration: `-c`/`--config`,
    /// `-p`/`--profile`, `--oss`, `--local-provider`, `--remote`,
    /// `--remote-auth-token-env`, `--enable`, `--disable`, or a subcommand
    /// other than the interactive TUI (designs/agent-auth.md §2).
    CodexArgs,
    SignInFailed,
    SignInExpired,
    SignInLinkRejected,
    SignInCanceled,
    /// `credentials`: the host's cred agent is locked or not running
    /// (refused at once, no unlock asked).
    CredLocked,
    /// `credentials`: a scope the read reaches isn't granted to this host
    /// at the kid the directory pins, or no index grant.
    CredNoGrant,
    /// `credentials`: a check of the read failed (a statement, a
    /// signature, a signer, the floor, a pin, a value).
    CredIntegrity,
    /// `credentials`: anything that can clear without a change to the
    /// account's Credentials (the Station, the pairing, the device list,
    /// a cred agent that doesn't answer).
    CredUnavailable,
}

impl Refusal {
    /// Its name on the wire (a report's `refusal`), and in `runtime.log`.
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::NoKey => "no_key",
            Refusal::SettingsKey => "settings_key",
            Refusal::SettingsArgs => "settings_args",
            Refusal::CodexArgs => "codex_args",
            Refusal::SignInFailed => "sign_in_failed",
            Refusal::SignInExpired => "sign_in_expired",
            Refusal::SignInLinkRejected => "sign_in_link_rejected",
            Refusal::SignInCanceled => "sign_in_canceled",
            Refusal::CredLocked => "cred_locked",
            Refusal::CredNoGrant => "cred_no_grant",
            Refusal::CredIntegrity => "cred_integrity",
            Refusal::CredUnavailable => "cred_unavailable",
        }
    }

    /// Every refusal, in the order the contract lists them.
    pub const ALL: [Refusal; 12] = [
        Refusal::NoKey,
        Refusal::SettingsKey,
        Refusal::SettingsArgs,
        Refusal::CodexArgs,
        Refusal::SignInFailed,
        Refusal::SignInExpired,
        Refusal::SignInLinkRejected,
        Refusal::SignInCanceled,
        Refusal::CredLocked,
        Refusal::CredNoGrant,
        Refusal::CredIntegrity,
        Refusal::CredUnavailable,
    ];

    /// The refusal named `name` (its [`Refusal::as_str`]).
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == name)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportAuth {
    pub mode: AuthMode,
    pub check: AuthCheck,
}

/// What a launch did about sign-in and the model (`launch_report`):
/// `refusal` exactly with `check: "refused"`, `sign_in` exactly with
/// `check: "signing_in"`. Mode and check aren't cross-checked: a launch
/// whose session turns out signed out may be signed in later whatever its
/// mode (§4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchReport {
    pub request_id: String,
    pub auth: ReportAuth,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub model: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub refusal: Option<Refusal>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub sign_in: Option<SignIn>,
}

impl LaunchReport {
    pub fn valid(&self) -> bool {
        is_uuid_v4(&self.request_id)
            && self.model.as_deref().is_none_or(is_model_name)
            && (self.auth.check == AuthCheck::Refused) == self.refusal.is_some()
            && (self.auth.check == AuthCheck::SigningIn) == self.sign_in.is_some()
            && self.sign_in.as_ref().is_none_or(SignIn::valid)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Claude,
    Codex,
}

impl Provider {
    /// The hosts a sign-in link may point at (§4 step 3).
    pub fn sign_in_domains(self) -> &'static [&'static str] {
        match self {
            Provider::Claude => &["claude.ai", "console.anthropic.com", "platform.claude.com"],
            Provider::Codex => &["auth.openai.com"],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignInState {
    Choose,
    Opening,
    Open,
    Verifying,
}

/// Claude Code's login choices (`claude auth login --claudeai|--console|--sso`),
/// as its own login menu offers them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignInKind {
    Claudeai,
    Console,
    Sso,
}

impl SignInKind {
    /// Every kind, in the order a `choose` lists them.
    pub const ALL: [SignInKind; 3] = [SignInKind::Claudeai, SignInKind::Console, SignInKind::Sso];

    /// Its name on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            SignInKind::Claudeai => "claudeai",
            SignInKind::Console => "console",
            SignInKind::Sso => "sso",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }
}

/// Whether the page's code is pasted back (`required`, Claude) or the page
/// confirms a `user_code` (`none`, Codex device sign-in).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeEntry {
    Required,
    None,
}

/// A sign-in in progress (§4). `kinds` (1–3 distinct, Claude only) exactly
/// in `choose`; `url`, `domain` and `code` exactly in `open`, the URL
/// `https://` with `domain` as its exact host, `domain` on the provider's
/// list; `user_code` exactly with `code: "none"`. `expires_at` is always
/// there: the sign-in's deadline from its start (**Atem's reading**).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignIn {
    pub provider: Provider,
    pub state: SignInState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub kinds: Option<Vec<SignInKind>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub url: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub domain: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub code: Option<CodeEntry>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub user_code: Option<String>,
    pub expires_at: u64,
}

impl SignIn {
    pub fn valid(&self) -> bool {
        let open = self.state == SignInState::Open;
        self.expires_at <= MAX_SAFE_INTEGER
            && (self.state == SignInState::Choose) == self.kinds.is_some()
            && self.kinds.as_ref().is_none_or(|kinds| {
                self.provider == Provider::Claude && !kinds.is_empty() && distinct(kinds)
            })
            && open == self.code.is_some()
            && (self.code == Some(CodeEntry::None)) == self.user_code.is_some()
            && self.user_code.as_deref().is_none_or(user_code_ok)
            && match (&self.url, &self.domain) {
                (Some(url), Some(domain)) => {
                    open && self.provider.sign_in_domains().contains(&domain.as_str())
                        && url_host(url) == Some(domain.as_str())
                }
                (None, None) => !open,
                _ => false,
            }
    }
}

/// A sign-in link's host: 1–4096 bytes of printable ASCII without space,
/// `https://` and then the host up to the first `/`, `?` or `#`. A port or
/// userinfo stays in it, so it never equals a listed domain.
pub fn url_host(url: &str) -> Option<&str> {
    if url.len() > MAX_URL_BYTES || !url.bytes().all(|c| c.is_ascii_graphic()) {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    Some(&rest[..end]).filter(|host| !host.is_empty())
}

fn user_code_ok(code: &str) -> bool {
    (1..=MAX_USER_CODE_BYTES).contains(&code.len()) && code.bytes().all(|c| c.is_ascii_graphic())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignInAction {
    /// Starts the login (`kind` required).
    Start,
    /// Writes the page's code into the login (`code` required).
    Code,
    Cancel,
}

/// The code a `host_launch_sign_in` writes. Never logged or stored (§4), so
/// its `Debug` shows none of it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SignInCode(pub String);

/// A sign-in code: 1–4096 bytes, no whitespace or control character. The
/// one check the wire and the login terminal share.
pub fn is_sign_in_code(code: &str) -> bool {
    (1..=MAX_SIGN_IN_CODE_BYTES).contains(&code.len())
        && !code.chars().any(|c| c.is_whitespace() || c.is_control())
}

impl SignInCode {
    /// 1–4096 bytes, no whitespace or control character
    /// ([`is_sign_in_code`]).
    pub fn valid(&self) -> bool {
        is_sign_in_code(&self.0)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SignInCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignInCode(..)")
    }
}

/// `host_launch_sign_in`'s fields beside the launch: `start` with `kind`,
/// `code` with `code`, `cancel` with neither.
pub fn sign_in_action_valid(
    action: SignInAction,
    kind: Option<SignInKind>,
    code: Option<&SignInCode>,
) -> bool {
    match action {
        SignInAction::Start => kind.is_some() && code.is_none(),
        SignInAction::Code => kind.is_none() && code.is_some_and(SignInCode::valid),
        SignInAction::Cancel => kind.is_none() && code.is_none(),
    }
}

/// An optional field that is omitted when absent: `null` is no value.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const REQUEST: &str = "22222222-2222-4222-8222-222222222222";

    #[test]
    fn model_names() {
        for name in [
            "sonnet",
            "opus[1m]",
            "claude-sonnet-4-5@20250929",
            "gpt-5.1-codex:high",
            "a/b_c",
        ] {
            assert!(is_model_name(name), "{name}");
        }
        for name in [
            "",
            "a b",
            "so\u{e9}nnet",
            "a\nb",
            "a\"b",
            "a;b",
            &"m".repeat(129),
        ] {
            assert!(!is_model_name(name), "{name:?}");
        }
        assert!(is_model_name(&"m".repeat(128)));
        let names = |n: usize| (0..n).map(|i| format!("m{i}")).collect::<Vec<_>>();
        assert!(models_valid(&[]));
        assert!(models_valid(&names(MAX_MODELS)));
        assert!(!models_valid(&names(MAX_MODELS + 1)));
        assert!(!models_valid(&["a".into(), "a".into()]));
    }

    #[test]
    fn modes_read_as_the_contract_names_them() {
        for (mode, wire) in [
            (AuthMode::Env, "env"),
            (AuthMode::Oauth, "oauth"),
            (AuthMode::None, "none"),
            (AuthMode::Credentials, "credentials"),
        ] {
            assert_eq!(serde_json::to_value(mode).unwrap(), json!(wire));
            assert_eq!((mode.as_str(), AuthMode::parse(wire)), (wire, Some(mode)));
        }
        for refused in ["native", "default", "Env", "Credentials", ""] {
            assert!(
                serde_json::from_value::<AuthMode>(json!(refused)).is_err(),
                "{refused}"
            );
            assert_eq!(AuthMode::parse(refused), None, "{refused}");
        }
    }

    /// Each kind's and refusal's name is the one serde writes.
    #[test]
    fn kinds_and_refusals_name_themselves_as_on_the_wire() {
        for kind in SignInKind::ALL {
            assert_eq!(serde_json::to_value(kind).unwrap(), json!(kind.as_str()));
            assert_eq!(SignInKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(SignInKind::parse("claude_ai"), None);
        for refusal in Refusal::ALL {
            assert_eq!(
                serde_json::to_value(refusal).unwrap(),
                json!(refusal.as_str())
            );
            assert_eq!(Refusal::parse(refusal.as_str()), Some(refusal));
        }
        for (refusal, name) in [
            (Refusal::SettingsKey, "settings_key"),
            (Refusal::SettingsArgs, "settings_args"),
            (Refusal::CodexArgs, "codex_args"),
            (Refusal::CredLocked, "cred_locked"),
            (Refusal::CredNoGrant, "cred_no_grant"),
            (Refusal::CredIntegrity, "cred_integrity"),
            (Refusal::CredUnavailable, "cred_unavailable"),
        ] {
            assert_eq!(refusal.as_str(), name);
        }
        assert_eq!(Refusal::parse("cred_unlocking"), None);
    }

    fn option() -> AgentOption {
        AgentOption {
            profile_id: "claude-default".into(),
            profile_revision: 4,
            auth: vec![AuthMode::Oauth, AuthMode::Env],
            model: Some("sonnet".into()),
            models: vec!["sonnet".into(), "opus".into()],
        }
    }

    #[test]
    fn an_option_is_strict() {
        assert!(option().valid());
        assert_eq!(
            serde_json::to_value(option()).unwrap(),
            json!({"profile_id": "claude-default", "profile_revision": 4,
                "auth": ["oauth", "env"], "model": "sonnet", "models": ["sonnet", "opus"]})
        );
        let plain = AgentOption {
            profile_id: "codex-default".into(),
            auth: vec![AuthMode::None],
            model: None,
            models: vec![],
            ..option()
        };
        assert!(plain.valid());
        assert!(
            !serde_json::to_value(&plain)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("model")
        );
        for (what, broken) in [
            (
                "no mode",
                AgentOption {
                    auth: vec![],
                    ..option()
                },
            ),
            (
                "a mode twice",
                AgentOption {
                    auth: vec![AuthMode::Env, AuthMode::Env],
                    ..option()
                },
            ),
            (
                "a default outside the list",
                AgentOption {
                    model: Some("haiku".into()),
                    ..option()
                },
            ),
            (
                "a default without a list",
                AgentOption {
                    models: vec![],
                    ..option()
                },
            ),
            (
                "revision 0",
                AgentOption {
                    profile_revision: 0,
                    ..option()
                },
            ),
            (
                "a profile id out of its form",
                AgentOption {
                    profile_id: "a b".into(),
                    ..option()
                },
            ),
        ] {
            assert!(!broken.valid(), "{what}");
        }
        let all = AgentOption {
            auth: vec![AuthMode::Env, AuthMode::Oauth, AuthMode::None],
            ..option()
        };
        assert!(all.valid());
        let credentials = AgentOption {
            auth: vec![AuthMode::Credentials, AuthMode::Oauth],
            ..option()
        };
        assert!(credentials.valid());
        assert_eq!(
            serde_json::to_value(&credentials).unwrap()["auth"],
            json!(["credentials", "oauth"])
        );
        assert!(options_valid(&[option(), plain.clone()]));
        assert!(!options_valid(&[option(), option()]), "a profile twice");
        for value in [
            json!({"profile_id": "p", "profile_revision": 1, "auth": ["none"], "models": [], "model": null}),
            json!({"profile_id": "p", "profile_revision": 1, "auth": ["none"]}),
            json!({"profile_id": "p", "profile_revision": 1, "auth": ["native"], "models": []}),
            json!({"profile_id": "p", "profile_revision": 1, "auth": ["none"], "models": [], "label": "x"}),
        ] {
            assert!(
                serde_json::from_value::<AgentOption>(value.clone()).is_err(),
                "{value}"
            );
        }
    }

    fn open(provider: Provider, url: &str, domain: &str) -> SignIn {
        SignIn {
            provider,
            state: SignInState::Open,
            kinds: None,
            url: Some(url.into()),
            domain: Some(domain.into()),
            code: Some(match provider {
                Provider::Claude => CodeEntry::Required,
                Provider::Codex => CodeEntry::None,
            }),
            user_code: (provider == Provider::Codex).then(|| "ABCD-EFGH".into()),
            expires_at: 1_765_560_000_000,
        }
    }

    fn report(check: AuthCheck, refusal: Option<Refusal>, sign_in: Option<SignIn>) -> LaunchReport {
        LaunchReport {
            request_id: REQUEST.into(),
            auth: ReportAuth {
                mode: AuthMode::Oauth,
                check,
            },
            model: Some("sonnet".into()),
            refusal,
            sign_in,
        }
    }

    #[test]
    fn a_report_carries_a_refusal_or_a_sign_in_only_with_its_check() {
        let claude = open(
            Provider::Claude,
            "https://claude.ai/oauth/authorize?x=1",
            "claude.ai",
        );
        assert!(claude.valid());
        assert_eq!(
            serde_json::to_value(&claude).unwrap(),
            json!({"provider": "claude", "state": "open", "url": "https://claude.ai/oauth/authorize?x=1",
                "domain": "claude.ai", "code": "required", "expires_at": 1_765_560_000_000u64})
        );
        assert!(report(AuthCheck::SignedIn, None, None).valid());
        assert!(report(AuthCheck::SigningIn, None, Some(claude.clone())).valid());
        assert!(report(AuthCheck::Refused, Some(Refusal::NoKey), None).valid());
        for (what, broken) in [
            (
                "signing in without a sign-in",
                report(AuthCheck::SigningIn, None, None),
            ),
            (
                "a sign-in while signed in",
                report(AuthCheck::SignedIn, None, Some(claude.clone())),
            ),
            (
                "refused without a refusal",
                report(AuthCheck::Refused, None, None),
            ),
            (
                "a refusal while pending",
                report(AuthCheck::Pending, Some(Refusal::SignInExpired), None),
            ),
            (
                "a bad model",
                LaunchReport {
                    model: Some("a b".into()),
                    ..report(AuthCheck::Key, None, None)
                },
            ),
            (
                "a request id out of its form",
                LaunchReport {
                    request_id: "launch-1".into(),
                    ..report(AuthCheck::Key, None, None)
                },
            ),
        ] {
            assert!(!broken.valid(), "{what}");
        }
        let none = LaunchReport {
            auth: ReportAuth {
                mode: AuthMode::None,
                check: AuthCheck::NotChecked,
            },
            model: None,
            ..report(AuthCheck::NotChecked, None, None)
        };
        assert!(none.valid());
        assert_eq!(
            serde_json::to_value(&none).unwrap(),
            json!({"request_id": REQUEST, "auth": {"mode": "none", "check": "not_checked"}})
        );
        let base = serde_json::to_value(report(AuthCheck::Key, None, None)).unwrap();
        for edit in [
            (|r: &mut Value| r["auth"]["mode"] = json!("default")) as fn(&mut Value),
            |r| r["auth"]["check"] = json!("checked"),
            |r| r["model"] = Value::Null,
            |r| r["refusal"] = Value::Null,
            |r| r["auth"]["refusal"] = json!("no_key"),
            |r| r["note"] = json!("x"),
        ] {
            let mut r = base.clone();
            edit(&mut r);
            assert!(
                serde_json::from_value::<LaunchReport>(r.clone()).is_err(),
                "{r}"
            );
        }
    }

    #[test]
    fn a_sign_in_shows_each_field_in_its_state_only() {
        let codex = open(
            Provider::Codex,
            "https://auth.openai.com/codex/device",
            "auth.openai.com",
        );
        assert!(codex.valid());
        let choose = SignIn {
            provider: Provider::Claude,
            state: SignInState::Choose,
            kinds: Some(vec![
                SignInKind::Claudeai,
                SignInKind::Console,
                SignInKind::Sso,
            ]),
            url: None,
            domain: None,
            code: None,
            user_code: None,
            expires_at: 1,
        };
        assert!(choose.valid());
        let opening = SignIn {
            state: SignInState::Opening,
            kinds: None,
            ..choose.clone()
        };
        assert!(opening.valid());
        assert!(
            SignIn {
                state: SignInState::Verifying,
                ..opening.clone()
            }
            .valid()
        );
        let claude = open(
            Provider::Claude,
            "https://platform.claude.com/oauth",
            "platform.claude.com",
        );
        assert!(claude.valid());
        for (what, broken) in [
            (
                "choose without kinds",
                SignIn {
                    kinds: None,
                    ..choose.clone()
                },
            ),
            (
                "choose with no kind",
                SignIn {
                    kinds: Some(vec![]),
                    ..choose.clone()
                },
            ),
            (
                "a kind twice",
                SignIn {
                    kinds: Some(vec![SignInKind::Sso, SignInKind::Sso]),
                    ..choose.clone()
                },
            ),
            (
                "Codex never chooses",
                SignIn {
                    provider: Provider::Codex,
                    ..choose.clone()
                },
            ),
            (
                "kinds outside choose",
                SignIn {
                    kinds: Some(vec![SignInKind::Claudeai]),
                    ..opening.clone()
                },
            ),
            (
                "a link before it is open",
                SignIn {
                    url: Some("https://claude.ai/x".into()),
                    domain: Some("claude.ai".into()),
                    ..opening.clone()
                },
            ),
            (
                "a code entry before it is open",
                SignIn {
                    code: Some(CodeEntry::Required),
                    ..opening.clone()
                },
            ),
            (
                "open without a url",
                SignIn {
                    url: None,
                    ..claude.clone()
                },
            ),
            (
                "open without a domain",
                SignIn {
                    domain: None,
                    ..claude.clone()
                },
            ),
            (
                "open without a code entry",
                SignIn {
                    code: None,
                    ..claude.clone()
                },
            ),
            (
                "the url's host isn't the domain",
                open(
                    Provider::Claude,
                    "https://console.anthropic.com/x",
                    "claude.ai",
                ),
            ),
            (
                "a lookalike host",
                open(
                    Provider::Claude,
                    "https://claude.ai.example.com/x",
                    "claude.ai",
                ),
            ),
            (
                "userinfo",
                open(
                    Provider::Claude,
                    "https://claude.ai@evil.example/x",
                    "claude.ai",
                ),
            ),
            (
                "a port",
                open(Provider::Claude, "https://claude.ai:8443/x", "claude.ai"),
            ),
            (
                "http",
                open(Provider::Claude, "http://claude.ai/x", "claude.ai"),
            ),
            (
                "upper-case scheme",
                open(Provider::Claude, "HTTPS://claude.ai/x", "claude.ai"),
            ),
            (
                "a space",
                open(Provider::Claude, "https://claude.ai/a b", "claude.ai"),
            ),
            (
                "another provider's domain",
                open(
                    Provider::Claude,
                    "https://auth.openai.com/x",
                    "auth.openai.com",
                ),
            ),
            (
                "a domain on no list",
                open(Provider::Codex, "https://example.com/x", "example.com"),
            ),
            (
                "a user code with code required",
                SignIn {
                    user_code: Some("ABCD".into()),
                    ..claude.clone()
                },
            ),
            (
                "code none without a user code",
                SignIn {
                    user_code: None,
                    ..codex.clone()
                },
            ),
            (
                "a user code with a space",
                SignIn {
                    user_code: Some("AB CD".into()),
                    ..codex.clone()
                },
            ),
            (
                "a long user code",
                SignIn {
                    user_code: Some("A".repeat(65)),
                    ..codex.clone()
                },
            ),
            (
                "an unsafe expiry",
                SignIn {
                    expires_at: MAX_SAFE_INTEGER + 1,
                    ..codex.clone()
                },
            ),
        ] {
            assert!(!broken.valid(), "{what}");
        }
        assert!(
            open(
                Provider::Claude,
                &format!("https://claude.ai/{}", "a".repeat(MAX_URL_BYTES - 18)),
                "claude.ai"
            )
            .valid()
        );
        assert!(
            !open(
                Provider::Claude,
                &format!("https://claude.ai/{}", "a".repeat(MAX_URL_BYTES - 17)),
                "claude.ai"
            )
            .valid()
        );
        assert_eq!(url_host("https://claude.ai"), Some("claude.ai"));
        assert_eq!(url_host("https://claude.ai?x"), Some("claude.ai"));
        assert_eq!(url_host("https:///x"), None);
    }

    #[test]
    fn sign_in_actions_carry_only_their_own_field() {
        let code = SignInCode("abc#def_123".into());
        assert!(sign_in_action_valid(
            SignInAction::Start,
            Some(SignInKind::Claudeai),
            None
        ));
        assert!(sign_in_action_valid(SignInAction::Code, None, Some(&code)));
        assert!(sign_in_action_valid(SignInAction::Cancel, None, None));
        assert!(!sign_in_action_valid(SignInAction::Start, None, None));
        assert!(!sign_in_action_valid(
            SignInAction::Start,
            Some(SignInKind::Sso),
            Some(&code)
        ));
        assert!(!sign_in_action_valid(SignInAction::Code, None, None));
        assert!(!sign_in_action_valid(
            SignInAction::Code,
            Some(SignInKind::Sso),
            Some(&code)
        ));
        assert!(!sign_in_action_valid(
            SignInAction::Cancel,
            Some(SignInKind::Sso),
            None
        ));
        assert!(!sign_in_action_valid(
            SignInAction::Cancel,
            None,
            Some(&code)
        ));
        for bad in ["", "a b", "a\tb", "a\u{a0}b", "a\u{7f}", "a\u{85}b"] {
            assert!(!SignInCode(bad.into()).valid(), "{bad:?}");
        }
        assert!(SignInCode("x".repeat(MAX_SIGN_IN_CODE_BYTES)).valid());
        assert!(!SignInCode("x".repeat(MAX_SIGN_IN_CODE_BYTES + 1)).valid());
        assert_eq!(format!("{code:?}"), "SignInCode(..)");
    }
}
