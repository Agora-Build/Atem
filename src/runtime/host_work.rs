//! Host-approved launch profiles, directed-work routes and durable outcomes.
use anyhow::{Context, Result, anyhow, bail};
use atem_client::principal::{Authority, Need, Op};
use atem_client::session::agent_options;
use atem_client::session::host_work::{
    ContextKind, ContextSnapshot, DIRECT_ROUTE, DIRECT_ROUTE_LABEL, DIRECT_ROUTE_PROFILE_ID,
    DIRECT_ROUTE_REVISION, HostTarget, LaunchState, LaunchStatus, ProfileInfo, WorkState,
    WorkStatus, WorkTask,
};
use atem_client::session::messages::{Delivery, Message, MessageReceipt, RecipientReceipt};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::OpenOptions;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use super::adopt::SpawnRequest;
use super::agent_auth::{AuthMode, ModeEnv};
use super::delegated::details::DEADLINE_PASSED_OUTCOME_UNKNOWN;
use super::protocol::LaunchEnv;
use super::test_hooks::HostFeatures;

pub const CONFIG_FILE: &str = "runtime.toml";
/// The records of each table (`TRACKED`) open at once (`open_records`): a
/// record closed a day after it settled past its deadline
/// (`Store::drop_payloads`) is kept but no longer counts.
pub const MAX_RECORDS: usize = 4096;
/// Unfinished tasks (`UNFINISHED`): those that hold, or wait for, a place in
/// their session's queue. A task awaiting its result or with an unknown
/// outcome is not counted: `MAX_RECORDS` and its expiry bound it.
pub const MAX_QUEUED: usize = 256;
const UNFINISHED: &str =
    "SELECT count(*) FROM work WHERE state IN ('queued','blocked','submitting','submitted')";
/// The detail of a task that was still awaiting its result at its deadline.
pub const EXPIRED_AWAITING: &str = "expired awaiting a result";
/// The detail of a task whose outcome was still unknown at its deadline.
pub const EXPIRED_UNKNOWN: &str = "expired with its outcome unknown";
/// The detail of a task completed with an explicit result: its sender's
/// `work_complete`, or a `done` resolution (`work_resolve`, design I.4.6).
pub const RESULT_PUBLISHED: &str = "explicit correlated result published";
/// A task whose sender's authorization (a service or browser grant) expired
/// since it was accepted: a renewal or a new grant never revives it.
pub const AUTHORIZATION_EXPIRED: &str = "sender's authorization expired";
/// The detail of a launch found `starting` at a start whose workspace (one
/// it was creating) never got ready: nothing was spawned.
pub const NEVER_READY: &str = "its workspace was never ready; nothing was started";
/// The detail of a launch found `starting` at a start while it waited for
/// its agent's sign-in (designs/agent-auth.md §4): that sign-in ended with
/// the runtime, nothing was spawned (the bridge's detail for a sign-in that
/// ends `sign_in_failed`).
const SIGN_IN_ENDED_AT_START: &str = "the agent's sign-in ended (sign_in_failed)";
/// The detail of a launch found `starting` at a start whose workspace (one
/// it created) was ready but which was never handed to the launcher (it
/// waited for its sender, its scope's comparison or its class): nothing was
/// spawned.
pub const NOT_HANDED: &str = "its workspace was ready, but it never started; nothing was started";
/// The detail of a task whose record this build can't read
/// (`Store::fail_unreadable`).
pub const RECORD_UNREADABLE: &str = "record unreadable";

/// The only `runtime.toml` version this build reads
/// (designs/agent-workspaces.md §2): profiles name no directory, launches
/// go into workspaces under `[workspaces] roots`.
pub const CONFIG_VERSION: u8 = 2;

/// Where an unsupported `runtime.toml` is explained (the design's §2, at
/// the repository: a user's install has no source tree).
const CONFIG_DESIGN: &str =
    "see https://github.com/Agora-Build/Atem/blob/main/designs/agent-workspaces.md (§2)";

#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u8,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub delegated: Delegated,
    #[serde(default)]
    pub host_senders: HostSenders,
    #[serde(default)]
    pub instance: Instance,
    #[serde(default)]
    pub collab: Collab,
    /// The owner's bounds on workspaces (required: `roots`).
    #[serde(default)]
    pub workspaces: WorkspacesConfig,
    /// What Atem may clone into a new workspace.
    #[serde(default)]
    pub repos: Vec<RepoConfig>,
    #[serde(default)]
    pub profiles: Vec<Profile>,
    #[serde(default)]
    pub routes: Vec<Route>,
}

/// `[workspaces]` (designs/agent-workspaces.md §2): every workspace lives
/// under one of `roots`, new ones too.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WorkspacesConfig {
    /// As configured: absolute, or `~`/`~/…` (this user's home). Required,
    /// at least one; checked on disk while hosting is on
    /// ([`Config::roots`]).
    pub roots: Vec<String>,
    /// Idle days before an Atem-made Git workspace expires; 0: never.
    pub idle_days: u32,
    /// The most workspaces Atem makes.
    pub max: u32,
    /// No new workspace below this much free disk, in GB.
    pub min_free_gb: u32,
}

impl Default for WorkspacesConfig {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            idle_days: 14,
            max: 64,
            min_free_gb: 10,
        }
    }
}

/// `[[repos]]` (designs/agent-workspaces.md §2): a repo Atem may clone
/// into a new workspace, from `url`, at the refs `refs` allows.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoConfig {
    /// Its project key (the normalized `origin`, `github.com/org/repo`).
    pub repo: String,
    /// How to clone it, with the host's own Git credentials.
    pub url: String,
    /// Branch and tag name patterns ([`ref_allowed`]).
    #[serde(default = "every_ref")]
    pub refs: Vec<String>,
    /// Whether a clone's own agent configuration is loaded.
    #[serde(default)]
    pub agent_config: bool,
}

fn every_ref() -> Vec<String> {
    vec!["*".into()]
}

/// Whether a branch or tag named `name` is one `patterns` allow
/// (`[[repos]].refs`): an exact name; `prefix/*`, any name under the
/// prefix at any depth (not the prefix itself); `*`, every name.
pub fn ref_allowed(patterns: &[String], name: &str) -> bool {
    patterns.iter().any(|pattern| {
        pattern == "*"
            || match pattern.strip_suffix("/*") {
                Some(prefix) => name
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.len() > 1 && rest.starts_with('/')),
                None => pattern == name,
            }
    })
}

/// `[delegated]`: the opt-in for delegated host work alone (design Part
/// I), without host senders (the owner's decision, 2026-12-13); default
/// off, read only at a runtime's start ([`startup`]).
#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Delegated {
    /// As written: `[host_senders] enabled = true` implies it, so an
    /// explicit `false` beside that is refused, an absent key isn't.
    pub enabled: Option<bool>,
}

#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HostSenders {
    pub enabled: bool,
}

#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Instance {
    #[serde(default)]
    pub labels: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Collab {
    pub send: bool,
    pub per_hour: u32,
    pub per_workflow: u32,
    pub result_timeout: String,
}

impl Default for Collab {
    fn default() -> Self {
        Self {
            send: false,
            per_hour: 30,
            per_workflow: 8,
            result_timeout: "30m".into(),
        }
    }
}

/// What the runtime says (`runtime.log`) and `atem status` shows when
/// `runtime.toml` doesn't load (`error`, from [`Config::load`]): hosting is
/// off until it is fixed. The file is named once: an error that names it
/// already isn't prefixed again.
pub fn refused_text(error: &anyhow::Error) -> String {
    let why = format!("{error:#}");
    let why = if why.contains(CONFIG_FILE) {
        why
    } else {
        format!("{CONFIG_FILE}: {why}")
    };
    format!("{why}; agent hosting is off until it is fixed (`atem runtime check`)")
}

/// Configuration and CLI durations have the same bounded seconds/minutes/hours syntax.
pub fn duration_ms(text: &str) -> Option<u64> {
    let (number, unit) = text.split_at_checked(text.len().checked_sub(1)?)?;
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let multiplier = match unit {
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        _ => return None,
    };
    number
        .parse::<u64>()
        .ok()?
        .checked_mul(multiplier)
        .filter(|ms| (1_000..=86_400_000).contains(ms))
}

impl Collab {
    pub fn result_timeout_ms(&self) -> u64 {
        duration_ms(&self.result_timeout).expect("validated collaboration timeout")
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteLaunch {
    #[default]
    Off,
    OnMessage,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoReport {
    #[default]
    Status,
    FinalMessage,
}

pub fn label_problem(label: &str, owner: bool) -> Option<String> {
    let prefixes: &[&str] = if owner {
        &["project:", "tag:"]
    } else {
        &["self:"]
    };
    let Some(name) = prefixes
        .iter()
        .find_map(|prefix| label.strip_prefix(prefix))
    else {
        return Some(
            if owner {
                "owner labels are project: or tag:"
            } else {
                "agent labels are self:"
            }
            .into(),
        );
    };
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        Some("names are 1-32 of a-z, 0-9 and -".into())
    } else {
        None
    }
}

fn labels_problem(labels: &[String]) -> Option<String> {
    if labels.len() > 64 {
        return Some("at most 64 labels".into());
    }
    labels
        .iter()
        .find_map(|label| label_problem(label, true).map(|p| format!("label {label:?}: {p}")))
}

/// What is wrong with a route's `paths`, if anything: at most 64, each a
/// path relative to a root that a request could name (no leading `/`, no
/// `.` or `..`, no empty or hidden component: a workspace under a hidden
/// directory is never a session's or a launch's,
/// [`Roots::locate`](super::workspaces::Roots::locate)), listed once.
fn paths_problem(paths: &[String]) -> Option<String> {
    if paths.len() > 64 {
        return Some("at most 64 paths".into());
    }
    let mut seen = BTreeSet::new();
    paths.iter().find_map(|path| {
        if !atem_client::session::workspace::request_path_ok(path, false) {
            Some(format!(
                "paths: {path:?} must be a path relative to a workspace root (no leading `/`, no \
                 `.` or `..`, no empty or hidden component); {CONFIG_DESIGN}"
            ))
        } else if !seen.insert(path.as_str()) {
            Some(format!("paths: {path:?} is listed twice"))
        } else {
            None
        }
    })
}

/// How to launch an agent (designs/agent-workspaces.md §2): its provider,
/// arguments and environment. Where it works is its launch's workspace.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub id: String,
    pub revision: u64,
    pub label: String,
    pub provider: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Explicitly approved principals, including the kind prefix; none: the
    /// paired Astation (`Config::load`).
    #[serde(default)]
    pub principals: Vec<String>,
    #[serde(default)]
    pub env_names: Vec<String>,
    /// Private JSON object of environment names to values, or a dotenv
    /// file when its name ends in `.env` and it doesn't begin with `{`.
    /// Never sourced.
    pub env_file: Option<PathBuf>,
    /// Sign-in modes a launch may choose, the first the default
    /// (designs/agent-auth.md §1); none: `none` only.
    pub auth: Option<Vec<String>>,
    /// The default model.
    pub model: Option<String>,
    /// The models a launch may pick and a session may switch to.
    pub models: Option<Vec<String>>,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub id: String,
    pub revision: u64,
    pub profile_id: String,
    /// None: the paired Astation (`Config::load`).
    #[serde(default)]
    pub principals: Vec<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    /// Root-relative path prefixes its sessions' workspaces must be under;
    /// none: any workspace (designs/agent-workspaces.md §6).
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub launch: RouteLaunch,
    #[serde(default)]
    pub results: bool,
    #[serde(default)]
    pub auto_report: AutoReport,
}

impl Route {
    /// Whether a workspace at `path` (relative to its root) is one this
    /// route covers: any, without `paths`; else one at or under one of
    /// them, by component (`proj-a` covers `proj-a/x`, not `proj-ab`).
    pub fn covers_path(&self, path: &str) -> bool {
        self.paths.is_empty()
            || self.paths.iter().any(|prefix| {
                path == prefix
                    || path
                        .strip_prefix(prefix.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            })
    }

    /// The directory a launch on message uses when the send names none:
    /// the route's one `paths` entry, under the first root where it is an
    /// existing directory (designs/agent-workspaces.md §6); none with no
    /// entry or several.
    pub fn launch_path(&self) -> Option<&str> {
        match self.paths.as_slice() {
            [only] => Some(only),
            _ => None,
        }
    }
}

/// The profile revision a `direct` task is recorded with
/// (designs/task-results.md §2.3): `direct` names no profile of
/// `runtime.toml`, so no edit of the file moves it.
pub const DIRECT_PROFILE_REVISION: u64 = 1;

/// Why no route or profile of `runtime.toml` may be `direct`
/// (designs/task-results.md §2.5): the id is the implied route's, and its
/// `profile_id` in a `routes` result.
const DIRECT_RESERVED: &str = "the id is reserved for native members' tasks";

/// The route a `work_enqueue` task names (designs/task-results.md §2.3):
/// one of `runtime.toml`'s with its profile, or `direct`, the implied route
/// of a native member holding `control` (every live session, no profile;
/// owner decision 2026-12-13, agreed with Astation, #120 7689758065). Every
/// check of a task's route takes it from [`Config::task_route`], so none
/// misses `direct`: the bridge's consent, matching and `host_routes`,
/// [`Config::route_changed_as`] and the delegated start check's condition
/// 6. Messages, local collaboration and host senders name `runtime.toml`'s
/// routes only ([`Config::route`]: `direct` is none of them).
#[derive(Clone, Copy)]
pub enum TaskRoute<'c> {
    Configured(&'c Route, &'c Profile),
    Direct,
}

impl TaskRoute<'_> {
    pub fn id(&self) -> &str {
        match self {
            Self::Configured(route, _) => &route.id,
            Self::Direct => DIRECT_ROUTE,
        }
    }

    pub fn revision(&self) -> u64 {
        match self {
            Self::Configured(route, _) => route.revision,
            Self::Direct => DIRECT_ROUTE_REVISION,
        }
    }

    /// Its profile's id, as a task records it and a `routes` result names
    /// it: `direct` for the implied route.
    pub fn profile_id(&self) -> &str {
        match self {
            Self::Configured(_, profile) => &profile.id,
            Self::Direct => DIRECT_ROUTE_PROFILE_ID,
        }
    }

    pub fn profile_revision(&self) -> u64 {
        match self {
            Self::Configured(_, profile) => profile.revision,
            Self::Direct => DIRECT_PROFILE_REVISION,
        }
    }

    /// Its label in a `routes` result: its profile's, or `Any session`.
    pub fn label(&self) -> &str {
        match self {
            Self::Configured(_, profile) => &profile.label,
            Self::Direct => DIRECT_ROUTE_LABEL,
        }
    }
}

fn principal_ok(principal: &str) -> bool {
    ["member:", "service:", "browser:"].iter().any(|prefix| {
        principal
            .strip_prefix(prefix)
            .is_some_and(atem_client::session::wire::is_opaque_id)
    })
}

/// What is wrong with a profile's or route's principals (after the paired
/// Astation filled an empty list), if anything. Route consent is retained
/// while host senders are disabled. Profiles only take member principals.
fn principals_problem(principals: &[String], route: bool) -> Option<String> {
    use super::delegated::host_senders::Consent;
    if principals.is_empty() {
        return Some(
            "no principals: list them, or pair with Astation (`atem pair`) so the paired \
             Astation is the default"
                .into(),
        );
    }
    if principals.len() > 64 {
        return Some("at most 64 principals".into());
    }
    principals.iter().find_map(|p| {
        if principal_ok(p) || route && p.as_str() == "local" {
            return None;
        }
        if route && let Some(consent) = Consent::parse(p) {
            return consent.err().map(|why| format!("`{p}`: {why}"));
        }
        Some(format!(
            "`{p}` is not a principal: use {} (`atem runtime check` lists them)",
            match route {
                true => {
                    "`member:<id>`, `service:<id>`, `browser:<id>`, `local` (this runtime's own \
                     agents), `project:<name>` or `host:<host_id>` (host senders)"
                }
                false => "`member:<id>`, `service:<id>` or `browser:<id>`",
            }
        ))
    })
}

/// `member:<id>` of the Astation the profile at `dir` is paired with (its
/// current binding), the default launch principal.
fn paired_member(dir: &Path) -> Option<String> {
    let paths = crate::paths::ProfilePaths::in_dir(dir).pairing;
    crate::records::PairingRecord::load(&paths)
        .ok()
        .flatten()
        .filter(|r| r.binding.is_some())
        .map(|r| format!("member:{}", r.astation_id))
}

/// A profile's or route's revision a client can name: from 1 to 2^53 − 1,
/// the largest integer every reader takes (host-work-v1 §1); `host_profiles`,
/// `host_routes`, `host_launch` and `work_enqueue` carry it.
fn revision_ok(revision: u64) -> bool {
    (1..=atem_client::canonical::MAX_SAFE_INTEGER).contains(&revision)
}

const REVISION_RULE: &str = "revision must be 1 to 9007199254740991 (2^53 - 1)";

/// The parser's own reason and line; never the file's text.
fn schema_error(text: &str, error: &toml::de::Error) -> anyhow::Error {
    match error.span() {
        Some(span) => {
            let line = text[..span.start.min(text.len())].matches('\n').count() + 1;
            anyhow!("invalid runtime.toml (line {line}): {}", error.message())
        }
        None => anyhow!("invalid runtime.toml: {}", error.message()),
    }
}

/// Why this build doesn't support `runtime.toml` as read (`table`, any
/// TOML), naming the field: another `version` than
/// [`CONFIG_VERSION`] (no shim, no migration: the owner rewrites the file),
/// or a profile's `cwd` or `project`, which version 2 moved to workspaces.
fn version_problem(version: Option<&toml::Value>) -> Option<String> {
    let version = match version {
        None => return Some(format!("runtime.toml needs `version = {CONFIG_VERSION}`")),
        Some(toml::Value::Integer(v)) => *v,
        Some(_) => return Some("runtime.toml's `version` must be an integer".into()),
    };
    (version != i64::from(CONFIG_VERSION)).then(|| {
        format!(
            "runtime.toml version {version} isn't supported: this build reads version \
             {CONFIG_VERSION}, where profiles name no directory and launches go into workspaces \
             under `[workspaces] roots`; rewrite the file (Atem never does)"
        )
    })
}

fn unsupported(table: &toml::Table) -> Result<()> {
    if let Some(problem) = version_problem(table.get("version")) {
        bail!("{problem}; {CONFIG_DESIGN}");
    }
    let profiles = table
        .get("profiles")
        .and_then(toml::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    for profile in profiles.iter().filter_map(toml::Value::as_table) {
        for field in ["cwd", "project"] {
            if profile.contains_key(field) {
                let id = profile
                    .get("id")
                    .and_then(toml::Value::as_str)
                    .unwrap_or("?");
                bail!(
                    "profile `{id}`: `{field}` isn't supported in version {CONFIG_VERSION}: a \
                     profile names no directory; a launch names its workspace under \
                     `[workspaces] roots`; {CONFIG_DESIGN}"
                );
            }
        }
    }
    Ok(())
}

/// What is wrong with `[workspaces]` and `[[repos]]`, if anything: the
/// roots' form (their place on disk is [`Config::roots`]'), the repos'
/// keys, URLs and ref patterns, within the bounds the wire carries.
fn bounds_problem(workspaces: &WorkspacesConfig, repos: &[RepoConfig]) -> Option<String> {
    use atem_client::session::workspace::{
        MAX_REF_PATTERNS, MAX_REPOS, MAX_ROOTS, is_repo_key, ref_pattern_ok, root_ok,
    };
    let roots = &workspaces.roots;
    if roots.is_empty() {
        return Some(
            "[workspaces]: roots must list at least one directory every workspace lives under"
                .into(),
        );
    }
    if roots.len() > MAX_ROOTS {
        return Some(format!("[workspaces]: at most {MAX_ROOTS} roots"));
    }
    let mut seen = BTreeSet::new();
    for root in roots {
        let form = root_ok(root)
            && (root.starts_with('/') || root == "~" || root.starts_with("~/"))
            && !root.split('/').any(|c| c == "." || c == "..");
        if !form {
            return Some(format!(
                "[workspaces]: root {root:?} must be an absolute path or `~/…`, with no `.` or \
                 `..` component"
            ));
        }
        if !seen.insert(root.as_str()) {
            return Some(format!("[workspaces]: root {root:?} is listed twice"));
        }
    }
    if repos.len() > MAX_REPOS {
        return Some(format!("at most {MAX_REPOS} repos"));
    }
    let mut keys = BTreeSet::new();
    for r in repos {
        let problem = if !is_repo_key(&r.repo) {
            Some(
                "repo must be a project key, `<host>/<path>` in lowercase with no scheme or \
                 user (as `github.com/your-org/repo`)"
                    .to_string(),
            )
        } else if !keys.insert(r.repo.as_str()) {
            Some("repo is listed twice".into())
        } else if r.url.trim().is_empty() || r.url.chars().any(char::is_control) {
            Some("url must name where to clone it from".into())
        } else if r.refs.is_empty() || r.refs.len() > MAX_REF_PATTERNS {
            Some(format!(
                "refs must list 1 to {MAX_REF_PATTERNS} patterns (`*` allows every branch and tag)"
            ))
        } else {
            // Each of the wire's form, each once (`RepoBound::valid`).
            let mut patterns = BTreeSet::new();
            r.refs.iter().find_map(|p| {
                if !ref_pattern_ok(p) {
                    Some(format!(
                        "ref pattern {p:?} must be a branch or tag name, `<prefix>/*` or `*` (no \
                         leading `-`, no `..`, no other `*`)"
                    ))
                } else if !patterns.insert(p.as_str()) {
                    Some(format!("ref pattern {p:?} is listed twice"))
                } else {
                    None
                }
            })
        };
        if let Some(problem) = problem {
            return Some(format!("repo `{}`: {problem}", r.repo));
        }
    }
    None
}

fn private_read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::getuid() }
        || meta.mode() & 0o077 != 0
        || meta.len() > limit
    {
        bail!(
            "{} must be a bounded regular file owned by this user with mode 0600",
            path.display()
        );
    }
    let mut bytes = Vec::new();
    file.by_ref().take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        bail!("file exceeds size limit");
    }
    Ok(bytes)
}

impl Config {
    /// The private configuration at `dir`.
    pub fn load(dir: &Path) -> Result<Self> {
        Self::load_checked(dir).map(|(config, _)| config)
    }

    /// [`Config::load`], with the roots it checked on disk (an enabled
    /// host's), so a caller needn't check them again.
    pub fn load_checked(dir: &Path) -> Result<(Self, Option<super::workspaces::Roots>)> {
        let path = dir.join(CONFIG_FILE);
        let bytes = match private_read(&path, 256 * 1024) {
            Ok(bytes) => bytes,
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                return Ok((Self::default(), None));
            }
            Err(e) => return Err(e).context("reading host configuration"),
        };
        let text = std::str::from_utf8(&bytes).context("runtime.toml is not UTF-8")?;
        // What this build doesn't support is named first, before the
        // strict reader's own reason (an unknown field) hides it.
        let table: toml::Table = toml::from_str(text).map_err(|e| schema_error(text, &e))?;
        unsupported(&table)?;
        let mut config: Self = toml::from_str(text).map_err(|e| schema_error(text, &e))?;
        config.inherit(paired_member(dir));
        config.validate()?;
        // An enabled host's roots are checked on disk (they must exist,
        // be this user's, have no symlinked component and not overlap).
        let roots = if config.enabled {
            Some(config.roots()?)
        } else {
            None
        };
        Ok((config, roots))
    }

    /// The roots as [`Roots`], checked on disk ([`Roots::new`]): an error
    /// names the root and points to the design.
    pub fn roots(&self) -> Result<super::workspaces::Roots> {
        super::workspaces::Roots::new(&self.workspaces.roots)
            .map_err(|e| anyhow!("[workspaces]: {e:#}; {CONFIG_DESIGN}"))
    }

    /// Profiles and routes that name no principals are open to `paired`,
    /// the paired Astation's member (none when not paired).
    fn inherit(&mut self, paired: Option<String>) {
        let default: Vec<String> = paired.into_iter().collect();
        for p in self.profiles.iter_mut().filter(|p| p.principals.is_empty()) {
            p.principals = default.clone();
        }
        for r in self.routes.iter_mut().filter(|r| r.principals.is_empty()) {
            r.principals = default.clone();
        }
    }

    /// Check the file's syntax and approvals independently of runtime features.
    pub fn validate(&self) -> Result<()> {
        use atem_client::session::wire::is_opaque_id;
        if let Some(problem) = version_problem(Some(&toml::Value::Integer(i64::from(self.version))))
        {
            bail!("{problem}; {CONFIG_DESIGN}");
        }
        if self.profiles.len() > 64 || self.routes.len() > 64 {
            bail!("runtime.toml holds at most 64 profiles and 64 routes");
        }
        if let Some(problem) = bounds_problem(&self.workspaces, &self.repos) {
            bail!("{problem}; {CONFIG_DESIGN}");
        }
        if let Some(problem) = labels_problem(&self.instance.labels) {
            bail!("[instance]: {problem}");
        }
        if self.collab.per_hour == 0 || self.collab.per_workflow == 0 {
            bail!("[collab]: per_hour and per_workflow must be at least 1");
        }
        if duration_ms(&self.collab.result_timeout).is_none() {
            bail!("[collab]: result_timeout must be 1s-24h, using s, m or h");
        }
        if self.delegated.enabled == Some(false) && self.host_senders.enabled {
            bail!(
                "[delegated] enabled = false contradicts [host_senders] enabled = true: host \
                 senders need delegated host work; set [delegated] enabled = true or remove it, \
                 or set [host_senders] enabled = false"
            );
        }
        let mut profiles = BTreeSet::new();
        for p in &self.profiles {
            let problem = if !is_opaque_id(&p.id) {
                Some("id must be 1-64 letters, digits, `.`, `_`, `:` or `-`".to_string())
            } else if p.id == DIRECT_ROUTE_PROFILE_ID {
                Some(format!("{DIRECT_RESERVED}; rename the profile"))
            } else if !profiles.insert(p.id.clone()) {
                Some("id is used by another profile".into())
            } else if !revision_ok(p.revision) {
                Some(REVISION_RULE.into())
            } else if !atem_client::session::host_work::is_label(&p.label) {
                Some("label must be 1-128 bytes with no control character".into())
            } else if !matches!(p.provider.as_str(), "claude" | "codex") {
                Some("provider must be `claude` or `codex`".into())
            } else if let Some(problem) = principals_problem(&p.principals, false) {
                Some(problem)
            } else if p.args.len() > super::protocol::MAX_ARGS
                || p.args.iter().map(String::len).sum::<usize>() > super::protocol::MAX_ARGS_BYTES
                || p.args.iter().any(|a| a.contains('\0'))
            {
                Some("args are too many or too long".into())
            } else if p.env_file.as_ref().is_some_and(|p| !p.is_absolute()) {
                Some("env_file must be an absolute path".into())
            } else if p.env_names.len() > 128
                || p.env_names
                    .iter()
                    .any(|n| n.is_empty() || n.contains(['=', '\0']))
            {
                Some("env_names must be at most 128 variable names".into())
            } else {
                super::agent_auth::profile_problem(p)
            };
            if let Some(problem) = problem {
                bail!("profile `{}`: {problem}", p.id);
            }
        }
        let mut routes = BTreeSet::new();
        for r in &self.routes {
            let problem = if !is_opaque_id(&r.id) {
                Some("id must be 1-64 letters, digits, `.`, `_`, `:` or `-`".to_string())
            } else if r.id == DIRECT_ROUTE {
                Some(format!("{DIRECT_RESERVED}; rename the route"))
            } else if !routes.insert(&r.id) {
                Some("id is used by another route".into())
            } else if !revision_ok(r.revision) {
                Some(REVISION_RULE.into())
            } else if !profiles.contains(&r.profile_id) {
                Some(format!("profile_id `{}` names no profile", r.profile_id))
            } else if r.launch == RouteLaunch::OnMessage
                && self
                    .profile(&r.profile_id)
                    .is_some_and(|p| p.provider != "claude")
            {
                // Codex reports nothing until a first prompt is typed in its
                // terminal, so a launched one would never become ready.
                Some("launch on message supports Claude Code profiles only for now".into())
            } else if let Some(problem) = labels_problem(&r.labels) {
                Some(problem)
            } else if let Some(problem) = paths_problem(&r.paths) {
                Some(problem)
            } else {
                principals_problem(&r.principals, true)
            };
            if let Some(problem) = problem {
                bail!("route `{}`: {problem}", r.id);
            }
        }
        Ok(())
    }

    /// The setting that opts in to delegated host work, as the start's line
    /// names it: `[delegated] enabled = true`, or `[host_senders] enabled =
    /// true`, which needs it (named where both are set, the wider one).
    fn opted_in_by(&self) -> Option<&'static str> {
        if self.host_senders.enabled {
            Some("runtime.toml [host_senders] enabled = true")
        } else if self.delegated.enabled == Some(true) {
            Some("runtime.toml [delegated] enabled = true")
        } else {
            None
        }
    }

    pub fn profile(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }
    pub fn route(&self, id: &str) -> Option<&Route> {
        self.routes.iter().find(|r| r.id == id)
    }

    /// The route a `work_enqueue` task names ([`TaskRoute`]): `direct`
    /// whatever the file holds (no route of it takes the id,
    /// [`Config::validate`]); else the route `id` with its profile; none
    /// when there is no such route, or its profile is gone.
    pub fn task_route(&self, id: &str) -> Option<TaskRoute<'_>> {
        if id == DIRECT_ROUTE {
            return Some(TaskRoute::Direct);
        }
        let route = self.route(id)?;
        let profile = self.profile(&route.profile_id)?;
        Some(TaskRoute::Configured(route, profile))
    }

    /// The route or profile approval a task was accepted under (`a`) is no
    /// longer this one: the route is gone or has another revision or
    /// profile, no longer names the task's principal, or its profile has
    /// another revision (host-work v1, and the delegated start check's
    /// condition 4). A profile names no project: a task's is its session's
    /// workspace's, fixed at launch.
    pub fn route_changed(&self, a: &Accepted) -> bool {
        self.route_changed_as(a, &a.principal)
    }

    /// [`Config::route_changed`], with `consent` the route principal the
    /// task was admitted under ([`WorkRecord::consent`]: its sender, or the
    /// `project:<name>` or `host:<host_id>` entry that admitted a host
    /// sender, design II.2.3) in place of the sender.
    ///
    /// A `direct` task (designs/task-results.md §2.3) changes with no edit
    /// of the file while its consent principal is a native member's
    /// (`member:`): a demotion is its sender's own check (a v1 task's
    /// `control_gen`, `sender's authority changed`; the delegated start
    /// check's ops, `sender's authorization narrowed`). Any other
    /// principal is a change: `direct` admits no one else.
    pub fn route_changed_as(&self, a: &Accepted, consent: &str) -> bool {
        let Some(route) = self.task_route(&a.route_id) else {
            return true;
        };
        let consents = match route {
            TaskRoute::Configured(route, _) => route.principals.iter().any(|p| p == consent),
            TaskRoute::Direct => consent.starts_with("member:"),
        };
        route.revision() != a.route_revision
            || !consents
            || route.profile_id() != a.profile_id
            || route.profile_revision() != a.profile_revision
    }
}

impl Profile {
    pub fn permits(&self, authority: &Authority) -> bool {
        authority.allows(Need::Op(Op::Launch))
            && authority
                .scope
                .as_ref()
                .is_none_or(|s| s.sessions.is_none())
            && self.principals.contains(&authority.name())
    }

    pub fn info(&self) -> ProfileInfo {
        ProfileInfo {
            id: self.id.clone(),
            revision: self.revision,
            label: self.label.clone(),
            provider: self.provider.clone(),
        }
    }

    /// Its modes and models as `host_agent_options` lists them
    /// (designs/agent-auth.md §3): the modes in its order, `["none"]`
    /// without `auth`; the models offered; the default model (one of them).
    pub fn agent_option(&self) -> agent_options::AgentOption {
        let models = self.models_offered();
        agent_options::AgentOption {
            profile_id: self.id.clone(),
            profile_revision: self.revision,
            auth: self.auth_modes(),
            model: self.model.clone().filter(|m| models.contains(m)),
            models,
        }
    }

    /// The mode and model a launch that names neither runs with: the first
    /// mode and `model`.
    pub fn launch_defaults(&self) -> (AuthMode, Option<String>) {
        (
            self.auth_mode(None).unwrap_or(AuthMode::None),
            self.model.clone(),
        )
    }

    /// The launch environment this profile approves: the runtime's basic
    /// variables, then its `env_names` from the runtime's own environment,
    /// then its `env_file`'s values (only names it approves). This is mode
    /// `none`'s; [`Profile::launch_env`] gives each mode's.
    pub fn env(&self) -> Result<LaunchEnv> {
        self.env_with(|name| std::env::var(name).ok())
    }

    /// [`Profile::env`] with `var` for the runtime's environment.
    pub(super) fn env_with(&self, var: impl Fn(&str) -> Option<String>) -> Result<LaunchEnv> {
        let mut env = BTreeMap::new();
        for name in [
            "HOME",
            "PATH",
            "USER",
            "LOGNAME",
            "SHELL",
            "LANG",
            "LC_ALL",
            "TERM",
            "TMPDIR",
            "XDG_RUNTIME_DIR",
            "XDG_CONFIG_HOME",
        ]
        .into_iter()
        .chain(self.env_names.iter().map(String::as_str))
        {
            if let Some(value) = var(name) {
                env.insert(name.to_owned(), value);
            }
        }
        if let Some(path) = &self.env_file {
            let bytes =
                private_read(path, 256 * 1024).context("reading profile environment file")?;
            let values = if super::dotenv::reads_as_dotenv(path, &bytes) {
                super::dotenv::parse_dotenv(&bytes, &self.env_names)?
            } else {
                let values: BTreeMap<String, String> =
                    serde_json::from_slice(&bytes).map_err(|_| {
                        anyhow!("profile environment file must be a JSON object of string values")
                    })?;
                if values.keys().any(|name| !self.env_names.contains(name)) {
                    bail!("profile environment file contains an unapproved variable name");
                }
                values
            };
            env.extend(values);
        }
        let env = LaunchEnv(env.into_iter().collect());
        crate::session::check_env(&env.to_os())
            .map_err(|_| anyhow!("profile environment is invalid or too large"))?;
        // The arguments it puts first follow `args`' model rule
        // (designs/agent-auth.md §1).
        if let Some(problem) = super::agent_auth::env_args_problem(self, &env) {
            bail!("profile environment: {problem}");
        }
        Ok(env)
    }

    /// This profile launched in `dir` (its workspace's directory, resolved
    /// and checked by the launch, and again by its guard and its worker at
    /// the spawn boundary) as `session_id` with its defaults, its first
    /// sign-in mode and its `model` ([`Profile::launch_with`]): the worker
    /// request and the launch environment. An `env` launch without a key is
    /// refused (`no_key`); an `oauth` launch's checks don't run here.
    #[cfg(test)]
    pub fn launch_in(
        &self,
        dir: &Path,
        session_id: String,
        process_gen: String,
        no_repo_config: bool,
    ) -> Result<(SpawnRequest, LaunchEnv)> {
        let mode = self.auth_mode(None)?;
        let (request, env) = self.launch_with(
            dir,
            session_id,
            process_gen,
            no_repo_config,
            mode,
            self.model.as_deref(),
        )?;
        if env.check == super::agent_auth::ModeCheck::NoKey {
            bail!(
                "no_key: auth mode `env` needs ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN or \
                 CLAUDE_CODE_OAUTH_TOKEN in the profile's environment"
            );
        }
        Ok((request, env.env))
    }

    /// [`Profile::launch_in`] in `mode` ([`Profile::auth_mode`]) with
    /// `model` ([`Profile::launch_model`]): the worker request, and the
    /// mode's environment with the check it leaves to the caller
    /// (`no_key`, or an `oauth` launch's [`oauth_check`]).
    /// `no_repo_config`: the repo's own agent configuration stays out
    /// (designs/agent-workspaces.md §5).
    ///
    /// [`oauth_check`]: super::agent_auth::oauth_check
    pub fn launch_with(
        &self,
        dir: &Path,
        session_id: String,
        process_gen: String,
        no_repo_config: bool,
        mode: AuthMode,
        model: Option<&str>,
    ) -> Result<(SpawnRequest, ModeEnv)> {
        let env = self.launch_env(mode)?;
        Ok((
            SpawnRequest {
                session_id: crate::session::SessionId::parse(&session_id)
                    .ok_or_else(|| anyhow!("invalid reserved session id"))?,
                process_gen,
                provider: crate::session::Provider::from_alias(&self.provider)
                    .ok_or_else(|| anyhow!("unknown provider"))?,
                args: self.launch_args(model),
                cwd: dir.to_path_buf(),
                rows: 24,
                cols: 100,
                workspace: None,
                no_repo_config,
                model: model.map(str::to_owned),
                models: self.models_offered(),
                credentials: mode == AuthMode::Credentials,
                cred_rows: Default::default(),
                profile_id: Some(self.id.clone()),
            },
            env,
        ))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LaunchRecord {
    pub principal: String,
    pub profile_id: String,
    pub profile_revision: u64,
    pub expires_at: u64,
    pub digest: String,
    pub status: LaunchStatus,
    /// The workspace it launches in, as resolved when it was reserved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<super::workspace_launch::LaunchedWorkspace>,
    /// Its mode, model and latest check (designs/agent-auth.md §3,
    /// `host_launch_report`); none in a record from before them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<LaunchAuth>,
}

/// What a launch's report says, as stored. A sign-in in progress (its
/// `sign_in`) is the runtime's alone: only `check: "signing_in"` is kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchAuth {
    pub mode: agent_options::AuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub check: agent_options::AuthCheck,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<agent_options::Refusal>,
}

impl LaunchAuth {
    /// A launch reserved in `mode` with `model`, nothing checked yet.
    pub fn pending(mode: AuthMode, model: Option<String>) -> Self {
        Self {
            mode,
            model,
            check: agent_options::AuthCheck::Pending,
            refusal: None,
        }
    }

    /// Checked: `check`, or refused for `refusal`.
    pub fn checked(&mut self, check: agent_options::AuthCheck) {
        self.check = check;
        self.refusal = None;
    }

    pub fn refused(&mut self, refusal: agent_options::Refusal) {
        self.check = agent_options::AuthCheck::Refused;
        self.refusal = Some(refusal);
    }
}

impl LaunchRecord {
    /// `host_launch_report`'s report, with `sign_in` while it signs in. A
    /// record from before reports is `none`. A launch no longer `starting`
    /// whose check never ran (it failed or was adopted first) is
    /// `not_checked`, never `pending`.
    pub fn report(&self, sign_in: Option<agent_options::SignIn>) -> agent_options::LaunchReport {
        use agent_options::AuthCheck;
        let stored = self
            .report
            .clone()
            .unwrap_or(LaunchAuth::pending(AuthMode::None, None));
        let starting = self.status.state == LaunchState::Starting;
        // A stored `signing_in` with no live sign-in at hand reads as `pending`.
        let (check, sign_in) = match (stored.check, sign_in) {
            (AuthCheck::SigningIn, Some(sign_in)) if starting => {
                (AuthCheck::SigningIn, Some(sign_in))
            }
            (AuthCheck::SigningIn | AuthCheck::Pending, _) if starting => {
                (AuthCheck::Pending, None)
            }
            (AuthCheck::SigningIn | AuthCheck::Pending, _) => (AuthCheck::NotChecked, None),
            (check, _) => (check, None),
        };
        agent_options::LaunchReport {
            request_id: self.status.request_id.clone(),
            auth: agent_options::ReportAuth {
                mode: stored.mode,
                check,
            },
            model: stored.model,
            refusal: stored.refusal,
            sign_in,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkRecord {
    pub principal: String,
    #[serde(default)]
    pub attachment_owner: String,
    pub control_gen: u64,
    pub route_id: String,
    pub route_revision: u64,
    pub profile_id: String,
    pub profile_revision: u64,
    pub project: String,
    pub digest: String,
    pub task: WorkTask,
    pub status: WorkStatus,
    /// The provider turn the task's prompt became, stored once the runtime
    /// saw the prompt accepted: a reply is bound to it, after a restart too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    /// The user message the task's prompt became in that turn (r8 §D),
    /// stored with `turn_id` once known: where its turn's answer is read
    /// (designs/task-results.md §1.3), and how its turn is found again in a
    /// history a restart or a reload replaced (§3.2). None in records
    /// written before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_message_id: Option<String>,
    /// When the authorization the task was accepted under expires (a
    /// service or browser grant's expiry); none for a native member and
    /// `local`, whose authority doesn't expire, and in records written
    /// before it was kept. Past it the task's sender has no authority over
    /// it, whatever renews the grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_expires_at: Option<u64>,
    /// The message a remote sender's task came from (`message_publish`):
    /// Atem's lines around its text name it, and its mark is rendered with
    /// it, at dispatch (delegated host-work design III.2). None for a
    /// `work_enqueue` task and for the runtime's own local tasks, whose
    /// lines come from the outbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<MessageFrame>,
    /// A delegated sender's task (design I.1.3, I.4.1): what it was
    /// admitted under, frozen before the enqueue was answered. None for a
    /// v1 task (`local`, a browser grant, a service no feed covers, every
    /// sender while `host.delegated` is off), whose record is as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated: Option<crate::runtime::delegated::Admission>,
    /// A delegated task of unknown outcome whose deadline passed
    /// unresolved (design I.4.6, host-work-v1 §11.6 "Unknown outcomes"):
    /// it stays `outcome_unknown`, with its alert, until it is resolved (no
    /// reply moves it any more: `apply_reply`, and a reply then is refused
    /// `expired`), and no longer holds its session (`work_waits` has no row
    /// for it, so no pass reads it again). Set once, by `Store::settle_due`,
    /// and kept as a fact of its history once the task is resolved (the
    /// triggers read it only with `outcome_unknown`); never on a v1 task,
    /// whose record is as before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deadline_passed: bool,
    /// A host sender's or a native's mailbox `cancel` that reached the
    /// task while its attempt waited `accepted` (design II.8; review N1;
    /// designs/offline-tasks.md §3.5): the cancel's object id, written in
    /// the admission's transaction. The start check refuses the
    /// task (`Event::Cancelled`), so the attempt's withdrawal, whoever makes
    /// it (the admission's followup, the dispatch, the start's recovery),
    /// settles it `cancelled`; an attempt found started instead runs, and
    /// the cancel is answered `busy` by this id, the mark cleared. None on
    /// every other task, whose record is as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_id: Option<String>,
    /// A device-list entry's stop of a host sender's task whose attempt
    /// was live when the entry reached it (review H1; the owner's decision
    /// 2026-11-22, per entry): the first stopping entry's event and `seq`,
    /// written in host-work's device-list effects' transaction
    /// (`host_senders::list_effects`). The start check refuses the task
    /// with it, after a host sender's own cancel, whatever the head shows,
    /// so the attempt's withdrawal, whoever makes it (the effects'
    /// followup, the dispatch, the start's recovery), settles the task with
    /// that event, across a crash, a receipt-database fault or a halted
    /// journal; an attempt found started instead runs, and the mark goes.
    /// None on every other task, whose record is as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_stop: Option<crate::runtime::delegated::host_senders::ListStop>,
    /// A rollback task (`work_interrupt` with `rollback`, feature
    /// `host.interrupt_rollback`; owner decision 2026-12-15, for Astation's
    /// agreement): the interrupted task it undoes. The same request again
    /// is known by it (with the task's sender and digest). It runs next on
    /// its session, ahead of the tasks queued there (`schedule_work`). Its
    /// prompt is rendered at dispatch from that task's id and that task's
    /// prompt as the host still keeps it (`framing::rollback_prompt`); its
    /// own stored prompt is only Atem's instruction, untagged
    /// (`framing::rollback_line`), for the chat's task mark and for a build
    /// that doesn't know this field. None on every other task, whose record
    /// is as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_of: Option<RollbackOf>,
}

/// What a rollback task undoes ([`WorkRecord::rollback_of`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackOf {
    /// The interrupted task.
    pub task_id: String,
}

/// What a message's task renders around its text: the message's id and
/// its mark. The sender is the task's own principal (a publisher can only
/// send as itself).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageFrame {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<atem_client::session::mark::MarkTask>,
}

/// What a task was accepted under: its sender's principal, control
/// generation and authorization expiry, and the route and profile approval.
/// A task under any other is never dispatched, completed or answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    pub principal: String,
    pub control_gen: u64,
    pub authorization_expires_at: Option<u64>,
    pub route_id: String,
    pub route_revision: u64,
    pub profile_id: String,
    pub profile_revision: u64,
    pub project: String,
}

impl WorkRecord {
    /// A `work_enqueue` task (designs/task-results.md §1.1): a channel
    /// sender's (`member:`, `service:`, `browser:`), v1 or delegated, with
    /// no message frame. It completes at its turn's end, with the turn's
    /// final answer as its result. A message's agent recipient and a host
    /// sender's task carry a frame (a `host:` principal is never a task's,
    /// whatever its record holds), and the runtime's own tasks (local
    /// collaboration, result deliveries) are `local`'s: they keep explicit
    /// replies and completion. Records written before this build read the
    /// same.
    pub fn is_task(&self) -> bool {
        self.message.is_none() && self.principal != "local" && !self.principal.starts_with("host:")
    }

    /// The route principal the task was admitted under (condition 4 of the
    /// start check): its sender, or for a host sender the route entry that
    /// consented (`project:<name>` or `host:<host_id>`, design II.2.3).
    pub fn consent(&self) -> &str {
        self.delegated
            .as_ref()
            .and_then(|a| a.host.as_ref())
            .map_or(self.principal.as_str(), |grant| grant.consent.as_str())
    }

    pub fn accepted(&self) -> Accepted {
        Accepted {
            principal: self.principal.clone(),
            control_gen: self.control_gen,
            authorization_expires_at: self.authorization_expires_at,
            route_id: self.route_id.clone(),
            route_revision: self.route_revision,
            profile_id: self.profile_id.clone(),
            profile_revision: self.profile_revision,
            project: self.project.clone(),
        }
    }

    /// Drops what the task carried (`Store::drop_payloads`): its prompt,
    /// its context's text, its mark, and the copy of a reply its result is
    /// (a local task's). Every id, digest, state and detail stays, the attachment
    /// descriptors too, and a remote sender's explicit result
    /// (`work_complete`), which `work_query` answers whole.
    fn drop_payload(&mut self) {
        self.task.prompt.clear();
        drop_context(&mut self.task.context);
        // A mark's URL, title and annotations are the sender's text too
        // (the message's record keeps them, as it keeps its mark).
        if let Some(message) = self.message.as_mut() {
            message.mark = None;
        }
        if let Some(result) = self
            .status
            .result
            .as_mut()
            .filter(|r| r.kind == ContextKind::Result)
        {
            result.text.clear();
        }
    }
}

/// The text of each snapshot goes; its kind, id, version and digest stay.
pub(super) fn drop_context(context: &mut [ContextSnapshot]) {
    for snapshot in context {
        snapshot.text.clear();
    }
}

/// A message's inline text and its context's text go; its ids, sender,
/// recipients, times and mark stay.
fn drop_message_payload(message: &mut Message) {
    message.text.clear();
    drop_context(&mut message.context);
}

/// How long a settled record keeps its payloads past its deadline
/// (`Store::drop_payloads`); the record itself is never removed.
pub const PAYLOAD_RETENTION_MS: u64 = 86_400_000;

/// A task turn the store knows (`Store::task_turns`;
/// designs/task-results.md §3.2): the user message a task's prompt became
/// in its session's process, the task's id, and its prompt as stored now
/// (`""` once its payloads went; none when its record doesn't read).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskTurn {
    pub user_message_id: String,
    pub task_id: String,
    pub prompt: Option<String>,
}

/// Whose payloads `Store::drop_payloads` dropped (their records stay).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Dropped {
    pub tasks: usize,
    pub messages: usize,
    pub uploads: usize,
    /// The sessions those tasks were sent to: their task turns' marks lose
    /// the prompts (designs/task-results.md §3.4).
    pub task_sessions: BTreeSet<String>,
}

/// How long a delegated task's reply text and context are kept after the
/// task settles (design I.4.7: a reply outlives a renewal that comes days
/// later), past the day after its deadline when its task's own payloads go.
pub const KEPT_REPLY_MS: u64 = 30 * PAYLOAD_RETENTION_MS;

/// The bytes the replies kept past that day may hold on a host (I.4.7's
/// "own bytes budget"; step 4's open question 3, owner-approved): over it
/// the oldest go first, before their 30 days.
pub const KEPT_REPLY_BUDGET: u64 = 64 * 1024 * 1024;

/// What `Store::drop_kept_replies` dropped: kept replies whose 30 days
/// passed, and those that went early, over the budget.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KeptDropped {
    pub expired: usize,
    pub early: usize,
}

/// The records due to close (`Store::payloads_due`): ids of tasks, of
/// messages (remote or local; a local send never accepted has only its
/// outbox row) and of launches.
#[derive(Debug, Default, PartialEq, Eq)]
struct Due {
    tasks: Vec<String>,
    messages: Vec<String>,
    launches: Vec<String>,
}

/// The tables whose records count toward `MAX_RECORDS` while open, with
/// their id column.
const TRACKED: [(&str, &str); 4] = [
    ("work", "id"),
    ("messages", "id"),
    ("outbox", "message_id"),
    ("launches", "id"),
];

/// The records of `table` (`TRACKED`) that count toward `MAX_RECORDS`:
/// those not closed yet. Read from `open_records` by its key, so closed
/// records are never stepped over.
pub(super) fn open_records(db: &Connection, table: &str) -> Result<usize> {
    Ok(db.query_row(OPEN_COUNT, [table], |r| r.get(0))?)
}

/// Whether the store `db` writes (in the caller's transaction) has room
/// for one more message with `work`: open messages and tasks within
/// [`MAX_RECORDS`], unfinished tasks within [`MAX_QUEUED`] (a task
/// inserted already settled, as a host sender's task an early stop
/// cancelled, takes no queue slot). Every message's acceptance checks it.
pub(super) fn message_room(db: &Connection, work: &[WorkRecord]) -> Result<bool> {
    let active: usize = db.query_row(UNFINISHED, [], |r| r.get(0))?;
    let queued = work.iter().filter(|t| !t.status.state.terminal()).count();
    Ok(open_records(db, "messages")? < MAX_RECORDS
        && open_records(db, "work")? + work.len() <= MAX_RECORDS
        && active + queued <= MAX_QUEUED)
}

/// `record` and its tasks `work` inserted (in the caller's transaction),
/// each task's `state` its record's: every message's acceptance.
pub(super) fn insert_message(
    db: &Connection,
    record: &MessageRecord,
    work: &[WorkRecord],
) -> Result<()> {
    db.execute(
        "INSERT INTO messages(id,record) VALUES(?1,?2)",
        params![record.message.message_id, serde_json::to_string(record)?],
    )?;
    for r in work {
        let state = serde_json::to_value(r.status.state)?;
        db.execute(
            "INSERT INTO work(id,record,state) VALUES(?1,?2,?3)",
            params![
                r.task.task_id,
                serde_json::to_string(r)?,
                state.as_str().unwrap_or_default()
            ],
        )?;
    }
    Ok(())
}

const OPEN_COUNT: &str = "SELECT count(*) FROM open_records WHERE kind=?1";

// The queries of `Store::payloads_due`. Each reads `open_records` first
// (`CROSS JOIN` keeps that order) and the record tables only by their
// primary key, so what is closed is never read again.

/// Settled tasks past the cutoff whose reply is no longer publishing and
/// whose reply's carrier (the task delivering it to its local sender), if
/// any, settled too. A record that isn't JSON is due at once (it is closed
/// as it is, `Store::fail_unreadable`). A delegated task of unknown outcome
/// counts as settled here (design I.4.6, "Capacity"): unresolved, it never
/// expires, and drops its payloads a day after its deadline all the same.
const DUE_TASKS: &str = "SELECT w.id FROM open_records o CROSS JOIN work w ON w.id=o.id
    WHERE o.kind='work' AND (w.state IN ('completed','failed','cancelled','expired')
        OR w.state='outcome_unknown' AND json_valid(w.record)
        AND json_extract(w.record,'$.delegated') IS NOT NULL)
    AND CASE WHEN json_valid(w.record) THEN json_extract(w.record,'$.task.expires_at')
        ELSE 0 END<=?1
    AND NOT EXISTS(SELECT 1 FROM results r LEFT JOIN work c ON c.id=r.work_id
        WHERE r.task_id=w.id AND (r.state='publishing'
        OR c.state NOT IN ('completed','failed','cancelled','expired')))
    ORDER BY w.rowid";

/// Messages past the cutoff whose tasks all settled (a delegated task of
/// unknown outcome counting as settled, as in `DUE_TASKS`).
const DUE_MESSAGES: &str = "SELECT m.id FROM open_records o CROSS JOIN messages m ON m.id=o.id
    WHERE o.kind='messages' AND json_extract(m.record,'$.message.expires_at')<=?1
    AND NOT EXISTS(SELECT 1 FROM json_each(m.record,'$.receipt.recipients') r
        JOIN work w ON w.id=json_extract(r.value,'$.recipient_id')
        WHERE json_extract(r.value,'$.delivery.state')='work'
        AND w.state NOT IN ('completed','failed','cancelled','expired')
        AND NOT (w.state='outcome_unknown' AND json_valid(w.record)
            AND json_extract(w.record,'$.delegated') IS NOT NULL))
    ORDER BY m.rowid";

/// Local sends never accepted (refused or expired) past the cutoff.
const DUE_SENDS: &str = "SELECT x.message_id FROM open_records o
    CROSS JOIN outbox x ON x.message_id=o.id
    WHERE o.kind='outbox' AND x.state!='publishing'
    AND NOT EXISTS(SELECT 1 FROM messages m WHERE m.id=x.message_id)
    AND json_extract(x.envelope,'$.expires_at')<=?1
    ORDER BY x.rowid";

/// Launches no longer starting past the cutoff.
const DUE_LAUNCHES: &str = "SELECT l.id FROM open_records o CROSS JOIN launches l ON l.id=o.id
    WHERE o.kind='launches' AND json_extract(l.record,'$.status.state')!='starting'
    AND json_extract(l.record,'$.expires_at')<=?1
    ORDER BY l.rowid";

// The queries of `Store::drop_kept_replies`, through the kept replies'
// index (`result_kept`): what is not kept is never read.

/// Kept replies whose 30 days passed.
const KEPT_DUE: &str = "SELECT task_id,kept_bytes FROM results
    WHERE kept_bytes IS NOT NULL AND retain_until_ms<=?1 ORDER BY retain_until_ms";
/// The bytes the kept replies hold (kept by a trigger); a missing row
/// (made again at the next open) reads as none, so it never fails a pass.
const KEPT_TOTAL: &str = "SELECT coalesce((SELECT bytes FROM kept_replies WHERE id=1),0)";
/// The oldest kept reply (the earliest settled).
const KEPT_OLDEST: &str = "SELECT task_id,kept_bytes FROM results
    WHERE kept_bytes IS NOT NULL ORDER BY retain_until_ms,rowid LIMIT 1";

/// `work_waits` rows due by the wall clock (`Store::settle_due`), through
/// the due index.
const DUE_BY_WALL: &str = "SELECT id,expires_at,authorization_expires_at,delegated,state
    FROM work_waits WHERE due_ms<=?1";

/// Delegated `work_waits` rows due between the wall clock and `D`
/// (`Store::settle_due`), through the delegated rows' due index.
const DUE_BY_D: &str =
    "SELECT id,expires_at,authorization_expires_at,delegated,state FROM work_waits
    WHERE delegated=1 AND due_ms>?1 AND due_ms<=?2";

/// The open launches and tasks (`Store::open_launches`, `open_tasks`).
const OPEN_LAUNCHES: &str = "SELECT l.record FROM open_records o
    CROSS JOIN launches l ON l.id=o.id WHERE o.kind='launches' ORDER BY l.rowid";
const OPEN_TASKS: &str = "SELECT w.id,w.record FROM open_records o
    CROSS JOIN work w ON w.id=o.id WHERE o.kind='work' ORDER BY w.rowid";

/// The tasks in one state (`Store::tasks_in`).
const TASKS_IN: &str = "SELECT id,record FROM work WHERE state=?1 ORDER BY rowid";

/// The principals of unsettled tasks (`Store::named_principals_at`).
const NAMED_PRINCIPALS: &str = "SELECT DISTINCT json_extract(record,'$.principal') FROM work
    WHERE state IN ('queued','blocked','submitting','submitted','awaiting_result','outcome_unknown')";

/// An open task names upload `?2` of owner `?1`.
const NAMED_UPLOAD: &str = "SELECT EXISTS(SELECT 1 FROM open_records o
    CROSS JOIN work w ON w.id=o.id CROSS JOIN json_each(w.record,'$.task.attachments') a
    WHERE o.kind='work' AND json_extract(w.record,'$.attachment_owner')=?1
    AND json_extract(a.value,'$.attachment_id')=?2)";

/// The tables whose rows are kept for good (the records and what belongs
/// to them): no recurring or per-request query may scan one.
#[cfg(test)]
const KEPT: [&str; 10] = [
    "work",
    "messages",
    "outbox",
    "launches",
    "results",
    "return_grants",
    "resolutions",
    "origins",
    "publications",
    "closed_records",
];

/// The query plan of `sql` on `db` (any parameter bound to `'x'`), and
/// those of its steps that scan a `KEPT` table, by its name or an alias.
/// A walk of an index in the order a `LIMIT` stops (`atem message
/// status`'s newest first) is no scan; the VM-step test bounds it.
#[cfg(test)]
pub(super) fn kept_table_scans(db: &Connection, sql: &str) -> (Vec<String>, Vec<String>) {
    let mut q = db.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
    let n = q.parameter_count();
    let steps: Vec<String> = q
        .query_map(
            rusqlite::params_from_iter(std::iter::repeat_n("x", n)),
            |r| r.get(3),
        )
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    // A kept table's name, and the word after it unless a keyword (an
    // alias: `FROM work w`).
    let words: Vec<&str> = sql
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .collect();
    let mut names: HashSet<&str> = KEPT.into_iter().collect();
    for pair in words.windows(2) {
        if KEPT.contains(&pair[0]) && pair[1].chars().any(|c| c.is_ascii_lowercase()) {
            names.insert(pair[1]);
        }
    }
    let limited = sql.contains("ORDER BY") && sql.contains(" LIMIT ");
    let scans = steps
        .iter()
        .filter(|step| {
            step.strip_prefix("SCAN ")
                .and_then(|rest| rest.split(' ').next())
                .is_some_and(|name| names.contains(name))
                && !step.contains("VIRTUAL TABLE")
                && !(limited && step.contains(" USING INDEX "))
        })
        .cloned()
        .collect();
    (steps, scans)
}

pub struct Store {
    pub(super) db: Connection,
    pub(super) state: PathBuf,
    /// What the alerts' push hints still have to look at, in memory for
    /// this store's run (`delegated::alerts::HintWatch`).
    pub(super) hints: crate::runtime::delegated::alerts::HintWatch,
    /// The tasks owing their sender a `task_status` hint, in memory for
    /// this store's run (`delegated::task_hints::TaskHintWatch`).
    pub(super) task_hints: crate::runtime::delegated::task_hints::TaskHintWatch,
}

/// How many damaged clock records `clock_aside` keeps (the latest).
const CLOCK_ASIDE_KEPT: u32 = 8;

pub(super) fn valid_owner(owner: &str) -> bool {
    atem_client::session::wire::is_digest(owner)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MessageRecord {
    pub sender_key: serde_json::Value,
    pub message: Message,
    pub receipt: MessageReceipt,
}

/// The columns a delegated task's kept reply needs (design I.4.7):
/// `retain_until_ms`, when its text and context may drop (30 days after its
/// task settled, `Store::write_work`), and `kept_bytes`, the bytes it holds
/// past its task's payload drop (none: not kept, or dropped since). Its
/// index holds the kept replies only, in the order they drop, and a trigger
/// keeps their total in `kept_replies` (`Store::drop_kept_replies` reads
/// one row, never the kept table). Additive and in one transaction: a table
/// without them gets them (no reply of a database from before has either:
/// a v1 reply never does), and every open makes the total's row if it is
/// missing (at 0: nothing is kept before this build's first open ends).
fn track_kept_replies(db: &Connection) -> Result<()> {
    let tx = db.unchecked_transaction()?;
    for column in ["retain_until_ms", "kept_bytes"] {
        let present: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('results') WHERE name=?1)",
            [column],
            |r| r.get(0),
        )?;
        if !present {
            tx.execute_batch(&format!("ALTER TABLE results ADD COLUMN {column} INTEGER"))?;
        }
    }
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS result_kept ON results(retain_until_ms)
            WHERE kept_bytes IS NOT NULL;
        CREATE TABLE IF NOT EXISTS kept_replies (id INTEGER PRIMARY KEY CHECK (id = 1),
            bytes INTEGER NOT NULL);
        INSERT OR IGNORE INTO kept_replies(id,bytes) VALUES(1,0);
        CREATE TRIGGER IF NOT EXISTS kept_replies_bytes AFTER UPDATE OF kept_bytes ON results
        BEGIN
            UPDATE kept_replies SET bytes=bytes-coalesce(OLD.kept_bytes,0)
                +coalesce(NEW.kept_bytes,0) WHERE id=1;
        END;",
    )?;
    tx.commit()?;
    Ok(())
}

/// `open_records` holds one row per record of a `TRACKED` table not closed
/// yet: what the record caps count and what the payload pass reads, so
/// neither steps over a closed record. An insert trigger on each table
/// adds every record, whoever inserts it (a v0.8.2 binary too: triggers
/// and the table change no v0.8.2 table, and its statements run as
/// before), and a delete trigger takes out a record deleted (none is
/// today). A database without the table (v0.8.2's, or a new one) gets it,
/// filled once with what it holds and has not closed.
fn track_open_records(db: &Connection) -> Result<()> {
    let tracked: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='open_records')",
        [],
        |r| r.get(0),
    )?;
    if tracked {
        return Ok(());
    }
    let tx = db.unchecked_transaction()?;
    tx.execute_batch(
        "CREATE TABLE open_records (kind TEXT NOT NULL, id TEXT NOT NULL,
        PRIMARY KEY(kind,id)) WITHOUT ROWID;",
    )?;
    for (table, id) in TRACKED {
        tx.execute_batch(&format!(
            "INSERT INTO open_records(kind,id) SELECT '{table}',t.{id} FROM {table} t
            WHERE NOT EXISTS(SELECT 1 FROM closed_records c WHERE c.kind='{table}' AND c.id=t.{id});
            CREATE TRIGGER {table}_opened AFTER INSERT ON {table} BEGIN
                INSERT OR IGNORE INTO open_records(kind,id) VALUES('{table}',NEW.{id});
            END;
            CREATE TRIGGER {table}_deleted AFTER DELETE ON {table} BEGIN
                DELETE FROM open_records WHERE kind='{table}' AND id=OLD.{id};
            END;"
        ))?;
    }
    tx.commit()?;
    Ok(())
}

/// The columns of a `work_waits` row, from `{r}` (a task record's JSON; a
/// record that isn't JSON gives NULLs, due at once) for task `{t}`. A
/// delegated task (one with an admission record) is due at its deadline
/// only: no authorization expiry ends it (design I.2), and its deadline is
/// compared with the delegated clock (`settle_due`).
fn wait_columns(t: &str, r: &str) -> String {
    let field = |path: &str| format!("json_extract({r},'$.{path}')");
    format!(
        "{t}.id,{t}.state,CASE WHEN {delegated} THEN coalesce({expires},0) \
        ELSE min(coalesce({expires},0),coalesce({auth},{expires},0)) END,\
        {expires},{auth},{session},{principal},{gen},{route},{route_rev},{profile},{profile_rev},{project},\
        {delegated}",
        delegated = format!("({} IS NOT NULL)", field("delegated")),
        expires = field("task.expires_at"),
        auth = field("authorization_expires_at"),
        session = field("task.target.session_id"),
        principal = field("principal"),
        gen = field("control_gen"),
        route = field("route_id"),
        route_rev = field("route_revision"),
        profile = field("profile_id"),
        profile_rev = field("profile_revision"),
        project = field("project"),
    )
}

/// A `record` column's text; anything else (a BLOB, NULL) as no text,
/// which no record parses from.
fn record_text(row: &rusqlite::Row, i: usize) -> rusqlite::Result<String> {
    Ok(row.get_ref(i)?.as_str().unwrap_or_default().to_string())
}

/// A `work_waits` row's columns after its id, from `settle_due` (2) or
/// `settle_lost` (9): its deadline and what it was accepted under. `None`
/// when one isn't of its type (its record isn't JSON, or lacks it).
fn waiting(values: Vec<rusqlite::types::Value>) -> Option<(u64, Accepted)> {
    use rusqlite::types::Value;
    let int = |v: &Value| match v {
        Value::Integer(i) => u64::try_from(*i).ok(),
        _ => None,
    };
    let text = |v: &Value| match v {
        Value::Text(t) => Some(t.clone()),
        _ => None,
    };
    let deadline = int(values.first()?)?;
    let authorization_expires_at = match values.get(1)? {
        Value::Null => None,
        other => Some(int(other)?),
    };
    let mut accepted = Accepted {
        principal: String::new(),
        control_gen: 0,
        authorization_expires_at,
        route_id: String::new(),
        route_revision: 0,
        profile_id: String::new(),
        profile_revision: 0,
        project: String::new(),
    };
    if values.len() > 2 {
        accepted.principal = text(values.get(2)?)?;
        accepted.control_gen = int(values.get(3)?)?;
        accepted.route_id = text(values.get(4)?)?;
        accepted.route_revision = int(values.get(5)?)?;
        accepted.profile_id = text(values.get(6)?)?;
        accepted.profile_revision = int(values.get(7)?)?;
        accepted.project = text(values.get(8)?)?;
    }
    Some((deadline, accepted))
}

/// `work_waits` holds one row per task awaiting its result or of unknown
/// outcome: when it is next due (`due_ms`: its deadline, or its sender's
/// authorization expiry if sooner), its target session, and what it was
/// accepted under. Triggers on `work` keep it, whoever writes the task (a
/// v0.8.2 binary too: they change no v0.8.2 table), so the scheduling
/// passes read these columns through their indexes and never a task's
/// record (`Store::settle_due`, `settle_lost`, `holds_unknown_outcome`). A
/// database without the table gets it, filled once.
///
/// Its `delegated` column (a task with an admission record, step 4) has
/// its own index with the due time, so `settle_due` reads v1 rows by the
/// wall clock and delegated ones by the delegated clock. It is additive: a
/// table without it gets it (`ALTER TABLE … ADD COLUMN`, guarded by
/// `pragma table_info`), the two triggers that fill rows are made again
/// with it, and the rows are filled again from the records once.
///
/// A delegated task of unknown outcome whose deadline passed
/// (`WorkRecord::deadline_passed`, design I.4.6) has no row: it is due for
/// nothing and holds no session, so no pass reads it again. Triggers made
/// before that rule ([`WAITS_RULE`] not in their text) are made again the
/// same way, once.
fn track_waits(db: &Connection) -> Result<()> {
    let tracked: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='work_waits')",
        [],
        |r| r.get(0),
    )?;
    let waiting = "('awaiting_result','outcome_unknown')";
    let checked = "(SELECT CASE WHEN json_valid(NEW.record) THEN NEW.record ELSE '{}' END AS r)";
    let new = wait_columns("NEW", "r");
    let existing_record = "(CASE WHEN json_valid(w.record) THEN w.record ELSE '{}' END)";
    let existing = wait_columns("w", existing_record);
    let held_new = holds_a_wait("NEW.state", "r");
    let held_existing = holds_a_wait("w.state", existing_record);
    let fills = format!(
        "CREATE TRIGGER work_waits_opened AFTER INSERT ON work
            WHEN NEW.state IN {waiting} BEGIN
            INSERT OR REPLACE INTO work_waits SELECT {new} FROM {checked} WHERE {held_new};
        END;
        CREATE TRIGGER work_waits_changed AFTER UPDATE ON work BEGIN
            DELETE FROM work_waits WHERE id=OLD.id;
            INSERT INTO work_waits SELECT {new} FROM {checked}
                WHERE NEW.state IN {waiting} AND {held_new};
        END;
        CREATE INDEX IF NOT EXISTS work_waits_delegated ON work_waits(delegated, due_ms);
        INSERT INTO work_waits SELECT {existing} FROM work w
            WHERE w.state IN {waiting} AND {held_existing};"
    );
    if tracked {
        let delegated: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('work_waits') WHERE name='delegated')",
            [],
            |r| r.get(0),
        )?;
        let current: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='trigger'
                AND name='work_waits_changed' AND instr(sql,?1)>0)",
            [WAITS_RULE],
            |r| r.get(0),
        )?;
        if delegated && current {
            return Ok(());
        }
        let column = if delegated {
            ""
        } else {
            "ALTER TABLE work_waits ADD COLUMN delegated INTEGER NOT NULL DEFAULT 0;"
        };
        let tx = db.unchecked_transaction()?;
        tx.execute_batch(&format!(
            "{column}
            DROP TRIGGER IF EXISTS work_waits_opened;
            DROP TRIGGER IF EXISTS work_waits_changed;
            DELETE FROM work_waits;
            {fills}"
        ))?;
        tx.commit()?;
        return Ok(());
    }
    let tx = db.unchecked_transaction()?;
    tx.execute_batch(&format!(
        "CREATE TABLE work_waits (id TEXT PRIMARY KEY, state TEXT NOT NULL, due_ms INTEGER,
            expires_at INTEGER, authorization_expires_at INTEGER, session_id TEXT,
            principal TEXT, control_gen INTEGER, route_id TEXT, route_revision INTEGER,
            profile_id TEXT, profile_revision INTEGER, project TEXT,
            delegated INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
        CREATE INDEX work_waits_due ON work_waits(due_ms);
        CREATE INDEX work_waits_session ON work_waits(session_id, state);
        CREATE TRIGGER work_waits_deleted AFTER DELETE ON work BEGIN
            DELETE FROM work_waits WHERE id=OLD.id;
        END;
        {fills}"
    ))?;
    tx.commit()?;
    Ok(())
}

/// The record field that keeps a task out of `work_waits`
/// (`WorkRecord::deadline_passed`), as the triggers name it: their text
/// says whether they know the rule ([`track_waits`]).
const WAITS_RULE: &str = "$.deadline_passed";

/// Whether a task in `state` (a column) with the record `r` (JSON) has a
/// `work_waits` row, given its state is one that waits: not a delegated
/// task of unknown outcome whose deadline passed (design I.4.6).
fn holds_a_wait(state: &str, r: &str) -> String {
    format!("NOT ({state}='outcome_unknown' AND json_extract({r},'{WAITS_RULE}') IS 1)")
}

// Tests: the step of a store's replacement (`Store::replace`, and what its
// caller makes the new store with) that fails, as a crash or an I/O error
// there would.
#[cfg(test)]
thread_local! {
    static REPLACE_FAULT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

/// Tests: `step` of a store's replacement fails from now on (`None`: none).
#[cfg(test)]
pub(crate) fn fail_replace_at(step: Option<&'static str>) {
    REPLACE_FAULT.with(|fault| fault.set(step));
}

/// A step of a store's replacement (`Store::replace`): an error when a test
/// makes it fail ([`fail_replace_at`]); nothing in a build.
pub(crate) fn replace_step(step: &'static str) -> Result<()> {
    #[cfg(test)]
    if REPLACE_FAULT.with(std::cell::Cell::get) == Some(step) {
        bail!("a test's fault at the replacement's {step} step");
    }
    let _ = step;
    Ok(())
}

/// Whether an acknowledgment is still owed `principal`'s Station for its
/// records in `db`, as the acknowledgments' book reads its rows
/// ([`super::delegated::acks::AckBook::owed`], read only): a result kept
/// only to go once per connection with no delivered mark (one is marked
/// once a connection it went on ended with no refusal, or lasted ten
/// minutes with none), one that goes once (until spent), a service's own
/// revoke (until the book drops it, its window over), or a row that
/// doesn't read (the removal: agreed with Astation, #120 7450924202; the
/// acknowledgments: Atem's own condition, stricter than that answer).
fn acks_owed(db: &Connection, principal: &str) -> Result<bool> {
    super::delegated::acks::AckBook::owed(db, principal)
}

/// The pinned device list a start reads the stored control state against
/// ([`Store::kept_at_start`]): its account and hex genesis hash, and the
/// list as this host committed and durably applied it
/// (`membership::passive_applied_list`), read only at the first revoked
/// part that asks (review M9: a start with none verifies no list again).
pub(super) struct Pinned {
    pub account: String,
    pub genesis: String,
    /// Where the applied list is read from (`pairing`, the session
    /// journal's directory); none: no list (tests).
    source: Option<(crate::paths::PairingPaths, PathBuf)>,
    applied: std::cell::OnceCell<Option<atem_client::membership::Membership>>,
}

impl Pinned {
    /// The pinned list of `pairing` (`journal_dir`: the session journal's,
    /// where `membership_applied` is); `None` when its pin doesn't read.
    pub fn read(pairing: &crate::paths::PairingPaths, journal_dir: &Path) -> Option<Pinned> {
        let (account, _, genesis) = crate::session_protocol::membership::peek_pin_genesis(pairing)?;
        Some(Pinned {
            account,
            genesis,
            source: Some((pairing.clone(), journal_dir.to_path_buf())),
            applied: std::cell::OnceCell::new(),
        })
    }

    /// Tests: the pin `account`/`genesis` with no applied list (nothing
    /// removed).
    #[cfg(test)]
    pub fn without_list(account: &str, genesis: &str) -> Pinned {
        Pinned {
            account: account.into(),
            genesis: genesis.into(),
            source: None,
            applied: std::cell::OnceCell::new(),
        }
    }

    /// The applied list, read once: only when it is the pin's own account
    /// and genesis.
    fn applied(&self) -> Option<&atem_client::membership::Membership> {
        self.applied
            .get_or_init(|| {
                let (pairing, journal_dir) = self.source.as_ref()?;
                crate::session_protocol::membership::passive_applied_list(pairing, journal_dir)
                    .filter(|m| {
                        m.account_id() == self.account && m.genesis_hash().to_hex() == self.genesis
                    })
            })
            .as_ref()
    }

    /// Whether `principal` (`service:<id>`) is a service the list removed:
    /// a signed, effective `remove` the shared verifier keeps as a removed
    /// member (ids are never reused). An expired grant, or a service
    /// missing from the members in effect, is no removal.
    pub fn removed(&self, principal: &str) -> bool {
        use atem_client::membership::{MemberKind, MemberStatus};
        let Some(device_id) = principal.strip_prefix("service:") else {
            return false;
        };
        self.applied()
            .and_then(|list| list.member(device_id))
            .is_some_and(|m| {
                m.status == MemberStatus::Removed
                    && matches!(m.member.kind, MemberKind::Service { .. })
            })
    }
}

/// [`Store::open_delegated`] in `db`: a delegated task (one with an
/// admission record) in a state that isn't settled; a record that doesn't
/// read is none (it is settled unread at the first pass).
fn open_delegated(db: &Connection) -> Result<usize> {
    let n: i64 = db.query_row(
        "SELECT count(*) FROM work WHERE state IN
            ('queued','blocked','submitting','submitted','awaiting_result','outcome_unknown')
        AND CASE WHEN json_valid(record) THEN json_extract(record,'$.delegated') END IS NOT NULL",
        [],
        |r| r.get(0),
    )?;
    Ok(usize::try_from(n).unwrap_or(0))
}

/// The store's file in the runtime's state directory.
const STORE_FILE: &str = "host-work.sqlite";

/// The name a new identity's store is built under before it replaces the
/// current one ([`Store::replace`]).
const NEXT_STORE_FILE: &str = "host-work.sqlite.next";

impl Store {
    /// The store in `state` as it is, for the read at a runtime's start
    /// (`startup_features`): `None` without one (no directory or file;
    /// nothing is made). Never through a symlink (the directory's own name,
    /// as `worker::private_dir` checks it, and the file's), a private file
    /// of this user only, and opened read-write without `CREATE`, so that a
    /// hot rollback journal (a run killed mid-write) is rolled back as the
    /// runtime's own open would, before anything is read: never read as a
    /// store that can't be read.
    fn open_existing(state: &Path) -> Result<Option<Connection>> {
        let uid = unsafe { libc::getuid() };
        let meta = match std::fs::symlink_metadata(state) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != uid {
            bail!(
                "{} is not this user's directory (a symlink is refused)",
                state.display()
            );
        }
        // Paths on macOS can traverse the system's `/var` alias: the
        // directory is resolved before the file's own symlink check.
        let path = state.canonicalize()?.join(STORE_FILE);
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
            bail!("host work database is not private");
        }
        let db = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        // A runtime check while the runtime writes waits for it.
        db.busy_timeout(std::time::Duration::from_secs(2))?;
        Ok(Some(db))
    }

    /// What the store in `state` keeps of an earlier opt-in, read at a
    /// runtime's start and by `atem runtime check` (`startup`): `None`
    /// without a store. Its service parts are read as a load reads them,
    /// against the pinned device list (`pin`; none pinned or none that
    /// reads: the list each part names, and no removal taken from it). An
    /// error is a store that exists and can't be read (the caller fails
    /// closed for services only).
    pub(super) fn kept_at_start(state: &Path, pin: Option<&Pinned>) -> Result<Option<Kept>> {
        let Some(db) = Self::open_existing(state)? else {
            return Ok(None);
        };
        let table = |name: &str| -> Result<bool> {
            Ok(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
                [name],
                |r| r.get(0),
            )?)
        };
        let rows = |name: &str, filter: &str| -> Result<bool> {
            Ok(table(name)?
                && db.query_row(
                    &format!("SELECT EXISTS(SELECT 1 FROM {name}{filter})"),
                    [],
                    |r| r.get(0),
                )?)
        };
        let mut kept = Kept::default();
        if super::delegated::feeds::FeedStore::kept_in_db(&db)? {
            kept.controls = true;
            // Never read in full, or a reset read from 0 under way.
            kept.unread = rows("control_unread", "")? || rows("control_resets", "")?;
            // A service's record waiting to apply (a host principal's waits
            // for host senders' effects, which an opted-out host never
            // applies: it keeps nothing).
            kept.pending = rows("control_pending", " WHERE substr(principal,1,8)='service:'")?;
            let mut st = db.prepare(
                "SELECT principal, part FROM control_principals WHERE substr(principal,1,8)='service:'",
            )?;
            let parts =
                st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            let list = pin.map(|p| (p.account.as_str(), p.genesis.as_str()));
            for part in parts {
                let (principal, part) = part?;
                // A part a load would refuse may hold anything (fail closed).
                match super::delegated::feeds::stored_standing(&principal, &part, list) {
                    Some(standing) if standing.revoked.is_some() => {
                        // A revoke keeps the mode until the list removed the
                        // service and nothing is owed for its records (the
                        // removal: agreed with Astation, #120 7450924202; the
                        // acknowledgments: Atem's own condition, stricter
                        // than that answer); its part, results and receipts
                        // are kept as they are. One held, then revoked,
                        // counts here: the removal ends its hold too.
                        let removed = pin.is_some_and(|p| p.removed(&principal));
                        match (removed, removed && acks_owed(&db, &principal)?) {
                            (true, false) => kept.removed += 1,
                            (true, true) => kept.owing += 1,
                            (false, _) => kept.revoked += 1,
                        }
                    }
                    Some(standing) if standing.held => kept.held += 1,
                    Some(_) => {}
                    None => kept.damaged = true,
                }
            }
        }
        if table("work")? {
            kept.tasks = open_delegated(&db)?;
        }
        Ok(Some(kept))
    }

    /// Whether an acknowledgment is still owed for `principal`'s records
    /// ([`acks_owed`]).
    pub fn acks_owed(&self, principal: &str) -> Result<bool> {
        acks_owed(&self.db, principal)
    }

    /// The delegated tasks not settled (waiting, running, awaiting their
    /// result, or of unknown outcome, which only the owner resolves).
    pub fn open_delegated(&self) -> Result<usize> {
        open_delegated(&self.db)
    }

    pub fn open(state: &Path) -> Result<Self> {
        Self::open_file(state, STORE_FILE)
    }

    /// The store in the file `name` of `state` (made if missing).
    fn open_file(state: &Path, name: &str) -> Result<Self> {
        super::worker::private_dir(state)?;
        let path = state.join(name);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != unsafe { libc::getuid() } || meta.mode() & 0o077 != 0 {
            bail!("host work database is not private");
        }
        let db = Connection::open(&path)?;
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS identity (id INTEGER PRIMARY KEY CHECK(id=1), host TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS launches (id TEXT PRIMARY KEY, record TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS work (id TEXT PRIMARY KEY, record TEXT NOT NULL, state TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS work_state ON work(state);
            CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, record TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS outbox (
                message_id TEXT PRIMARY KEY, envelope TEXT NOT NULL, state TEXT NOT NULL,
                detail TEXT NOT NULL, next_try_ms INTEGER NOT NULL, created_ms INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS outbox_state ON outbox(state);
            CREATE INDEX IF NOT EXISTS outbox_created ON outbox(created_ms);
            CREATE TABLE IF NOT EXISTS resolutions (
                message_id TEXT NOT NULL, recipient_id TEXT NOT NULL, task_id TEXT PRIMARY KEY,
                route_id TEXT NOT NULL, session_id TEXT NOT NULL, process_gen TEXT NOT NULL,
                launch_request_id TEXT, record TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS resolution_message ON resolutions(message_id);
            CREATE INDEX IF NOT EXISTS resolution_session ON resolutions(session_id);
            CREATE TABLE IF NOT EXISTS publications (
                message_id TEXT PRIMARY KEY, record TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS origins (message_id TEXT PRIMARY KEY, record TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS return_grants (task_id TEXT PRIMARY KEY, record TEXT NOT NULL,
                state TEXT NOT NULL DEFAULT 'open', awaiting_since_ms INTEGER);
            CREATE INDEX IF NOT EXISTS grant_state ON return_grants(state);
            CREATE TABLE IF NOT EXISTS grant_dues (task_id TEXT PRIMARY KEY, due_ms INTEGER NOT NULL)
                WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS grant_due ON grant_dues(due_ms);
            CREATE TABLE IF NOT EXISTS results (
                task_id TEXT PRIMARY KEY, result_id TEXT NOT NULL UNIQUE, state TEXT NOT NULL,
                detail TEXT NOT NULL, digest TEXT NOT NULL, created_ms INTEGER NOT NULL,
                submitted_at INTEGER, record TEXT NOT NULL, next_try_ms INTEGER NOT NULL,
                attempts INTEGER NOT NULL, work_id TEXT);
            CREATE INDEX IF NOT EXISTS result_state ON results(state);
            CREATE INDEX IF NOT EXISTS result_work ON results(work_id);
            CREATE INDEX IF NOT EXISTS result_digest ON results(digest);
            CREATE TABLE IF NOT EXISTS counters (
                key TEXT NOT NULL, window_start_ms INTEGER NOT NULL, count INTEGER NOT NULL,
                PRIMARY KEY(key,window_start_ms));
            CREATE TABLE IF NOT EXISTS attachments (
                owner TEXT NOT NULL, id TEXT NOT NULL, descriptor TEXT NOT NULL,
                size INTEGER NOT NULL, bytes BLOB NOT NULL, PRIMARY KEY(owner,id));
            CREATE TABLE IF NOT EXISTS closed_records (
                kind TEXT NOT NULL, id TEXT NOT NULL, at_ms INTEGER NOT NULL,
                PRIMARY KEY(kind,id)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS clock (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT);
            CREATE TABLE IF NOT EXISTS attempts (
                task_id TEXT NOT NULL, attempt_id TEXT PRIMARY KEY, n INTEGER NOT NULL,
                \"end\" TEXT, counted INTEGER NOT NULL, created_ms INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS attempts_task ON attempts(task_id);
            CREATE UNIQUE INDEX IF NOT EXISTS attempts_live ON attempts(task_id)
                WHERE \"end\" IS NULL;
            CREATE TABLE IF NOT EXISTS intents (
                task_id TEXT NOT NULL, attempt_id TEXT NOT NULL, reason TEXT NOT NULL,
                revocation TEXT, created_ms INTEGER NOT NULL, done_ms INTEGER,
                delivered_turn TEXT, delivered_by TEXT);
            CREATE UNIQUE INDEX IF NOT EXISTS intents_one
                ON intents(attempt_id, reason, ifnull(revocation, ''));
            CREATE INDEX IF NOT EXISTS intents_pending ON intents(task_id)
                WHERE done_ms IS NULL;
            CREATE TABLE IF NOT EXISTS task_turns (
                session_id TEXT NOT NULL, process_gen TEXT NOT NULL,
                user_message_id TEXT NOT NULL, task_id TEXT NOT NULL,
                PRIMARY KEY(session_id, process_gen, user_message_id)) WITHOUT ROWID;")?;
        db.execute_batch(crate::runtime::delegated::alerts::SCHEMA)?;
        track_kept_replies(&db)?;
        track_open_records(&db)?;
        track_waits(&db)?;
        crate::runtime::delegated::task_hints::track_hint_ids(&db)?;
        std::fs::File::open(state)?.sync_all()?;
        let hints = crate::runtime::delegated::alerts::HintWatch::open(&db)?;
        Ok(Self {
            db,
            state: state.to_path_buf(),
            hints,
            task_hints: Default::default(),
        })
    }

    pub fn bind(&self, host: &HostTarget) -> Result<()> {
        let identity = serde_json::to_string(host)?;
        self.db.execute(
            "INSERT OR IGNORE INTO identity(id,host) VALUES(1,?1)",
            [&identity],
        )?;
        if self.bound()?.as_ref() != Some(host) {
            bail!("host work database belongs to another account or trust generation");
        }
        Ok(())
    }

    /// The delegated clock's record as stored (`host_clock::HostClock`
    /// reads it): none before its first write, else the value as it is,
    /// whatever its type, so a damaged one is never taken for none.
    pub fn load_clock(&self) -> Result<Option<rusqlite::types::Value>> {
        Ok(self
            .db
            .query_row("SELECT state FROM clock WHERE id=1", [], |r| r.get(0))
            .optional()?)
    }

    /// Writes the delegated clock's record.
    pub fn save_clock(&self, state: &crate::runtime::host_clock::state::ClockState) -> Result<()> {
        self.put_clock(&rusqlite::types::Value::Text(state.to_json()))
    }

    /// Writes `value` as the clock's record as it is (a damaged one carried
    /// into a new store stays damaged).
    pub fn put_clock(&self, value: &rusqlite::types::Value) -> Result<()> {
        self.db.execute(
            "INSERT INTO clock(id,state) VALUES(1,?1)
            ON CONFLICT(id) DO UPDATE SET state=excluded.state",
            [value],
        )?;
        Ok(())
    }

    /// Keeps the clock's stored record aside (`clock_aside`, found at
    /// `at_ms`), as it is, never read again: once, while it is the latest
    /// copy, and only the latest `CLOCK_ASIDE_KEPT` copies. The table is made
    /// with the first copy, so a store whose clock never kept one has only
    /// `clock`.
    pub fn keep_clock_aside(&self, at_ms: u64) -> Result<()> {
        let tx = self.db.unchecked_transaction()?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS clock_aside (at_ms INTEGER NOT NULL, state)")?;
        tx.execute(
            "INSERT INTO clock_aside(at_ms,state) SELECT ?1,c.state FROM clock c
            WHERE c.id=1 AND NOT EXISTS(SELECT 1 FROM clock_aside a
                WHERE a.rowid=(SELECT max(rowid) FROM clock_aside) AND a.state IS c.state)",
            [at_ms],
        )?;
        tx.execute(
            "DELETE FROM clock_aside WHERE rowid NOT IN
            (SELECT rowid FROM clock_aside ORDER BY rowid DESC LIMIT ?1)",
            [CLOCK_ASIDE_KEPT],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The clock's record of the newest retired store that has one
    /// (`retire`), and that store's path, read only: the record is the
    /// host's, not the identity's, so a new store that has none yet (a crash
    /// between the retire and the clock's first write there) takes it.
    pub fn retired_clock(&self) -> Result<Option<(rusqlite::types::Value, PathBuf)>> {
        let mut retired: Vec<(u64, PathBuf)> = std::fs::read_dir(&self.state)?
            .filter_map(|entry| {
                let entry = entry.ok()?;
                let name = entry.file_name().into_string().ok()?;
                let at_ms = name
                    .strip_prefix("host-work.sqlite.retired-")?
                    .parse()
                    .ok()?;
                Some((at_ms, entry.path()))
            })
            .collect();
        retired.sort_by(|a, b| b.0.cmp(&a.0));
        for (_, path) in retired {
            // An error names the retired file (PR 4 re-review N1).
            let read = || -> Result<Option<rusqlite::types::Value>> {
                let db = Connection::open_with_flags(
                    &path,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                        | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                let has_table: bool = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='clock')",
                    [],
                    |r| r.get(0),
                )?;
                if !has_table {
                    return Ok(None);
                }
                Ok(db
                    .query_row("SELECT state FROM clock WHERE id=1", [], |r| r.get(0))
                    .optional()?)
            };
            let value = read().with_context(|| path.display().to_string())?;
            if let Some(value) = value {
                return Ok(Some((value, path)));
            }
        }
        Ok(None)
    }

    /// The host these records belong to; none before the first `bind`.
    pub fn bound(&self) -> Result<Option<HostTarget>> {
        let text: Option<String> = self
            .db
            .query_row("SELECT host FROM identity WHERE id=1", [], |r| r.get(0))
            .optional()?;
        Ok(text.map(|t| serde_json::from_str(&t)).transpose()?)
    }

    /// Moves the database aside as `host-work.sqlite.retired-<at_ms>`,
    /// kept and never read again, for a host whose identity changed (a
    /// verification, a new pairing): every request names the current host,
    /// so none of its records can be honored again. A hard link, so an
    /// existing file is never replaced.
    pub fn retire(self, at_ms: u64) -> Result<PathBuf> {
        let Self { db, state, .. } = self;
        db.close().map_err(|(_, e)| e)?;
        let path = state.join("host-work.sqlite");
        let aside = state.join(format!("host-work.sqlite.retired-{at_ms}"));
        std::fs::hard_link(&path, &aside)?;
        std::fs::remove_file(&path)?;
        // A hot journal belongs to the retired file, never to the next one.
        let journal = state.join("host-work.sqlite-journal");
        if journal.exists() {
            std::fs::rename(
                &journal,
                state.join(format!("host-work.sqlite.retired-{at_ms}-journal")),
            )?;
        }
        std::fs::File::open(&state)?.sync_all()?;
        Ok(aside)
    }

    /// [`Store::retire`] and the next store in one step, for a host whose
    /// identity changed while it keeps a control state (ruling T35f, m1):
    /// the new store is built whole at a temporary path (`make` binds it and
    /// makes its tables), closed, and only then renamed over
    /// `host-work.sqlite`, the directory synced; the old one is kept aside
    /// (a hard link, as `retire`'s), its hot journal with it. A failure at
    /// any step, or a crash there, leaves `host-work.sqlite` the old store
    /// or the whole new one, never none and never one `make` didn't finish;
    /// what an earlier attempt left at the temporary path is removed first.
    /// The new store, opened again at its path, and where the old one went.
    pub fn replace(
        self,
        at_ms: u64,
        make: impl FnOnce(&Store) -> Result<()>,
    ) -> Result<(Store, PathBuf)> {
        let state = self.state.clone();
        let path = state.join(STORE_FILE);
        let next = state.join(NEXT_STORE_FILE);
        for leftover in [
            next.clone(),
            state.join(format!("{NEXT_STORE_FILE}-journal")),
        ] {
            match std::fs::remove_file(&leftover) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        replace_step("build")?;
        let built = Self::open_file(&state, NEXT_STORE_FILE)?;
        make(&built)?;
        replace_step("close")?;
        built.db.close().map_err(|(_, e)| e)?;
        let Self { db, .. } = self;
        db.close().map_err(|(_, e)| e)?;
        let aside = state.join(format!("{STORE_FILE}.retired-{at_ms}"));
        replace_step("link")?;
        std::fs::hard_link(&path, &aside)?;
        // A hot journal belongs to the retired file, never to the next one.
        replace_step("journal")?;
        let journal = state.join(format!("{STORE_FILE}-journal"));
        if journal.exists() {
            std::fs::rename(
                &journal,
                state.join(format!("{STORE_FILE}.retired-{at_ms}-journal")),
            )?;
        }
        replace_step("rename")?;
        std::fs::rename(&next, &path)?;
        replace_step("sync")?;
        std::fs::File::open(&state)?.sync_all()?;
        replace_step("reopen")?;
        Ok((Self::open(&state)?, aside))
    }

    pub fn launch(&self, id: &str) -> Result<Option<LaunchRecord>> {
        let text: Option<String> = self
            .db
            .query_row("SELECT record FROM launches WHERE id=?1", [id], |r| {
                r.get(0)
            })
            .optional()?;
        text.map(|s| serde_json::from_str(&s).context("invalid launch record"))
            .transpose()
    }

    pub fn work(&self, id: &str) -> Result<Option<WorkRecord>> {
        let text: Option<String> = self
            .db
            .query_row("SELECT record FROM work WHERE id=?1", [id], |r| r.get(0))
            .optional()?;
        text.map(|s| serde_json::from_str(&s).context("invalid work record"))
            .transpose()
    }

    /// The task turns of `session_id`'s process `process_gen` as the work
    /// records' `user_message_id`s name them (`task_turns`, written with
    /// each record that has one): where the session host marks them again
    /// in a history a restart, a reload or a payload drop changed
    /// (designs/task-results.md §3.2, §3.4). A record that doesn't read
    /// gives no prompt.
    pub fn task_turns(&self, session_id: &str, process_gen: &str) -> Result<Vec<TaskTurn>> {
        let mut q = self.db.prepare(
            "SELECT t.user_message_id, t.task_id,
                CASE WHEN json_valid(w.record) AND json_type(w.record,'$.task.prompt')='text'
                THEN json_extract(w.record,'$.task.prompt') END
            FROM task_turns t LEFT JOIN work w ON w.id=t.task_id
            WHERE t.session_id=?1 AND t.process_gen=?2",
        )?;
        q.query_map([session_id, process_gen], |r| {
            Ok(TaskTurn {
                user_message_id: r.get(0)?,
                task_id: r.get(1)?,
                prompt: r.get(2)?,
            })
        })?
        .map(|r| Ok(r?))
        .collect()
    }

    pub fn message(&self, id: &str) -> Result<Option<MessageRecord>> {
        let text: Option<String> = self
            .db
            .query_row("SELECT record FROM messages WHERE id=?1", [id], |r| {
                r.get(0)
            })
            .optional()?;
        text.map(|s| serde_json::from_str(&s).context("invalid message record"))
            .transpose()
    }

    /// Progress is recovered from the same work records the scheduler updates.
    pub fn message_receipt(&self, record: &MessageRecord) -> Result<MessageReceipt> {
        let mut receipt = record.receipt.clone();
        for RecipientReceipt {
            recipient_id,
            delivery,
        } in &mut receipt.recipients
        {
            if matches!(delivery, Delivery::Work { .. }) {
                let work = self
                    .work(recipient_id)?
                    .ok_or_else(|| anyhow!("missing message work"))?;
                *delivery = Delivery::Work {
                    work: (&work.status).into(),
                };
            }
        }
        Ok(receipt)
    }

    /// The immutable envelope, local recipient decisions and all executable
    /// deliveries become durable together. No acknowledgment precedes commit.
    pub fn accept_message(&self, record: &MessageRecord, work: &[WorkRecord]) -> Result<()> {
        self.accept_message_with(record, work, |_| Ok(()))
    }

    pub(super) fn accept_message_with(
        &self,
        record: &MessageRecord,
        work: &[WorkRecord],
        extra: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<()>,
    ) -> Result<()> {
        let tx = self.db.unchecked_transaction()?;
        if !message_room(&tx, work)? {
            bail!("message receipt capacity reached");
        }
        insert_message(&tx, record, work)?;
        extra(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// The records `sql` reads (one `record` column; `params`).
    fn records<T: serde::de::DeserializeOwned>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> Result<Vec<T>> {
        let mut q = self.db.prepare(sql)?;
        q.query_map(params, |r| r.get::<_, String>(0))?
            .map(|r| Ok(serde_json::from_str(&r?)?))
            .collect()
    }

    /// The launches still open (`open_records`), oldest first: every one
    /// still starting among them.
    pub fn open_launches(&self) -> Result<Vec<LaunchRecord>> {
        self.records(OPEN_LAUNCHES, [])
    }

    /// The tasks `sql` reads (an `id` and a `record` column; `params`), in
    /// its order. One whose record can't be read is left out
    /// (`fail_unreadable`).
    fn tasks(&self, sql: &str, params: impl rusqlite::Params) -> Result<Vec<WorkRecord>> {
        let rows: Vec<(String, String)> = {
            let mut q = self.db.prepare(sql)?;
            q.query_map(params, |r| Ok((r.get(0)?, record_text(r, 1)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        let mut tasks = Vec::with_capacity(rows.len());
        for (id, text) in rows {
            match serde_json::from_str(&text) {
                Ok(task) => tasks.push(task),
                Err(_) => self.fail_unreadable(&id)?,
            }
        }
        Ok(tasks)
    }

    /// Task `id`'s record; `None` when it can't be read
    /// (`fail_unreadable`).
    fn readable_work(&self, id: &str) -> Result<Option<WorkRecord>> {
        let text = self
            .db
            .query_row("SELECT record FROM work WHERE id=?1", [id], |r| {
                record_text(r, 0)
            })
            .optional()?
            .ok_or_else(|| anyhow!("missing work record"))?;
        match serde_json::from_str(&text) {
            Ok(task) => Ok(Some(task)),
            Err(_) => {
                self.fail_unreadable(id)?;
                Ok(None)
            }
        }
    }

    /// A task whose record this build can't read (not JSON, or not a task
    /// it knows: damage, or another build's record) never fails a pass.
    /// Unsettled, it fails (`RECORD_UNREADABLE`, in its record's `status`
    /// when the record is a JSON object; other bytes stay as they are) and
    /// its return grant ends. Settled or not, it is closed at once
    /// (`closed_records`), so no pass reads it again, and its row stays.
    /// One runtime.log line names it.
    pub(super) fn fail_unreadable(&self, id: &str) -> Result<()> {
        let tx = self
            .db
            .is_autocommit()
            .then(|| self.db.unchecked_transaction())
            .transpose()?;
        let failed = self.db.execute(
            "UPDATE work SET state='failed', record=CASE
                WHEN json_valid(record) AND json_type(record)='object'
                THEN json_set(record,'$.status.state','failed','$.status.detail',?2)
                ELSE record END
            WHERE id=?1 AND state IN
            ('queued','blocked','submitting','submitted','awaiting_result','outcome_unknown')",
            params![id, RECORD_UNREADABLE],
        )? == 1;
        if failed {
            self.db.execute(
                "UPDATE return_grants SET state='ended' WHERE task_id=?1 AND state IN ('open','consumed')",
                [id],
            )?;
            // A delegated task's alert ends with it (`failed`).
            self.end_alert(&self.db, id)?;
        }
        self.db
            .execute("DELETE FROM grant_dues WHERE task_id=?1", [id])?;
        let closed = self
            .db
            .execute("DELETE FROM open_records WHERE kind='work' AND id=?1", [id])?
            == 1;
        self.db.execute(
            "INSERT OR IGNORE INTO closed_records(kind,id,at_ms) VALUES('work',?1,?2)",
            params![id, crate::session_protocol::membership::host_now().wall_ms],
        )?;
        if let Some(tx) = tx {
            tx.commit()?;
        }
        if failed || closed {
            eprintln!(
                "atem runtime: host work: task {id}: its record can't be read; {} (record kept)",
                if failed {
                    "failed, \"record unreadable\""
                } else {
                    "closed"
                }
            );
        }
        Ok(())
    }

    /// The tasks still open (`open_records`), oldest first: every one not
    /// settled, and those settled less than a day past their deadline.
    pub fn open_tasks(&self) -> Result<Vec<WorkRecord>> {
        self.tasks(OPEN_TASKS, [])
    }

    /// The tasks in `state`, oldest first, through the `work_state` index.
    pub fn tasks_in(&self, state: WorkState) -> Result<Vec<WorkRecord>> {
        let state = serde_json::to_value(state)?;
        self.tasks(TASKS_IN, [state.as_str()])
    }

    /// The tasks that hold, or wait for, a place in their session's queue
    /// (`UNFINISHED`, at most `MAX_QUEUED`), oldest first. A task of unknown
    /// outcome holds its session's queue too, but isn't read here: there may
    /// be thousands (`holds_unknown_outcome`).
    pub fn active_tasks(&self) -> Result<Vec<WorkRecord>> {
        self.tasks(
            "SELECT id,record FROM work WHERE state IN ('queued','blocked','submitting','submitted') ORDER BY rowid",
            [],
        )
    }

    /// The delegated tasks of `principal` that wait or run (`queued`,
    /// `blocked`, `submitting`, `submitted`), oldest first: what a control
    /// record's effects act on (`delegated::effects::act`), the principal
    /// filtered in SQL so no other sender's record is parsed. A row whose
    /// record isn't JSON is left out here (the passes that read every task
    /// settle it, `fail_unreadable`).
    pub fn delegated_active_of(&self, principal: &str) -> Result<Vec<WorkRecord>> {
        self.tasks(
            "SELECT id,record FROM work WHERE state IN ('queued','blocked','submitting','submitted')
            AND CASE WHEN json_valid(record) THEN json_extract(record,'$.delegated.principal') END=?1
            ORDER BY rowid",
            [principal],
        )
    }

    /// A task of unknown outcome holds `session_id`'s queue (until it
    /// expires or a reply proves its turn ran; a delegated one until its
    /// deadline, design I.4.6), through `work_waits`.
    pub fn holds_unknown_outcome(&self, session_id: &str) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM work_waits WHERE session_id=?1 AND state='outcome_unknown')",
            [session_id],
            |r| r.get(0),
        )?)
    }

    fn capacity(&self, table: &str) -> Result<()> {
        if open_records(&self.db, table)? >= MAX_RECORDS {
            bail!("host work receipt capacity reached");
        }
        Ok(())
    }

    pub fn reserve_launch(&self, record: &LaunchRecord) -> Result<bool> {
        if let Some(old) = self.launch(&record.status.request_id)? {
            if old.principal != record.principal || old.digest != record.digest {
                bail!("request_id_reused");
            }
            return Ok(false);
        }
        self.capacity("launches")?;
        self.db.execute(
            "INSERT INTO launches(id,record) VALUES(?1,?2)",
            params![record.status.request_id, serde_json::to_string(record)?],
        )?;
        Ok(true)
    }

    pub fn save_launch(&self, record: &LaunchRecord) -> Result<()> {
        if self.db.execute(
            "UPDATE launches SET record=?2 WHERE id=?1",
            params![record.status.request_id, serde_json::to_string(record)?],
        )? != 1
        {
            bail!("missing launch reservation");
        }
        Ok(())
    }

    /// Another task fits: within the record and the active queue capacity.
    pub fn has_room(&self) -> Result<bool> {
        let tasks = open_records(&self.db, "work")?;
        let active: usize = self.db.query_row(UNFINISHED, [], |r| r.get(0))?;
        Ok(tasks < MAX_RECORDS && active < MAX_QUEUED)
    }

    /// Whether [`Store::enqueue`] has room for one more task now: the open
    /// records' capacity and the unfinished tasks' bound. A request that
    /// stores its task after acting (`work_interrupt` with `rollback`, whose
    /// Esc goes first) asks before acting, so neither bound refuses it
    /// after. `Err` only when the store can't be read.
    pub fn work_room(&self) -> Result<bool> {
        if open_records(&self.db, "work")? >= MAX_RECORDS {
            return Ok(false);
        }
        let active: usize = self.db.query_row(UNFINISHED, [], |r| r.get(0))?;
        Ok(active < MAX_QUEUED)
    }

    /// The rollback task of `task_id` (`work_interrupt` with `rollback`),
    /// if one was stored: one per interrupted task. A row whose record isn't
    /// JSON is no rollback task here (the passes that read every task settle
    /// it, `fail_unreadable`).
    pub fn rollback_task_of(&self, task_id: &str) -> Result<Option<String>> {
        Ok(self
            .db
            .query_row(
                "SELECT id FROM work WHERE CASE WHEN json_valid(record)
                THEN json_extract(record,'$.rollback_of.task_id') END=?1 LIMIT 1",
                [task_id],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn enqueue(&self, record: &WorkRecord) -> Result<bool> {
        if let Some(old) = self.work(&record.task.task_id)? {
            if old.principal != record.principal || old.digest != record.digest {
                bail!("request_id_reused");
            }
            return Ok(false);
        }
        self.capacity("work")?;
        let active: usize = self.db.query_row(UNFINISHED, [], |r| r.get(0))?;
        if active >= MAX_QUEUED {
            bail!("task queue is full");
        }
        let state = serde_json::to_value(record.status.state)?;
        // A delegated native task's `hint_id`, drawn at its admission
        // (designs/offline-tasks.md §4.4).
        self.db.execute(
            "INSERT INTO work(id,record,state,hint_id) VALUES(?1,?2,?3,?4)",
            params![
                record.task.task_id,
                serde_json::to_string(record)?,
                state.as_str().unwrap(),
                crate::runtime::delegated::task_hints::hint_id_for(record)
            ],
        )?;
        self.owe_admission_hint(record);
        Ok(true)
    }

    /// A closed record (designs/offline-tasks.md §3.4): a task the host took
    /// from a native's mailbox and couldn't admit, inserted settled
    /// (`failed` or `expired`, with why), in the caller's transaction. It
    /// takes no queue slot, and is stored whatever the open records'
    /// capacity (`the host is at capacity` is one of its reasons): it is
    /// what its sender reads of the task, their number is bounded by the
    /// native mailbox (each one a claimed object of a native holding
    /// `control`), and it closes as any settled record does, a day past its
    /// deadline. A record of its id there already is `request_id_reused`
    /// (the caller deduplicated first). A refused task's closed record keeps
    /// only its ids and deadline: its target's `session_id` and
    /// `process_gen` are empty, which code walking records' targets must
    /// allow for.
    pub fn insert_closed(&self, record: &WorkRecord) -> Result<()> {
        if !matches!(record.status.state, WorkState::Failed | WorkState::Expired) {
            bail!("a closed record is failed or expired");
        }
        if self.work(&record.task.task_id)?.is_some() {
            bail!("request_id_reused");
        }
        let state = serde_json::to_value(record.status.state)?;
        self.db.execute(
            "INSERT INTO work(id,record,state,hint_id) VALUES(?1,?2,?3,?4)",
            params![
                record.task.task_id,
                serde_json::to_string(record)?,
                state.as_str().unwrap(),
                crate::runtime::delegated::task_hints::hint_id_for(record)
            ],
        )?;
        // Its one hint tells it settled (designs/offline-tasks.md §4.4).
        self.owe_admission_hint(record);
        Ok(())
    }

    /// Tasks awaiting their result or whose outcome is unknown expire at
    /// their deadline, whoever sent them and whatever became of their reply
    /// or return grant (spec section 10), so none waits, or holds its
    /// session's queue, forever; before it, one whose sender's authorization
    /// expired fails (`AUTHORIZATION_EXPIRED`). Read by `work_waits`' due
    /// time, so a pass reads only what is due. A record that can't be read
    /// (`work_waits` has no deadline for it, so it is due at once) is
    /// settled as such (`fail_unreadable`). Returns how many settled.
    ///
    /// A delegated task (one with an admission record) compares its deadline
    /// with the delegated clock instead (`now_d`, §11.6 "Deadline
    /// comparisons"; without a reading, the wall clock, which `D` never
    /// trails), and no authorization expiry fails it (design I.2: expiry
    /// stops new requests only). v1 rows are read by the wall clock and
    /// delegated ones by `D`, each through an index on its due time
    /// (`work_waits.delegated`), so a pass with `D` ahead reads no v1 row
    /// before its time. A delegated task of unknown outcome doesn't expire
    /// (design I.4.6, §11.6 "Unknown outcomes"): at its deadline it stops
    /// holding its session, its detail `deadline passed; outcome unknown`,
    /// and stays `outcome_unknown`, unresolved, with its alert, until it is
    /// resolved (`deadline_passed`: its `work_waits` row goes, so no pass
    /// reads it again; no reply moves it any more).
    pub fn settle_due(&self, now: u64, now_d: Option<u64>) -> Result<usize> {
        let d = now_d.unwrap_or(now);
        let mut due = Vec::new();
        let mut take = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> Result<()> {
            let mut q = self.db.prepare(sql)?;
            let rows = q.query_map(params, |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    vec![r.get(1)?, r.get(2)?],
                    r.get::<_, bool>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?;
            for row in rows {
                let (id, values, delegated, state) = row?;
                match waiting(values) {
                    None => due.push((id, Some(RECORD_UNREADABLE))),
                    Some((deadline, _)) if delegated => {
                        if d >= deadline {
                            let unknown = state == "outcome_unknown";
                            due.push((id, unknown.then_some(DEADLINE_PASSED_OUTCOME_UNKNOWN)));
                        }
                    }
                    Some((deadline, _)) if now >= deadline => due.push((id, None)),
                    Some((_, accepted))
                        if accepted
                            .authorization_expires_at
                            .is_some_and(|at| now >= at) =>
                    {
                        due.push((id, Some(AUTHORIZATION_EXPIRED)))
                    }
                    Some(_) => {}
                }
            }
            Ok(())
        };
        // Due by the wall clock: v1's rows, and delegated ones `D` (never
        // behind the wall clock) settles too.
        take(DUE_BY_WALL, &[&now])?;
        // Delegated rows due by `D` only, through their own index: no v1 row
        // due between the wall clock and `D` is read.
        if d > now {
            take(DUE_BY_D, &[&now, &d])?;
        }
        self.settle(due)
    }

    /// Delegated tasks awaiting their result whose deadline `D` reached
    /// (design I.6.2 step 6, at a start's recovery): expired, as
    /// `settle_due` expires them, through the delegated rows' due index.
    /// The tasks it expired.
    pub fn settle_awaiting_delegated(&self, d: u64) -> Result<Vec<String>> {
        let mut q = self.db.prepare(
            "SELECT id,expires_at,authorization_expires_at FROM work_waits
            WHERE delegated=1 AND due_ms<=?1 AND state='awaiting_result'",
        )?;
        let rows = q.query_map([d], |r| {
            Ok((r.get::<_, String>(0)?, vec![r.get(1)?, r.get(2)?]))
        })?;
        let mut due = Vec::new();
        for row in rows {
            let (id, values) = row?;
            match waiting(values) {
                None => due.push((id, Some(RECORD_UNREADABLE))),
                Some((deadline, _)) if d >= deadline => due.push((id, None)),
                Some(_) => {}
            }
        }
        let expired = due
            .iter()
            .filter(|(_, why)| why.is_none())
            .map(|(id, _)| id.clone())
            .collect();
        self.settle(due)?;
        Ok(expired)
    }

    /// Whether an open task is a delegated sender's: the store then needs
    /// the delegated clock, whatever the hook says now (step 4, Decision
    /// 10). Read through `open_records`, so closed records cost nothing.
    pub fn has_delegated(&self) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM open_records o CROSS JOIN work w ON w.id=o.id
            WHERE o.kind='work' AND json_extract(w.record,'$.delegated') IS NOT NULL)",
            [],
            |r| r.get(0),
        )?)
    }

    /// The launch projects (`project`, host-private) of the open delegated
    /// tasks admitted under a `projects` scope (ruling T20c): what the
    /// bridge has hashed under every kid in use, whatever became of their
    /// sessions. Read through `open_records`, so closed records cost
    /// nothing.
    pub fn delegated_projects(&self) -> Result<BTreeSet<String>> {
        let mut st = self.db.prepare(
            "SELECT DISTINCT json_extract(w.record,'$.project') FROM open_records o
            CROSS JOIN work w ON w.id=o.id
            WHERE o.kind='work'
            AND json_type(w.record,'$.delegated.scope_at_admission.projects')='array'",
        )?;
        let projects = st
            .query_map([], |r| r.get::<_, Option<String>>(0))?
            .filter_map(|p| p.transpose())
            .collect::<rusqlite::Result<_>>()?;
        Ok(projects)
    }

    /// Before its deadline, a task awaiting its result or of unknown
    /// outcome that `lost` names a reason for (from what it was accepted
    /// under: its sender's authority, its route and profile approval) fails
    /// with it, and its return grant ends: its sender can't complete it, nor
    /// its agent answer it. Nothing is resubmitted. It reads every such task
    /// (the columns `work_waits` keeps, never a record), so it runs only
    /// when what `lost` depends on changed. Returns how many settled.
    pub fn settle_lost(
        &self,
        now: u64,
        mut lost: impl FnMut(&Accepted) -> Option<&'static str>,
    ) -> Result<usize> {
        let mut due = Vec::new();
        {
            // A delegated task has its own rules (design I.3.3: awaiting and
            // unknown ones are kept) and its deadline is `settle_due`'s, on
            // the delegated clock: never v1's.
            let mut q = self.db.prepare(
                "SELECT id,expires_at,principal,control_gen,authorization_expires_at,
                route_id,route_revision,profile_id,profile_revision,project FROM work_waits
                WHERE delegated=0",
            )?;
            let rows = q.query_map([], |r| {
                let values = [1, 4, 2, 3, 5, 6, 7, 8, 9]
                    .into_iter()
                    .map(|i| r.get(i))
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok((r.get::<_, String>(0)?, values))
            })?;
            for row in rows {
                let (id, values) = row?;
                match waiting(values) {
                    None => due.push((id, Some(RECORD_UNREADABLE))),
                    Some((deadline, _)) if now >= deadline => due.push((id, None)),
                    Some((_, accepted)) => {
                        if let Some(why) = lost(&accepted) {
                            due.push((id, Some(why)));
                        }
                    }
                }
            }
        }
        self.settle(due)
    }

    /// `settle_due`, then `settle_lost`.
    #[cfg(test)]
    pub fn settle_overdue(
        &self,
        now: u64,
        lost: impl FnMut(&Accepted) -> Option<&'static str>,
    ) -> Result<usize> {
        Ok(self.settle_due(now, None)? + self.settle_lost(now, lost)?)
    }

    /// Expires each of `due` (no reason) or fails it with its reason; an
    /// open return grant ends with an expired task, an open or consumed one
    /// with a failed task; a record that can't be read is settled as such
    /// (`fail_unreadable`). A delegated task of unknown outcome at its
    /// deadline (`DEADLINE_PASSED_OUTCOME_UNKNOWN`) settles nothing: it
    /// stops holding its session, with that detail, and stays
    /// `outcome_unknown` with its alert (design I.4.6). Writes only what is
    /// due; returns how many.
    fn settle(&self, due: Vec<(String, Option<&'static str>)>) -> Result<usize> {
        if due.is_empty() {
            return Ok(0);
        }
        let tx = self.db.unchecked_transaction()?;
        for (id, why) in &due {
            if *why == Some(RECORD_UNREADABLE) {
                self.fail_unreadable(id)?;
                continue;
            }
            let Some(mut record) = self.readable_work(id)? else {
                continue;
            };
            if *why == Some(DEADLINE_PASSED_OUTCOME_UNKNOWN) {
                record.deadline_passed = true;
                record.status.detail = DEADLINE_PASSED_OUTCOME_UNKNOWN.into();
                self.save_work(&record)?;
                continue;
            }
            let end = match why {
                Some(why) => {
                    record.status.state = WorkState::Failed;
                    record.status.detail = (*why).into();
                    "UPDATE return_grants SET state='ended'
                    WHERE task_id=?1 AND state IN ('open','consumed')"
                }
                None => {
                    record.status.detail = if record.status.state == WorkState::OutcomeUnknown {
                        EXPIRED_UNKNOWN
                    } else {
                        EXPIRED_AWAITING
                    }
                    .into();
                    record.status.state = WorkState::Expired;
                    "UPDATE return_grants SET state='ended' WHERE task_id=?1 AND state='open'"
                }
            };
            self.save_work(&record)?;
            tx.execute(end, [id])?;
        }
        tx.commit()?;
        Ok(due.len())
    }

    /// The delegated clock's record in the store at `state`, read only (none
    /// without the store or the row): what the clock reads at a start before
    /// the store opens (`host_clock::start_reading`).
    pub fn clock_at(state: &Path) -> Result<Option<rusqlite::types::Value>> {
        let path = state.join("host-work.sqlite");
        if !path.exists() {
            return Ok(None);
        }
        let db = Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        Ok(db
            .query_row("SELECT state FROM clock WHERE id=1", [], |r| r.get(0))
            .optional()
            .or_else(|e| match e {
                // A store made before the clock's table: no record.
                rusqlite::Error::SqliteFailure(_, Some(m)) if m.contains("no such table") => {
                    Ok(None)
                }
                e => Err(e),
            })?)
    }

    /// The principals of every task in the store in `state` not settled yet
    /// (its sender's authority over it still matters), read without opening
    /// it for writing; none when there is no store yet.
    pub fn named_principals_at(state: &Path) -> Result<HashSet<String>> {
        let path = state.join("host-work.sqlite");
        if !path.exists() {
            return Ok(HashSet::new());
        }
        let db = Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let mut q = db.prepare(NAMED_PRINCIPALS)?;
        q.query_map([], |r| r.get::<_, String>(0))?
            .map(|r| Ok(r?))
            .collect()
    }

    /// The open records due to close at `cutoff` (`open_records`; a closed
    /// one is never read again): tasks completed, failed, cancelled or
    /// expired whose reply is no longer publishing and whose reply's
    /// carrier (the task delivering it to its local sender) settled too;
    /// messages whose tasks all settled; local sends never accepted
    /// (refused or expired); launches no longer starting. Every task of a
    /// message has the message's deadline (`Message::task`, the local
    /// `local_task`), and a reply's carrier its task's.
    fn payloads_due(&self, cutoff: u64) -> Result<Due> {
        let ids = |sql: &str| -> Result<Vec<String>> {
            let mut q = self.db.prepare(sql)?;
            let ids = q
                .query_map([cutoff], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            Ok(ids)
        };
        let mut messages = ids(DUE_MESSAGES)?;
        messages.extend(ids(DUE_SENDS)?);
        Ok(Due {
            tasks: ids(DUE_TASKS)?,
            messages,
            launches: ids(DUE_LAUNCHES)?,
        })
    }

    /// Closes what settled a day past its deadline (`PAYLOAD_RETENTION_MS`,
    /// `payloads_due`): its payloads go and every record stays, so every
    /// query and retry is answered as before, but it no longer counts
    /// toward `MAX_RECORDS`. Payloads: a task's prompt and context text
    /// (`WorkRecord::drop_payload`) with its reply's text and context
    /// (`Reply::drop_payload`), except a delegated task's reply once its
    /// task settled: that is kept 30 days after the settling, in its own
    /// budget (design I.4.7; `kept_bytes`, `drop_kept_replies`), the task
    /// closed all the same; a message's text and context text, and those
    /// of its local outbox envelope and publication; the uploads that only
    /// closed tasks name (their bytes and cached PNG; the tasks keep their
    /// descriptors). A launch carries none. Each record leaves
    /// `open_records` and gets its `closed_records` marker in the same
    /// transaction. A live task is never touched, nor what it needs; an
    /// upload no task ever named stays (its own bound holds it). Returns
    /// whose payloads it dropped.
    pub fn drop_payloads(&self, now: u64) -> Result<Dropped> {
        let due = self.payloads_due(now.saturating_sub(PAYLOAD_RETENTION_MS))?;
        if due == Due::default() {
            return Ok(Dropped::default());
        }
        // `self.work`, `self.save_work` and `self.message` run on the same
        // connection, inside this transaction.
        let tx = self.db.unchecked_transaction()?;
        let text = |sql: &str, id: &str| -> Result<Option<String>> {
            Ok(tx.query_row(sql, [id], |r| r.get(0)).optional()?)
        };
        let close = |table: &str, id: &str| -> Result<()> {
            tx.execute(
                "DELETE FROM open_records WHERE kind=?1 AND id=?2",
                params![table, id],
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO closed_records(kind,id,at_ms) VALUES(?1,?2,?3)",
                params![table, id, now],
            )?;
            Ok(())
        };
        let mut uploads = BTreeSet::new();
        let mut task_sessions = BTreeSet::new();
        for id in &due.tasks {
            // One that can't be read is closed as it is.
            let Some(mut record) = self.readable_work(id)? else {
                continue;
            };
            task_sessions.insert(record.task.target.session_id.clone());
            record.drop_payload();
            self.save_work(&record)?;
            let reply = tx
                .query_row(
                    "SELECT record,retain_until_ms FROM results WHERE task_id=?1",
                    [id],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<u64>>(1)?)),
                )
                .optional()?;
            if let Some((reply, until)) = reply {
                let mut reply: super::collab::results::Reply = serde_json::from_str(&reply)?;
                if record.delegated.is_some() && until.is_some_and(|u| u > now) && !reply.dropped {
                    // A delegated task's reply, its task settled: kept 30
                    // days after that (design I.4.7), in the kept replies'
                    // own budget (`drop_kept_replies`).
                    tx.execute(
                        "UPDATE results SET kept_bytes=?2 WHERE task_id=?1",
                        params![id, reply.payload_bytes()],
                    )?;
                } else {
                    reply.drop_payload();
                    tx.execute(
                        "UPDATE results SET record=?2 WHERE task_id=?1",
                        params![id, serde_json::to_string(&reply)?],
                    )?;
                }
            }
            for a in &record.task.attachments {
                uploads.insert((record.attachment_owner.clone(), a.attachment_id.clone()));
            }
            close("work", id)?;
        }
        for id in &due.messages {
            if let Some(mut record) = self.message(id)? {
                drop_message_payload(&mut record.message);
                tx.execute(
                    "UPDATE messages SET record=?2 WHERE id=?1",
                    params![id, serde_json::to_string(&record)?],
                )?;
                close("messages", id)?;
            }
            if let Some(envelope) = text("SELECT envelope FROM outbox WHERE message_id=?1", id)? {
                let mut envelope: Message = serde_json::from_str(&envelope)?;
                drop_message_payload(&mut envelope);
                tx.execute(
                    "UPDATE outbox SET envelope=?2 WHERE message_id=?1",
                    params![id, serde_json::to_string(&envelope)?],
                )?;
                close("outbox", id)?;
            }
            if let Some(publication) =
                text("SELECT record FROM publications WHERE message_id=?1", id)?
            {
                let mut publication: super::collab::Publication =
                    serde_json::from_str(&publication)?;
                publication.drop_payload();
                tx.execute(
                    "UPDATE publications SET record=?2 WHERE message_id=?1",
                    params![id, serde_json::to_string(&publication)?],
                )?;
            }
        }
        for id in &due.launches {
            close("launches", id)?;
        }
        // An upload goes once no open task names it.
        let mut removed = Vec::new();
        for (owner, id) in uploads {
            let named: bool = tx.query_row(NAMED_UPLOAD, params![owner, id], |r| r.get(0))?;
            if !named
                && tx.execute(
                    "DELETE FROM attachments WHERE owner=?1 AND id=?2",
                    params![owner, id],
                )? == 1
            {
                removed.push((owner, id));
            }
        }
        // The verified cache files of removed uploads go first, so no crash
        // leaves one behind (a prompt that needs one rebuilds it from the
        // database).
        for (owner, id) in &removed {
            if valid_owner(owner) && atem_client::session::wire::is_uuid_v4(id) {
                let _ = std::fs::remove_file(
                    self.state
                        .join("attachments")
                        .join(owner)
                        .join(format!("{id}.png")),
                );
            }
        }
        tx.commit()?;
        Ok(Dropped {
            tasks: due.tasks.len(),
            messages: due.messages.len(),
            uploads: removed.len(),
            task_sessions,
        })
    }

    /// The delegated replies kept past their task's payload drop
    /// (`drop_payloads`, design I.4.7): those whose 30 days after their task
    /// settled passed (`KEPT_REPLY_MS`) drop their text and context, as a
    /// v1 reply's drop; then, while the rest hold more than `budget` bytes,
    /// the oldest go first, before their time. Records, digests and states
    /// stay.
    pub fn drop_kept_replies(&self, now: u64, budget: u64) -> Result<KeptDropped> {
        let tx = self.db.unchecked_transaction()?;
        let drop = |id: &str| -> Result<()> {
            let record: String =
                tx.query_row("SELECT record FROM results WHERE task_id=?1", [id], |r| {
                    r.get(0)
                })?;
            let mut reply: super::collab::results::Reply = serde_json::from_str(&record)?;
            reply.drop_payload();
            tx.execute(
                "UPDATE results SET record=?2,kept_bytes=NULL WHERE task_id=?1",
                params![id, serde_json::to_string(&reply)?],
            )?;
            Ok(())
        };
        let kept = |sql: &str, values: &[u64]| -> Result<Vec<(String, u64)>> {
            let mut q = tx.prepare(sql)?;
            let rows = q.query_map(rusqlite::params_from_iter(values), |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        };
        let expired = kept(KEPT_DUE, &[now])?;
        for (id, _) in &expired {
            drop(id)?;
        }
        let mut total: u64 = tx.query_row(KEPT_TOTAL, [], |r| r.get(0))?;
        let mut early = 0;
        while total > budget {
            let Some((id, bytes)) = kept(KEPT_OLDEST, &[])?.pop() else {
                break;
            };
            drop(&id)?;
            total = total.saturating_sub(bytes);
            early += 1;
        }
        tx.commit()?;
        Ok(KeptDropped {
            expired: expired.len(),
            early,
        })
    }

    /// Writes the task. Its return grant, if it has one the change may
    /// concern (open or consumed, or ended while the task waits for its
    /// result), is due at once (`grant_dues`: `collab_result_pass` takes it
    /// on its next pass), so no pass has to read grants nothing happened to.
    /// A delegated task's alert follows its state in the same transaction
    /// (`track_alert`: raised when it becomes `outcome_unknown`, ended when
    /// it leaves it or is resolved; host-work-v1 §11.3), in the caller's
    /// transaction or, without one, in its own.
    pub fn save_work(&self, record: &WorkRecord) -> Result<()> {
        let tx = (record.delegated.is_some() && self.db.is_autocommit())
            .then(|| self.db.unchecked_transaction())
            .transpose()?;
        self.write_work(record)?;
        if let Some(tx) = tx {
            tx.commit()?;
        }
        Ok(())
    }

    /// A task completed at its turn's end (designs/task-results.md §1.8):
    /// `record` (`completed`) and its answer `reply` (a submitted row, the
    /// task's one reply, replacing one refused for good) in one `BEGIN
    /// IMMEDIATE` transaction, so a crash before it leaves the task as it
    /// was and the next pass decides again. Without an answer, a refused
    /// reply goes with it: the task completed with none, so `reply_query`
    /// answers `null`. A reply publishing or submitted is never replaced
    /// (`request_id_reused`, nothing written). The row is written first,
    /// so a delegated task's reply gets its 30 days as the task settles
    /// (`write_work`).
    pub fn complete_task(
        &self,
        record: &WorkRecord,
        reply: Option<&super::collab::results::ResultRow>,
    ) -> Result<()> {
        let tx = self.immediate()?;
        self.write_completed(&tx, record, reply)?;
        tx.commit()?;
        Ok(())
    }

    /// [`Store::complete_task`]'s writes, in the caller's transaction `tx`
    /// (a reply's refusal and the answer that replaces it, one commit).
    pub fn write_completed(
        &self,
        tx: &rusqlite::Transaction<'_>,
        record: &WorkRecord,
        reply: Option<&super::collab::results::ResultRow>,
    ) -> Result<()> {
        match reply {
            Some(row) => super::collab::results::store_answer(tx, row)?,
            None => {
                tx.execute(
                    "DELETE FROM results WHERE task_id=?1 AND state='refused'",
                    [&record.task.task_id],
                )?;
            }
        }
        self.write_work(record)
    }

    fn write_work(&self, record: &WorkRecord) -> Result<()> {
        let state = serde_json::to_value(record.status.state)?;
        // A delegated native task settling owes its sender a hint
        // (designs/offline-tasks.md §4.4), read before the write.
        let settles = self.settles_on_write(record)?;
        if self.db.execute(
            "UPDATE work SET record=?2,state=?3 WHERE id=?1",
            params![
                record.task.task_id,
                serde_json::to_string(record)?,
                state.as_str().unwrap()
            ],
        )? != 1
        {
            bail!("missing work reservation");
        }
        // Where its turn is found again by its session's process
        // (`task_turns`; designs/task-results.md §3.2).
        if let Some(message) = &record.user_message_id {
            self.db.execute(
                "INSERT OR IGNORE INTO task_turns(session_id,process_gen,user_message_id,task_id)
                VALUES(?1,?2,?3,?4)",
                params![
                    record.task.target.session_id,
                    record.task.target.process_gen,
                    message,
                    record.task.task_id
                ],
            )?;
        }
        let waits = matches!(
            record.status.state,
            WorkState::AwaitingResult | WorkState::OutcomeUnknown
        );
        self.db.execute(
            "INSERT OR REPLACE INTO grant_dues(task_id,due_ms) SELECT task_id,0 FROM return_grants
            WHERE task_id=?1 AND (state IN ('open','consumed') OR ?2)",
            params![record.task.task_id, waits],
        )?;
        // A delegated task settled: its reply, if it has one (or once it
        // has: a reply after a `failed` resolution is written with its
        // task), is kept 30 days from now (design I.4.7). Once only.
        if record.delegated.is_some()
            && matches!(
                record.status.state,
                WorkState::Completed
                    | WorkState::Failed
                    | WorkState::Cancelled
                    | WorkState::Expired
            )
        {
            self.db.execute(
                "UPDATE results SET retain_until_ms=?2 WHERE task_id=?1 AND retain_until_ms IS NULL",
                params![
                    record.task.task_id,
                    crate::session_protocol::membership::host_now()
                        .wall_ms
                        .saturating_add(KEPT_REPLY_MS)
                ],
            )?;
        }
        if settles {
            self.owe_settling_hint(record);
        }
        self.track_alert(&self.db, record)
    }

    /// At a start: a launch still starting is started (its worker is
    /// live), failed when it created its workspace (`{create}`,
    /// `LaunchedWorkspace::created`) and was never handed to the launcher
    /// (`LaunchedWorkspace::handed`, written before it is): [`NEVER_READY`]
    /// when that workspace never got ready (`never_ready` of its id: its
    /// record still `preparing`, `failed`, or missing), else
    /// [`NOT_HANDED`]; else of unknown outcome; and a
    /// task found submitting is of unknown outcome; neither is ever retried. Identities stay for the life of
    /// the database (`drop_payloads` drops payloads only), so a retry is
    /// always answered from its record, never turned into new work. A
    /// delegated task (one with an admission record) is left to its own
    /// recovery, by its attempt's receipt (design I.6.3, the bridge's
    /// `recover_delegated`): its attempt may be proven never run.
    pub fn recover(
        &self,
        sessions: &BTreeMap<crate::session::SessionId, super::broker::BrokerSession>,
        never_ready: &dyn Fn(&str) -> bool,
    ) -> Result<()> {
        // A launch still starting is open (it closes only once settled).
        for mut record in self.open_launches()? {
            if record.status.state != LaunchState::Starting {
                continue;
            }
            // Waiting for its sign-in, nothing started: that sign-in ended
            // with the runtime (designs/agent-auth.md §4).
            if let Some(report) = record
                .report
                .as_mut()
                .filter(|r| r.check == agent_options::AuthCheck::SigningIn)
            {
                report.refused(agent_options::Refusal::SignInFailed);
                record.status.state = LaunchState::Failed;
                record.status.detail = Some(SIGN_IN_ENDED_AT_START.into());
                self.save_launch(&record)?;
                continue;
            }
            let session = crate::session::SessionId::parse(&record.status.session_id)
                .and_then(|id| sessions.get(&id));
            if session.is_some_and(|s| s.process_gen == record.status.process_gen && s.is_live()) {
                record.status.state = LaunchState::Started;
            } else if let Some(w) = record.workspace.as_ref().filter(|w| w.created && !w.handed) {
                // A launch that creates its workspace goes to the launcher
                // only once its record says so: this one never did, so
                // nothing was spawned.
                let detail = match never_ready(&w.id) {
                    true => NEVER_READY,
                    false => NOT_HANDED,
                };
                record.status.state = LaunchState::Failed;
                record.status.detail = Some(detail.into());
            } else {
                record.status.state = LaunchState::OutcomeUnknown;
            }
            self.save_launch(&record)?;
        }
        for mut record in self.tasks_in(WorkState::Submitting)? {
            if record.delegated.is_some() {
                continue;
            }
            record.status.state = WorkState::OutcomeUnknown;
            record.status.detail =
                "submission interrupted; recover its receipt before any further action".into();
            self.save_work(&record)?;
        }
        Ok(())
    }
}

/// A crash image of a store in `state` (a run killed mid-write): its
/// database and hot rollback journal as they were inside a write
/// transaction that spilled to the database file, copied while the
/// transaction is open. Its tables are a fresh store's, `filler` too.
#[cfg(test)]
pub(in crate::runtime) fn hot_journal_store(state: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let live = tempfile::tempdir().unwrap();
    drop(Store::open(live.path()).unwrap());
    let file = live.path().join(STORE_FILE);
    let db = Connection::open(&file).unwrap();
    db.execute_batch("CREATE TABLE filler (x BLOB); PRAGMA cache_size = 2;")
        .unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    for _ in 0..64 {
        db.execute("INSERT INTO filler(x) VALUES(zeroblob(4096))", [])
            .unwrap();
    }
    super::worker::private_dir(state).unwrap();
    for name in [STORE_FILE, "host-work.sqlite-journal"] {
        std::fs::copy(live.path().join(name), state.join(name)).unwrap();
        std::fs::set_permissions(state.join(name), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    db.execute_batch("ROLLBACK").unwrap();
}

pub const EXAMPLE: &str = include_str!("../../configs/runtime.example.toml");

/// Read once at runtime startup, for both the broker and its links; its
/// `runtime.log` line names the result and why ([`startup_line`]).
pub(super) fn startup_features(dir: &Path) -> (HostFeatures, HostMode) {
    let (features, mode, line) = startup_logged(dir);
    eprintln!("atem runtime: {line}");
    (features, mode)
}

/// [`startup`], and its `runtime.log` line ([`startup_line`]).
fn startup_logged(dir: &Path) -> (HostFeatures, HostMode, String) {
    let (features, mode, unloaded) = startup_read(dir);
    let line = startup_line(&mode, unloaded.as_deref());
    (features, mode, line)
}

/// The start's `runtime.log` line: the mode and why
/// ([`HostMode::log_line`]), and, when `runtime.toml` didn't load
/// (`unloaded`, why), that its `[delegated]` and `[host_senders]` opt-ins
/// weren't read: they count as off for this whole run, even once the file
/// is fixed (the opt-ins are read only at a start).
fn startup_line(mode: &HostMode, unloaded: Option<&str>) -> String {
    let mut line = mode.log_line();
    if let Some(error) = unloaded {
        line.push_str(&format!(
            "; runtime.toml doesn't load ({error}), so its [delegated] and [host_senders] opt-ins weren't read and count as off for this whole run, even once the file is fixed; fix it, run `atem runtime check`, then `atem runtime restart`"
        ));
    }
    line
}

/// What a host-work store keeps of an earlier opt-in (or of debug-hook
/// runs), as read at a runtime's start ([`Store::kept_at_start`]), or as a
/// running host has it (`HostBridge::host_senders_status`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Kept {
    /// The store has control tables (a control state).
    pub controls: bool,
    /// Services its committed standings show revoked and the pinned device
    /// list, as this host durably applied it, hasn't removed: they keep
    /// the mode.
    pub revoked: usize,
    /// Services revoked and removed, an acknowledgment still owed for their
    /// records: they keep the mode until it is delivered.
    pub owing: usize,
    /// Services revoked and since removed from the pinned device list as
    /// this host durably applied it, nothing owed for their records: they
    /// no longer keep the mode (the removal: agreed with Astation, #120
    /// 7450924202; the acknowledgments: Atem's own condition, stricter
    /// than that answer). Their revoke stays as it is, enforced by any run
    /// that reads it.
    pub removed: usize,
    /// Services held and not revoked.
    pub held: usize,
    /// Its control state was never read in full, or a reset's read from 0
    /// is under way: what it holds in force isn't known yet.
    pub unread: bool,
    /// A service's record is waiting to apply (pending).
    pub pending: bool,
    /// A stored service part the load's strict reader refuses: it may hold
    /// anything.
    pub damaged: bool,
    /// Delegated tasks not settled ([`Store::open_delegated`]).
    pub tasks: usize,
}

impl Kept {
    /// Something an opted-out host keeps enforcing or finishing: a service
    /// revoked or held, a control state not settled (unread, a service's
    /// record pending, a part that doesn't read), a delegated task open.
    pub fn any(&self) -> bool {
        self.revoked > 0
            || self.owing > 0
            || self.held > 0
            || self.unread
            || self.pending
            || self.damaged
            || self.tasks > 0
    }
}

/// What a runtime runs of delegated host work (host-work-v1 §11), decided
/// once at its start ([`startup`]) and not again until the next start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostMode {
    /// Opted in (`[delegated] enabled = true` or `[host_senders] enabled =
    /// true` ([`Config::opted_in_by`]), or the debug hook's
    /// `host.delegated`, named by `by`): `host.delegated` in the welcome,
    /// new tasks of native members and covered services delegated, the
    /// control feeds read and enforced, `host.native_mail` and
    /// `host.task_hints` with it (designs/offline-tasks.md §3.1, §4.4);
    /// `host.senders` only with `[host_senders]` (or the hook's).
    On { by: &'static str },
    /// Not opted in (neither setting), with something kept from an
    /// earlier opt-in ([`Kept::any`]), or a store that can't be read at
    /// the start (`Err`, why): only the control feeds' enforcement for
    /// services (the Station's feed read, services refused while
    /// unchecked, revoked or held); delegated tasks already admitted
    /// finish or expire under their rules; no `host.delegated`, new tasks
    /// v1, and no store without a control state made into one with.
    ControlsOnly(std::result::Result<Kept, String>),
    /// Not opted in and nothing kept: host work v1, no Station control
    /// call (as without delegated host work).
    Off,
}

impl HostMode {
    /// The features the mode runs (`host_senders`: `[host_senders] enabled
    /// = true`), the debug hook's `host.alerts` with `host.delegated`.
    /// `host.native_mail` runs whenever `host.delegated` does
    /// (designs/offline-tasks.md §3.1), unless the debug hook, with
    /// `host.delegated`, turns it off (`-host.native_mail`; a release
    /// build's hook is always off). Unlock custody (#234) runs in every
    /// mode, whatever these are (`HostBridge::custody_runs`: a pinned list).
    fn features(&self, host_senders: bool, hook: HostFeatures) -> HostFeatures {
        match self {
            HostMode::On { .. } => HostFeatures {
                delegated: true,
                alerts: hook.alerts,
                senders: host_senders || hook.senders,
                native_mail: !hook.delegated || hook.native_mail,
                controls: true,
            },
            HostMode::ControlsOnly(_) => HostFeatures {
                controls: true,
                ..HostFeatures::default()
            },
            HostMode::Off => HostFeatures::default(),
        }
    }

    /// What is kept, for `runtime.log`, `atem status` and `atem runtime
    /// check`: `control-feed enforcement for N revoked/held services, M
    /// delegated tasks finishing`, with what isn't settled, and the revoked
    /// services removed from the device list that no longer count.
    fn kept(kept: &Kept) -> String {
        let plural = |n: usize| if n == 1 { "" } else { "s" };
        let services = kept.revoked + kept.owing + kept.held;
        let owing = format!("{} removed, acknowledgments still owed", kept.owing);
        let removed = format!(
            "{} more revoked, removed from the device list, no longer keep{} it",
            kept.removed,
            if kept.removed == 1 { "s" } else { "" }
        );
        let notes: Vec<&str> = [
            (
                kept.unread,
                "its stored control state still to be read in full",
            ),
            (kept.pending, "records waiting to apply"),
            (kept.damaged, "a stored part that doesn't read"),
            (kept.owing > 0, owing.as_str()),
            (kept.removed > 0, removed.as_str()),
        ]
        .into_iter()
        .filter_map(|(on, note)| on.then_some(note))
        .collect();
        format!(
            "control-feed enforcement for {services} revoked/held service{}{}, {} delegated task{} finishing",
            plural(services),
            if notes.is_empty() {
                String::new()
            } else {
                format!(" ({})", notes.join("; "))
            },
            kept.tasks,
            plural(kept.tasks)
        )
    }

    /// What ends what `kept` keeps, each as it applies.
    fn ends(kept: &Kept) -> Vec<&'static str> {
        [
            (
                kept.revoked > 0,
                "each revoked service removed from the device list by a manager (the removal: agreed with Astation, #120 7450924202)",
            ),
            (
                kept.revoked + kept.owing > 0,
                "the acknowledgments for its records delivered: each result kept to go once per connection sent on a connection that ended, or lasted 10 minutes, with no refusal, every other result dropped by the book (a result that goes once, when spent, and a service's own revoke, when its window is over) (the acknowledgments: Atem's own condition, stricter than that answer)",
            ),
            (kept.held > 0, "each hold released"),
            (
                kept.unread || kept.pending,
                "the stored control state read in full and its records applied",
            ),
            (
                kept.damaged,
                "the damaged control state restored from a backup",
            ),
            (
                kept.tasks > 0,
                "the delegated tasks finished, expired or resolved (`atem task list --unknown`, `atem task resolve`)",
            ),
        ]
        .into_iter()
        .filter_map(|(on, end)| on.then_some(end))
        .collect()
    }

    /// The `runtime.log` line at the start: the mode and why.
    pub fn log_line(&self) -> String {
        format!("delegated host work: {}", self.text())
    }

    /// The mode and why, as the start's line and `atem runtime check`'s
    /// `Delegated tasks after runtime restart:` say it.
    fn text(&self) -> String {
        match self {
            HostMode::On { by } => format!("on (opted in: {by})"),
            HostMode::ControlsOnly(Ok(kept)) => format!(
                "controls only (not opted in; kept from an earlier opt-in: {})",
                Self::kept(kept)
            ),
            HostMode::ControlsOnly(Err(error)) => format!(
                "controls only (not opted in; the host-work store can't be read at the start ({error}): for this run the Station link (its messages and device-list fetch), the relay link's route proof and the delegated clock run; services are refused (busy) while the runtime's own open can't read the store, and follow what it finds once it can; nothing delegated is admitted or advertised)"
            ),
            HostMode::Off => "off (not opted in; nothing kept from an earlier opt-in)".into(),
        }
    }

    /// `Host senders:` for `atem status` and `atem runtime check` (with
    /// `senders`: `host.senders` on): what is kept and what ends it (moving
    /// the store aside is no way out: it discards evidence; Astation, #120
    /// 7450924202). A store that can't be read (`store`: its path) says
    /// why when `Err` holds a reason, and how to recover it. Delegated
    /// host work on without host senders (`[delegated]` alone) is
    /// `disabled`: `Delegated tasks after runtime restart:` says it.
    pub fn senders_line(&self, senders: bool, store: &Path) -> String {
        match self {
            HostMode::On { .. } if senders => "enabled".into(),
            HostMode::On { .. } => "disabled".into(),
            HostMode::ControlsOnly(Ok(kept)) => {
                let ends = Self::ends(kept);
                format!(
                    "disabled; kept: {}{}; host work v1 from the first start that keeps nothing",
                    Self::kept(kept),
                    if ends.is_empty() {
                        String::new()
                    } else {
                        format!(", until {}", ends.join("; "))
                    }
                )
            }
            HostMode::ControlsOnly(Err(error)) => format!(
                "disabled; kept: control-feed enforcement, services refused (busy) while {} can't be read{}; restore it from a backup, then run `atem runtime restart` (moving it aside loses its records and the evidence they hold)",
                store.display(),
                if error.is_empty() {
                    String::new()
                } else {
                    format!(" ({error})")
                }
            ),
            HostMode::Off => "disabled".into(),
        }
    }
}

/// What this runtime runs of delegated host work (`startup_features`), from
/// `runtime.toml`'s opt-ins, the debug hook and the host-work store in
/// `<dir>/runtime`, read once (a hot journal rolled back first):
///
/// - opted in (`[delegated]` or `[host_senders]`, [`Config::opted_in_by`],
///   or the hook): [`HostMode::On`];
/// - not opted in, and the store keeps something ([`Kept::any`]: a service
///   revoked or held in the committed standings, a control state not
///   settled, a delegated task open): [`HostMode::ControlsOnly`];
/// - a store that exists and can't be read: [`HostMode::ControlsOnly`] with
///   why. Services are refused (`busy`) while the runtime's own open can't
///   read the store (a revoked service is never revived by damage), and
///   follow what that open finds once it can; for the run, the Station link
///   (its messages and device-list fetch), the relay link's route proof and
///   the delegated clock run; nothing delegated is admitted or advertised,
///   and no control table is made;
/// - otherwise [`HostMode::Off`]: host work v1, no Station control call.
///
/// Decided at the start only: what a run keeps meanwhile (a release, the
/// last delegated task settled) counts at the next start.
pub(in crate::runtime) fn startup(dir: &Path) -> (HostFeatures, HostMode) {
    let (features, mode, _) = startup_read(dir);
    (features, mode)
}

/// [`startup`], and why `runtime.toml` didn't load, if it didn't (its
/// opt-ins then read as off).
fn startup_read(dir: &Path) -> (HostFeatures, HostMode, Option<String>) {
    let (by, host_senders, unloaded) = match Config::load(dir) {
        Ok(config) => (config.opted_in_by(), config.host_senders.enabled, None),
        Err(error) => (None, false, Some(format!("{error:#}"))),
    };
    let hook = super::test_hooks::host_features();
    let mode = if let Some(by) = by {
        HostMode::On { by }
    } else if hook.delegated {
        HostMode::On {
            by: "the debug hook ATEM_TEST_HOST_FEATURES",
        }
    } else {
        // Parts are read against the pinned device list, as a load reads
        // them (one of another list is damage); a revoke's removal only
        // from the list as committed and durably applied.
        let state = super::state_dir(dir);
        let pin = Pinned::read(
            &crate::paths::ProfilePaths::in_dir(dir).pairing,
            &state.join("journal"),
        );
        match Store::kept_at_start(&state, pin.as_ref()) {
            Ok(Some(kept)) if kept.any() => HostMode::ControlsOnly(Ok(kept)),
            Ok(_) => HostMode::Off,
            Err(error) => HostMode::ControlsOnly(Err(format!("{error:#}"))),
        }
    };
    (mode.features(host_senders, hook), mode, unloaded)
}

/// Create the disabled configuration once, without replacing existing approvals.
pub fn ensure_config(dir: &Path) -> Result<bool> {
    use std::io::Write;
    super::worker::private_dir(dir)?;
    let path = dir.join(CONFIG_FILE);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {
            Config::load(dir)?;
            return Ok(false);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(EXAMPLE.as_bytes())?;
    file.as_file().sync_all()?;
    // Publish the complete file atomically; concurrent starts keep the winner.
    let created = match file.persist_noclobber(&path) {
        Ok(_) => true,
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(error) => return Err(error.error.into()),
    };
    if created {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Config::load(dir)?;
    Ok(created)
}

/// `atem runtime check`'s `Delegated tasks after runtime restart:` and
/// `Host senders after runtime restart:` texts, from one read of what a
/// start would decide ([`startup`]), so the two never disagree: the mode
/// ([`HostMode::text`]) and host senders ([`HostMode::senders_line`]),
/// each `paused` where it would run with agent hosting disabled in
/// `config` (as the running host's `host_senders_status` would answer).
fn after_restart(dir: &Path, config: &Config) -> (String, String) {
    let (features, mode) = startup(dir);
    let delegated = match &mode {
        HostMode::On { by } if !config.enabled => format!(
            "paused (opted in: {by}, but agent hosting is disabled: set `enabled = true` for the host to run delegated tasks)"
        ),
        mode => mode.text(),
    };
    let senders = match (&mode, features.senders, config.enabled) {
        (HostMode::On { .. }, true, false) => {
            "paused (opted in, but agent hosting is disabled: set `enabled = true` for the host to offer host senders)".into()
        }
        _ => mode.senders_line(features.senders, &super::state_dir(dir).join(STORE_FILE)),
    };
    (delegated, senders)
}

/// What `atem runtime check` checks, as this build reads it: the file (an
/// enabled host's roots on disk too), then each profile's environment.
/// Prints nothing; `atem runtime restart` and a replacement by another
/// build run it first.
pub fn validate(dir: &Path) -> Result<Config> {
    let config = Config::load(dir)?;
    for profile in &config.profiles {
        let env = profile
            .env()
            .with_context(|| format!("checking profile `{}`", profile.id))?;
        // Every launch of a Claude profile whose `CLAUDE_CLI_ARGS` pass
        // `--settings` is refused `settings_args`: say so here, with the
        // launch's own text (not in `env`, where a launch's refusal is its
        // own code).
        if profile.provider == "claude" && super::agent_auth::claude_args_pass_settings(&env, &[]) {
            return Err(anyhow!(super::agent_auth::SETTINGS_ARGS_DETAIL))
                .with_context(|| format!("checking profile `{}`", profile.id));
        }
        // Likewise a Codex profile approving `credentials` whose
        // `CODEX_CLI_ARGS` would take Codex past the key proxy: each such
        // launch is refused `codex_args` (its own `args` passing one don't
        // load). The launch's own text, never the value.
        if profile.provider == "codex"
            && profile.auth_modes().contains(&AuthMode::Credentials)
            && super::agent_auth::codex_args_refused(
                crate::codex_client::CodexClient::from_env(&env.to_os()).launch_args(),
            )
            .is_some()
        {
            return Err(anyhow!(super::agent_auth::CODEX_ARGS_DETAIL))
                .with_context(|| format!("checking profile `{}`", profile.id));
        }
    }
    Ok(config)
}

/// What `atem runtime check` prints of `profile` (`named` renders a list of
/// principals): who may launch with it, then its sign-in modes (the first
/// the default; `none` without `auth`) and models (designs/agent-auth.md
/// §6).
fn profile_lines(profile: &Profile, named: &dyn Fn(&[String]) -> String) -> Vec<String> {
    let modes: Vec<&str> = profile
        .auth_modes()
        .into_iter()
        .map(AuthMode::as_str)
        .collect();
    let models = match (&profile.model, &profile.models) {
        (Some(model), Some(models)) => format!("; model: {model} of {}", models.join(", ")),
        (Some(model), None) => format!("; model: {model}"),
        (None, Some(models)) => format!("; models: {} (no default)", models.join(", ")),
        (None, None) => String::new(),
    };
    vec![
        format!(
            "  {}: {} (revision {}); may launch: {}",
            profile.id,
            profile.provider,
            profile.revision,
            named(&profile.principals)
        ),
        format!("    sign-in: {}{models}", modes.join(", ")),
    ]
}

/// What `atem runtime check` prints of `route` (`named` renders a list of
/// principals): who may send through it (consent), then how agents address
/// it (labels), on lines of their own. A host-sender principal (design
/// II.2.3, only with `host.senders`) says what it accepts, and a route that
/// names one says what a `project:` label and a `project:` principal each
/// mean; a route without one prints main's lines.
fn route_lines(route: &Route, named: &dyn Fn(&[String]) -> String) -> Vec<String> {
    use super::delegated::host_senders::Consent;
    let mut senders = false;
    let principals: Vec<String> = route
        .principals
        .iter()
        .map(|p| match Consent::parse(p) {
            Some(Ok(consent)) => {
                senders = true;
                match consent {
                    Consent::Project(_) => format!("{p} (the hosts of that signed project)"),
                    Consent::Host(_) => format!("{p} (that host)"),
                }
            }
            _ => p.clone(),
        })
        .collect();
    let mut lines = vec![
        format!(
            "  {} -> {}; may send: {}",
            route.id,
            route.profile_id,
            named(&principals)
        ),
        format!(
            "    workspaces: {}",
            if route.paths.is_empty() {
                "any".to_string()
            } else {
                format!("under {}", route.paths.join(", "))
            }
        ),
        format!(
            "    labels: {}; launch: {}; results: {}; auto_report: {}",
            route.labels.join(", "),
            match route.launch {
                RouteLaunch::Off => "off",
                RouteLaunch::OnMessage => "on_message",
            },
            route.results,
            match route.auto_report {
                AutoReport::Status => "status",
                AutoReport::FinalMessage => "final_message",
            }
        ),
    ];
    if senders {
        lines.push(
            "    a `project:` label addresses agents; a `project:` principal grants consent to the \
             hosts of that signed project (both may name the same project)"
                .into(),
        );
    }
    lines
}

/// What `atem runtime check` prints of the owner's bounds: the workspace
/// roots (and, while hosting is off, why they wouldn't do once it is on),
/// the limits on created workspaces (with what `idle_days` does), and the
/// repos Atem may clone with their ref patterns, warning for a repo whose
/// key isn't its url's normalized key.
fn bounds_lines(config: &Config) -> Vec<String> {
    let w = &config.workspaces;
    let mut lines = vec![format!("Workspace roots: {}", w.roots.join(", "))];
    if !config.enabled
        && let Err(error) = config.roots()
    {
        lines.push(format!("  not usable once hosting is on: {error:#}"));
    }
    let expiry = match w.idle_days {
        0 => "created workspaces never expire".to_string(),
        n => format!("a created Git workspace idle {n} days, with nothing unsaved, expires"),
    };
    lines.push(format!(
        "Created workspaces' limits: max = {}; min_free_gb = {}; idle_days = {} ({expiry})",
        w.max, w.min_free_gb, w.idle_days
    ));
    lines.push(format!("{} repo(s) Atem may clone.", config.repos.len()));
    for r in &config.repos {
        lines.push(format!(
            "  {}: refs {}; agent_config = {}",
            r.repo,
            r.refs.join(", "),
            r.agent_config
        ));
        // A clone's project is read from its `origin` (its url): a key
        // that isn't the url's makes its workspaces another project than
        // the one a scope was compared with at the request (review N7).
        match atem_client::project::project_key_of_remote(&r.url) {
            Some(key) if key == r.repo => {}
            Some(key) => lines.push(format!(
                "    warning: its url's project key is {key:?}, not {:?}: its clones' sessions take the url's",
                r.repo
            )),
            None => lines.push(format!(
                "    warning: its url names no host and path: its clones' sessions take a `local:` key, not {:?}",
                r.repo
            )),
        }
    }
    lines
}

/// What `atem runtime check` says of the implied route, before the routes
/// (designs/task-results.md §2.5): natives' tasks need none of them.
const DIRECT_ROUTE_LINE: &str = "Tasks from native members holding control: any live session \
     (route direct; no route needed).";

pub fn check(dir: &Path) -> Result<()> {
    let paired = paired_member(dir);
    let config = validate(dir)?;
    let (delegated, senders) = after_restart(dir, &config);
    println!("Delegated tasks after runtime restart: {delegated}");
    println!("Host senders after runtime restart: {senders}");
    println!("Instance labels: {}", config.instance.labels.join(", "));
    println!(
        "Collaboration: {}; per_hour = {}; per_workflow = {}; result_timeout = {}",
        if !config.enabled {
            "inactive (agent hosting is disabled)"
        } else if config.collab.send {
            "enabled"
        } else {
            "disabled"
        },
        config.collab.per_hour,
        config.collab.per_workflow,
        config.collab.result_timeout
    );
    println!(
        "Agent hosting: {}",
        if config.enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    let named = |list: &[String]| -> String {
        list.iter()
            .map(|p| {
                if Some(p) == paired.as_ref() {
                    format!("{p} (paired Astation)")
                } else {
                    p.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    for line in bounds_lines(&config) {
        println!("{line}");
    }
    println!("{} launch profile(s).", config.profiles.len());
    for profile in &config.profiles {
        for line in profile_lines(profile, &named) {
            println!("{line}");
        }
    }
    println!("{DIRECT_ROUTE_LINE}");
    println!("{} notification route(s).", config.routes.len());
    for route in &config.routes {
        for line in route_lines(route, &named) {
            println!("{line}");
        }
    }
    let pairing = crate::paths::ProfilePaths::in_dir(dir).pairing;
    match crate::session_protocol::membership::passive_principals(&pairing) {
        Some(principals) => {
            println!("Principals in this account's device list:");
            for (principal, what, launch) in principals {
                let note = if Some(&principal) == paired.as_ref() {
                    "; the paired Astation"
                } else {
                    ""
                };
                println!(
                    "  {principal}  {what}; {}{note}",
                    if launch {
                        "may launch"
                    } else {
                        "may not launch"
                    }
                );
            }
        }
        None => println!("No device list on this host yet (pair and verify with Astation)."),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use atem_client::session::host_work::digest;
    use atem_client::session::wire::Target;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn host() -> HostTarget {
        HostTarget {
            account_id: "account".into(),
            atem_device_id: "host".into(),
            host_trust_gen: 1,
        }
    }
    fn launch() -> LaunchRecord {
        LaunchRecord {
            principal: "member:phone".into(),
            profile_id: "backend".into(),
            profile_revision: 1,
            expires_at: 100,
            digest: digest(b"request"),
            status: LaunchStatus {
                request_id: uuid::Uuid::new_v4().to_string(),
                session_id: crate::session::SessionId::new().to_string(),
                process_gen: uuid::Uuid::new_v4().to_string(),
                state: LaunchState::Starting,
                detail: None,
            },
            workspace: None,
            report: None,
        }
    }
    /// What a payload drop counted: tasks, messages and uploads.
    fn counts(dropped: Dropped) -> (usize, usize, usize) {
        (dropped.tasks, dropped.messages, dropped.uploads)
    }
    fn task() -> WorkRecord {
        let task_id = uuid::Uuid::new_v4().to_string();
        WorkRecord {
            delegated: None,
            deadline_passed: false,
            cancel_id: None,
            list_stop: None,
            rollback_of: None,
            principal: "member:phone".into(),
            attachment_owner: String::new(),
            control_gen: 1,
            authorization_expires_at: None,
            message: None,
            route_id: "backend".into(),
            route_revision: 1,
            profile_id: "backend".into(),
            profile_revision: 1,
            project: "local:home".into(),
            digest: digest(b"task"),
            task: WorkTask {
                attachments: vec![],
                task_id: task_id.clone(),
                workflow_id: uuid::Uuid::new_v4().to_string(),
                target: Target {
                    account_id: "account".into(),
                    atem_device_id: "host".into(),
                    host_trust_gen: 1,
                    session_id: crate::session::SessionId::new().to_string(),
                    process_gen: uuid::Uuid::new_v4().to_string(),
                },
                expires_at: 100,
                prompt: "build API".into(),
                context: vec![ContextSnapshot {
                    kind: ContextKind::Vault,
                    id: "contract".into(),
                    version: 1,
                    digest: digest(b"API"),
                    text: "API".into(),
                }],
            },
            status: WorkStatus {
                task_id,
                receipt_id: uuid::Uuid::new_v4().to_string(),
                state: WorkState::Queued,
                detail: String::new(),
                result: None,
                resolved: None,
            },
            turn_id: None,
            user_message_id: None,
        }
    }

    /// designs/task-results.md §3.2: a record's `user_message_id`, once
    /// written, finds its task again by its session's process: the task's
    /// id and its prompt as stored now (`""` once its payloads went);
    /// nothing for another process or session, or for a task whose user
    /// message isn't known. A record that doesn't read gives no prompt.
    #[test]
    fn task_turns_find_a_tasks_user_message_by_its_process() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.bind(&host()).unwrap();
        let mut record = task();
        assert!(store.enqueue(&record).unwrap());
        let target = record.task.target.clone();
        let (sid, pg) = (target.session_id.as_str(), target.process_gen.as_str());
        assert_eq!(store.task_turns(sid, pg).unwrap(), []);
        record.status.state = WorkState::Submitted;
        record.turn_id = Some("turn-1".into());
        record.user_message_id = Some("u-1".into());
        store.save_work(&record).unwrap();
        let turn = TaskTurn {
            user_message_id: "u-1".into(),
            task_id: record.task.task_id.clone(),
            prompt: Some("build API".into()),
        };
        assert_eq!(
            store.task_turns(sid, pg).unwrap(),
            std::slice::from_ref(&turn)
        );
        // Written again as its state moves: still one.
        record.status.state = WorkState::Completed;
        store.save_work(&record).unwrap();
        assert_eq!(
            store.task_turns(sid, pg).unwrap(),
            std::slice::from_ref(&turn)
        );
        assert_eq!(store.task_turns(sid, "another-process").unwrap(), []);
        assert_eq!(store.task_turns("ses-other", pg).unwrap(), []);
        // Another task of the process whose user message isn't known.
        let mut other = task();
        other.task.target = target.clone();
        assert!(store.enqueue(&other).unwrap());
        assert_eq!(
            store.task_turns(sid, pg).unwrap(),
            std::slice::from_ref(&turn)
        );
        // Its payloads dropped: its prompt is gone, its session named.
        let dropped = store.drop_payloads(100 + PAYLOAD_RETENTION_MS).unwrap();
        assert_eq!(dropped.task_sessions, BTreeSet::from([sid.to_string()]));
        let dropped = TaskTurn {
            prompt: Some(String::new()),
            ..turn.clone()
        };
        assert_eq!(store.task_turns(sid, pg).unwrap(), [dropped]);
        // Kept across a reopen; a record that doesn't read gives no prompt.
        drop(store);
        let store = Store::open(dir.path()).unwrap();
        store
            .db
            .execute(
                "UPDATE work SET record='not json' WHERE id=?1",
                [&record.task.task_id],
            )
            .unwrap();
        let unread = TaskTurn {
            prompt: None,
            ..turn
        };
        assert_eq!(store.task_turns(sid, pg).unwrap(), [unread]);
    }

    /// designs/task-results.md §1.1: a `work_enqueue` task is a channel
    /// sender's task with no message frame; a message's task (a host
    /// sender's among them) and the runtime's own local tasks are not.
    /// Records written before this build (no `user_message_id`) read the
    /// same, and a record that never learnt it writes none.
    #[test]
    fn a_work_enqueue_task_is_told_apart_by_its_record() {
        let mut record = task();
        for principal in ["member:phone", "service:svc-bot", "browser:grant-1"] {
            record.principal = principal.into();
            assert!(record.is_task(), "{principal}");
        }
        record.principal = "local".into();
        assert!(!record.is_task());
        let mut message = task();
        message.message = Some(MessageFrame {
            message_id: uuid::Uuid::new_v4().to_string(),
            mark: None,
        });
        assert!(!message.is_task());
        message.principal = "host:other-host".into();
        assert!(!message.is_task());
        // A host sender's principal is never a task's, even without a frame.
        record.principal = "host:other-host".into();
        assert!(!record.is_task());

        let before = serde_json::to_value(task()).unwrap();
        assert!(before.get("user_message_id").is_none(), "{before}");
        let read: WorkRecord = serde_json::from_value(before).unwrap();
        assert_eq!(read.user_message_id, None);
        assert!(read.is_task());
        let mut known = task();
        known.turn_id = Some("turn-1".into());
        known.user_message_id = Some("u-1".into());
        let back: WorkRecord =
            serde_json::from_str(&serde_json::to_string(&known).unwrap()).unwrap();
        assert_eq!(back.user_message_id.as_deref(), Some("u-1"));
    }

    /// designs/task-results.md §1.8: `complete_task` writes the task
    /// `completed` and its turn's answer as its one reply in one
    /// transaction: neither without the other (a task with no reservation
    /// leaves no row), a refused reply replaced by the answer or, with no
    /// answer, gone with it; a reply publishing or submitted is the task's
    /// own and stays, nothing written.
    #[test]
    fn complete_task_writes_the_task_and_its_answer_together() {
        use crate::runtime::collab::results::{self, Binding, Reply, ReplyState, ResultRow};
        use crate::runtime::collab_context::{ContextSpec, VaultRef};
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.bind(&host()).unwrap();
        let binding = |r: &WorkRecord| Binding {
            task_id: r.task.task_id.clone(),
            session_id: r.task.target.session_id.clone(),
            process_gen: r.task.target.process_gen.clone(),
            turn_id: "turn-1".into(),
        };
        let answer = |r: &WorkRecord, text: &str| {
            ResultRow::new(Reply::answer(binding(r), text.into()), 100)
        };
        let completed = |r: &WorkRecord, row: Option<&ResultRow>| {
            let mut r = r.clone();
            r.status.state = WorkState::Completed;
            r.status.result = Some(ContextSnapshot::naming_reply(
                &r.task.task_id,
                row.map(|row| row.digest.as_str()),
            ));
            r
        };
        let state = |r: &WorkRecord| store.work(&r.task.task_id).unwrap().unwrap().status.state;
        let reply_of = |r: &WorkRecord| results::load(&store.db, &r.task.task_id).unwrap();
        let explicit = |r: &WorkRecord, text: &str, refused: bool| {
            let mut reply = Reply::answer(binding(r), text.into());
            reply.turn = false;
            if refused {
                reply.references = vec![ContextSpec::Vault {
                    reference: VaultRef::parse("v-result:1@1").unwrap(),
                }];
            }
            let row = ResultRow::new(reply, 50);
            let tx = store.db.unchecked_transaction().unwrap();
            results::submit(&tx, &row).unwrap();
            tx.commit().unwrap();
            if refused {
                results::refuse(&store.db, &r.task.task_id, "context changed").unwrap();
            }
        };

        let record = task();
        assert!(store.enqueue(&record).unwrap());
        let row = answer(&record, "the answer");
        assert_eq!(row.state, ReplyState::Submitted);
        let done = completed(&record, Some(&row));
        store.complete_task(&done, Some(&row)).unwrap();
        assert_eq!(
            store.work(&record.task.task_id).unwrap().unwrap().status,
            done.status
        );
        let stored = reply_of(&record).unwrap();
        assert_eq!(
            (stored.state, stored.reply.text.as_str(), stored.reply.turn),
            (ReplyState::Submitted, "the answer", true)
        );
        assert_eq!(
            (stored.digest, stored.submitted_at),
            (row.digest, Some(100))
        );

        // Neither without the other: a task never reserved writes no row.
        let never = task();
        let row = answer(&never, "lost");
        assert!(
            store
                .complete_task(&completed(&never, Some(&row)), Some(&row))
                .is_err()
        );
        assert!(reply_of(&never).is_none());

        // A refused reply: replaced by the answer.
        let refused = task();
        assert!(store.enqueue(&refused).unwrap());
        explicit(&refused, "with context", true);
        let row = answer(&refused, "the answer");
        store
            .complete_task(&completed(&refused, Some(&row)), Some(&row))
            .unwrap();
        let stored = reply_of(&refused).unwrap();
        assert_eq!(
            (stored.state, stored.reply.text.as_str()),
            (ReplyState::Submitted, "the answer")
        );
        assert_eq!(state(&refused), WorkState::Completed);
        // ... or gone with it when the turn had no answer.
        let silent = task();
        assert!(store.enqueue(&silent).unwrap());
        explicit(&silent, "with context", true);
        store
            .complete_task(&completed(&silent, None), None)
            .unwrap();
        assert!(reply_of(&silent).is_none());
        assert_eq!(state(&silent), WorkState::Completed);

        // A submitted reply is the task's own: never replaced, nothing
        // written.
        let live = task();
        assert!(store.enqueue(&live).unwrap());
        explicit(&live, "the agent's reply", false);
        let row = answer(&live, "another");
        assert_eq!(
            store
                .complete_task(&completed(&live, Some(&row)), Some(&row))
                .unwrap_err()
                .to_string(),
            "request_id_reused"
        );
        assert_eq!(reply_of(&live).unwrap().reply.text, "the agent's reply");
        assert_eq!(state(&live), WorkState::Queued);
        // Without an answer it stays too (only a refused reply goes).
        store.complete_task(&completed(&live, None), None).unwrap();
        assert_eq!(reply_of(&live).unwrap().reply.text, "the agent's reply");
    }

    #[test]
    fn launch_reservation_survives_reopen_and_conflicting_retries_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let record = launch();
        let store = Store::open(dir.path()).unwrap();
        store.bind(&host()).unwrap();
        assert!(store.reserve_launch(&record).unwrap());
        assert!(!store.reserve_launch(&record).unwrap());
        let mut changed = record.clone();
        changed.digest = digest(b"changed");
        assert!(store.reserve_launch(&changed).is_err());
        changed = record.clone();
        changed.principal = "service:other".into();
        assert!(store.reserve_launch(&changed).is_err());
        drop(store);
        let store = Store::open(dir.path()).unwrap();
        assert!(!store.reserve_launch(&record).unwrap());
        store.recover(&BTreeMap::new(), &|_| false).unwrap();
        assert_eq!(
            store
                .launch(&record.status.request_id)
                .unwrap()
                .unwrap()
                .status
                .state,
            LaunchState::OutcomeUnknown
        );
        assert!(!store.reserve_launch(&record).unwrap());
        let mut other = host();
        other.host_trust_gen += 1;
        assert!(store.bind(&other).is_err());
    }

    /// A launch's mode, model and latest check survive a reopen; a launch
    /// left waiting for its sign-in (nothing started) is `failed` at the
    /// start's recovery, `sign_in_failed`; one checked and starting is of
    /// unknown outcome as before.
    #[test]
    fn launch_reports_survive_reopen_and_a_sign_in_ends_with_the_runtime() {
        use agent_options::{AuthCheck, AuthMode as Wire, Refusal};
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.bind(&host()).unwrap();
        let mut signing_in = launch();
        signing_in.report = Some(LaunchAuth::pending(AuthMode::Oauth, Some("opus".into())));
        assert!(store.reserve_launch(&signing_in).unwrap());
        signing_in
            .report
            .as_mut()
            .unwrap()
            .checked(AuthCheck::SigningIn);
        store.save_launch(&signing_in).unwrap();
        let mut checked = launch();
        checked.report = Some(LaunchAuth::pending(AuthMode::Env, None));
        checked.report.as_mut().unwrap().checked(AuthCheck::Key);
        assert!(store.reserve_launch(&checked).unwrap());
        drop(store);
        let store = Store::open(dir.path()).unwrap();
        let read = |id: &str| store.launch(id).unwrap().unwrap();
        let report = read(&checked.status.request_id).report.unwrap();
        assert_eq!(
            (report.mode, report.model, report.check, report.refusal),
            (Wire::Env, None, AuthCheck::Key, None)
        );
        store.recover(&BTreeMap::new(), &|_| false).unwrap();
        let after = read(&signing_in.status.request_id);
        assert_eq!(after.status.state, LaunchState::Failed);
        assert_eq!(after.status.detail.as_deref(), Some(SIGN_IN_ENDED_AT_START));
        let report = after.report.clone().unwrap();
        assert_eq!(
            (
                report.mode,
                report.model.as_deref(),
                report.check,
                report.refusal
            ),
            (
                Wire::Oauth,
                Some("opus"),
                AuthCheck::Refused,
                Some(Refusal::SignInFailed)
            )
        );
        let wire = after.report(None);
        assert!(wire.valid(), "{wire:?}");
        assert_eq!(
            read(&checked.status.request_id).status.state,
            LaunchState::OutcomeUnknown
        );
    }

    /// A launch recorded before reports reads as `none`, nothing checked
    /// (`pending` while it starts); `signing_in` without a sign-in at hand
    /// reads `pending`. The report is always one a reader takes.
    #[test]
    fn a_report_from_a_record_reads_as_its_reader_needs() {
        use agent_options::{AuthCheck, AuthMode as Wire};
        let mut old = launch();
        let report = old.report(None);
        assert!(report.valid());
        assert_eq!(
            (report.auth.mode, report.auth.check, report.model),
            (Wire::None, AuthCheck::Pending, None)
        );
        old.status.state = LaunchState::Started;
        assert_eq!(old.report(None).auth.check, AuthCheck::NotChecked);
        let mut record = launch();
        record.report = Some(LaunchAuth::pending(AuthMode::Oauth, None));
        record
            .report
            .as_mut()
            .unwrap()
            .checked(AuthCheck::SigningIn);
        let report = record.report(None);
        assert_eq!(
            (report.auth.check, report.sign_in),
            (AuthCheck::Pending, None)
        );
        // Settled before its check ran.
        for state in [LaunchState::Failed, LaunchState::OutcomeUnknown] {
            record.status.state = state;
            assert_eq!(record.report(None).auth.check, AuthCheck::NotChecked);
        }
        // A JSON record from before reports reads, and writes back without one.
        let text = serde_json::to_string(&launch()).unwrap();
        assert!(!text.contains("report"));
        let read: LaunchRecord = serde_json::from_str(&text).unwrap();
        assert!(read.report.is_none());
    }

    #[test]
    fn a_database_of_another_host_identity_is_moved_aside_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(store.bound().unwrap(), None);
        store.bind(&host()).unwrap();
        assert!(store.enqueue(&task()).unwrap());
        assert_eq!(store.bound().unwrap(), Some(host()));
        let aside = store.retire(1).unwrap();
        assert_eq!(aside.parent(), Some(dir.path()));
        assert_eq!(
            std::fs::metadata(&aside).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let mut other = host();
        other.host_trust_gen += 1;
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(store.bound().unwrap(), None);
        store.bind(&other).unwrap();
        assert!(store.open_tasks().unwrap().is_empty());

        let kept = Connection::open(&aside).unwrap();
        let identity: String = kept
            .query_row("SELECT host FROM identity WHERE id=1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            serde_json::from_str::<HostTarget>(&identity).unwrap(),
            host()
        );
        let tasks: i64 = kept
            .query_row("SELECT count(*) FROM work", [], |r| r.get(0))
            .unwrap();
        assert_eq!(tasks, 1);
    }

    /// Ruling T35f, m1: `replace` keeps the old store aside, as `retire`
    /// does, and puts the new one, as `make` made it, at the store's path;
    /// what an earlier attempt left at the temporary path goes first.
    #[test]
    fn a_replaced_store_is_kept_aside_and_the_new_one_is_whole() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.bind(&host()).unwrap();
        assert!(store.enqueue(&task()).unwrap());
        std::fs::write(dir.path().join(NEXT_STORE_FILE), b"an earlier attempt's").unwrap();
        let mut other = host();
        other.host_trust_gen += 1;
        let (store, aside) = store
            .replace(7, |next| {
                next.bind(&other)?;
                next.db.execute_batch("CREATE TABLE made (one INTEGER)")?;
                Ok(())
            })
            .unwrap();
        assert_eq!(aside, dir.path().join("host-work.sqlite.retired-7"));
        assert_eq!(store.bound().unwrap(), Some(other));
        assert!(store.open_tasks().unwrap().is_empty());
        let made: bool = store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='made')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(made);
        assert!(!dir.path().join(NEXT_STORE_FILE).exists());
        let kept = Connection::open(&aside).unwrap();
        let tasks: i64 = kept
            .query_row("SELECT count(*) FROM work", [], |r| r.get(0))
            .unwrap();
        assert_eq!(tasks, 1);
    }

    #[test]
    fn queue_deduplicates_and_never_replays_interrupted_dispatch_intent() {
        let dir = tempfile::tempdir().unwrap();
        let mut record = task();
        let store = Store::open(dir.path()).unwrap();
        assert!(store.enqueue(&record).unwrap());
        assert!(!store.enqueue(&record).unwrap());
        let mut changed = record.clone();
        changed.digest = digest(b"different task");
        assert!(store.enqueue(&changed).is_err());
        record.status.state = WorkState::Submitting;
        store.save_work(&record).unwrap();
        drop(store);
        let store = Store::open(dir.path()).unwrap();
        store.recover(&BTreeMap::new(), &|_| false).unwrap();
        assert_eq!(
            store
                .work(&record.task.task_id)
                .unwrap()
                .unwrap()
                .status
                .state,
            WorkState::OutcomeUnknown
        );
        assert!(!store.enqueue(&record).unwrap());
    }

    /// `n` tasks awaiting their result, written directly (the queue's own
    /// bound plays no part in making them).
    fn awaiting(store: &Store, n: usize) -> Vec<String> {
        (0..n)
            .map(|_| {
                let mut r = task();
                r.status.state = WorkState::AwaitingResult;
                store
                    .db
                    .execute(
                        "INSERT INTO work(id,record,state) VALUES(?1,?2,'awaiting_result')",
                        params![r.task.task_id, serde_json::to_string(&r).unwrap()],
                    )
                    .unwrap();
                r.task.task_id
            })
            .collect()
    }

    /// A task awaiting its result holds no session, agent or queue slot
    /// (spec section 10): more of them than the queue takes still leave room
    /// for a remote enqueue, a local send and a result delivery. The record
    /// bound and their expiry bound them.
    #[test]
    fn tasks_awaiting_a_result_hold_no_queue_slot() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.bind(&host()).unwrap();
        awaiting(&store, MAX_QUEUED + 1);
        assert!(store.has_room().unwrap(), "a result delivery fits");
        assert!(store.enqueue(&task()).unwrap(), "a remote enqueue fits");
        let work = task();
        let message = Message {
            kind: Default::default(),
            reply_to: None,
            from_session: Some(crate::session::SessionId::new().to_string()),
            mark: None,
            message_id: uuid::Uuid::new_v4().to_string(),
            workflow_id: work.task.workflow_id.clone(),
            sender: "local".into(),
            created_at: 1,
            expires_at: 100,
            text: "a local send".into(),
            context: vec![],
            recipients: vec![],
        };
        let record = MessageRecord {
            sender_key: serde_json::json!("local"),
            message: message.clone(),
            receipt: MessageReceipt {
                message_id: message.message_id.clone(),
                digest: message.digest(),
                sender: "local".into(),
                recipients: vec![],
            },
        };
        store.accept_message(&record, &[work]).unwrap();
        // Unfinished work still has its bound.
        for _ in 2..MAX_QUEUED {
            assert!(store.enqueue(&task()).unwrap());
        }
        assert!(!store.has_room().unwrap());
        assert!(store.enqueue(&task()).is_err());
    }

    /// Every task awaiting its result expires at its deadline, whoever sent
    /// it and whatever became of its return grant (open, consumed by a
    /// delivery, or ended).
    #[test]
    fn tasks_awaiting_a_result_expire_at_their_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let grants = ["open", "consumed", "ended"];
        let mut ids = Vec::new();
        for n in 0..MAX_QUEUED {
            let mut r = task();
            if n % 4 > 0 {
                r.principal = "local".into();
            }
            // One waits longer than the others.
            r.task.expires_at = if n == 7 { 2_000 } else { 1_000 };
            assert!(store.enqueue(&r).unwrap());
            r.status.state = WorkState::AwaitingResult;
            r.status.detail = "reply submitted".into();
            store.save_work(&r).unwrap();
            if n % 4 > 0 {
                store
                    .db
                    .execute(
                        "INSERT INTO return_grants(task_id,record,state) VALUES(?1,'{}',?2)",
                        params![r.task.task_id, grants[n % 4 - 1]],
                    )
                    .unwrap();
            }
            ids.push(r.task.task_id);
        }
        assert_eq!(store.settle_overdue(999, |_| None).unwrap(), 0);
        assert_eq!(
            store.settle_overdue(1_000, |_| None).unwrap(),
            MAX_QUEUED - 1
        );
        for (n, id) in ids.iter().enumerate() {
            let r = store.work(id).unwrap().unwrap();
            if n == 7 {
                assert_eq!(r.status.state, WorkState::AwaitingResult);
                continue;
            }
            assert_eq!(
                (r.status.state, r.status.detail.as_str()),
                (WorkState::Expired, "expired awaiting a result"),
                "task {n}"
            );
        }
        // An open grant ends with its task; the others stay as they were.
        let grant = |id: &str| -> String {
            store
                .db
                .query_row(
                    "SELECT state FROM return_grants WHERE task_id=?1",
                    [id],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!(grant(&ids[1]), "ended");
        assert_eq!(grant(&ids[2]), "consumed");
        assert_eq!(grant(&ids[3]), "ended");
        assert!(store.enqueue(&task()).unwrap());
        // Nothing more is due: nothing is written.
        assert_eq!(store.settle_overdue(1_999, |_| None).unwrap(), 0);
        assert_eq!(store.settle_overdue(2_000, |_| None).unwrap(), 1);
    }

    /// Ruling T20c (Task 32 review m1): the launch projects hashed for
    /// delegated tasks at a start are those of every delegated task with a
    /// `projects` scope whose record is open: settled ones too, until their
    /// payloads (the reply among them) are dropped and the record closes.
    #[test]
    fn delegated_projects_include_settled_tasks_until_their_payloads_drop() {
        use crate::runtime::delegated::{Admission, DelegatedSender, FeedRef};
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.bind(&host()).unwrap();
        let put = |project: &str, state: WorkState, scope: Option<serde_json::Value>| {
            let mut r = task();
            r.project = project.into();
            r.status.state = state;
            r.delegated = scope.map(|scope| Admission {
                principal: "service:bot".into(),
                principal_key: "ab".repeat(32),
                sender: DelegatedSender::Service {
                    device_id: "bot".into(),
                    feed: FeedRef {
                        origin: "https://s.test".into(),
                        feed_id: "f".into(),
                    },
                },
                feed: None,
                route_id: "backend".into(),
                route_revision: 1,
                ops_at_admission: vec!["notify".into(), "prompt".into()],
                scope_at_admission: scope,
                grant_expires_at: Some(100),
                device_list_seq: 3,
                projects_matched: vec![],
                host: None,
                mailbox: None,
            });
            store
                .db
                .execute(
                    "INSERT INTO work(id,record,state) VALUES(?1,?2,?3)",
                    params![
                        r.task.task_id,
                        serde_json::to_string(&r).unwrap(),
                        serde_json::to_value(state).unwrap().as_str().unwrap()
                    ],
                )
                .unwrap();
        };
        let projects =
            serde_json::json!({"ops": ["notify"], "hosts": ["host"], "projects": ["h1.k.aa"]});
        let hosts = serde_json::json!({"ops": ["notify"], "hosts": ["host"]});
        put("local:open", WorkState::Queued, Some(projects.clone()));
        put("local:done", WorkState::Completed, Some(projects));
        put("local:unscoped", WorkState::Queued, Some(hosts));
        put("local:v1", WorkState::Queued, None);
        let want = |p: &[&str]| p.iter().map(|p| p.to_string()).collect::<BTreeSet<_>>();
        assert_eq!(
            store.delegated_projects().unwrap(),
            want(&["local:done", "local:open"])
        );
        store.drop_payloads(100 + PAYLOAD_RETENTION_MS).unwrap();
        assert_eq!(store.delegated_projects().unwrap(), want(&["local:open"]));
    }

    /// The admission record of a task of [`task`]'s sender, a native
    /// member: a delegated sender's.
    fn admission() -> crate::runtime::delegated::Admission {
        use crate::runtime::delegated::{Admission, DelegatedSender};
        Admission {
            principal: "member:phone".into(),
            principal_key: "ab".repeat(32),
            sender: DelegatedSender::Native {
                device_id: "phone".into(),
            },
            feed: None,
            route_id: "backend".into(),
            route_revision: 1,
            ops_at_admission: vec!["notify".into(), "prompt".into()],
            scope_at_admission: serde_json::Value::Null,
            grant_expires_at: None,
            device_list_seq: 3,
            projects_matched: vec![],
            host: None,
            mailbox: None,
        }
    }

    /// A task awaiting its result, delegated or not, due at `expires_at`
    /// (its authorization expiring at `auth`), written directly.
    fn waiting_task(store: &Store, delegated: bool, expires_at: u64, auth: Option<u64>) -> String {
        let mut r = task();
        r.task.expires_at = expires_at;
        r.authorization_expires_at = auth;
        r.status.state = WorkState::AwaitingResult;
        r.delegated = delegated.then(admission);
        store
            .db
            .execute(
                "INSERT INTO work(id,record,state) VALUES(?1,?2,'awaiting_result')",
                params![r.task.task_id, serde_json::to_string(&r).unwrap()],
            )
            .unwrap();
        r.task.task_id
    }

    /// Task 19 review M7: `work_waits` keeps whether a task is delegated,
    /// so `settle_due` takes v1 rows by the wall clock and delegated rows by
    /// the delegated clock's `D`, each through an index on its due time: with
    /// `D` ahead, a v1 row due between the wall clock and `D` is never read,
    /// and a delegated row is due at its deadline only (its authorization
    /// expiry ends nothing, design I.2).
    #[test]
    fn settle_due_takes_v1_rows_by_the_wall_clock_and_delegated_rows_by_d() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let v1 = [
            waiting_task(&store, false, 1_500, None),
            waiting_task(&store, false, 1_500, None),
        ];
        let delegated = waiting_task(&store, true, 1_500, Some(900));
        let state = |id: &str| store.work(id).unwrap().unwrap().status.state;
        let due: Vec<(String, i64, i64)> = {
            let mut q = store
                .db
                .prepare("SELECT id,due_ms,delegated FROM work_waits ORDER BY id")
                .unwrap();
            q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        for (id, due_ms, flag) in due {
            assert_eq!(due_ms, 1_500, "{id}: its deadline");
            assert_eq!(flag == 1, id == delegated, "{id}");
        }
        // Both statements read through an index, never the whole table.
        for sql in [DUE_BY_WALL, DUE_BY_D] {
            let plan: Vec<String> = store
                .db
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map(
                    rusqlite::params_from_iter(std::iter::repeat_n(0, sql.matches('?').count())),
                    |r| r.get(3),
                )
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(
                plan.iter().all(|step| step.starts_with("SEARCH")),
                "{sql}: {plan:?}"
            );
        }
        assert_eq!(store.settle_due(1_000, Some(1_400)).unwrap(), 0);
        assert_eq!(store.settle_due(1_000, Some(2_000)).unwrap(), 1);
        assert_eq!(state(&delegated), WorkState::Expired);
        assert!(v1.iter().all(|id| state(id) == WorkState::AwaitingResult));
        assert_eq!(store.settle_due(1_500, None).unwrap(), 2);
    }

    /// The `delegated` column is additive: a store whose `work_waits` has
    /// none (a v0.8.5 store) gets it when it opens,
    /// filled from the records, and its triggers keep it from then on.
    #[test]
    fn work_waits_gains_its_delegated_column_when_a_store_opens() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let delegated = waiting_task(&store, true, 1_500, Some(900));
        store
            .db
            .execute_batch(
                "DROP INDEX work_waits_delegated;
                DROP TRIGGER work_waits_opened;
                DROP TRIGGER work_waits_changed;
                ALTER TABLE work_waits DROP COLUMN delegated;
                UPDATE work_waits SET due_ms=900;",
            )
            .unwrap();
        drop(store);
        let store = Store::open(dir.path()).unwrap();
        let row = |id: &str| -> (i64, i64) {
            store
                .db
                .query_row(
                    "SELECT due_ms,delegated FROM work_waits WHERE id=?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap()
        };
        assert_eq!(row(&delegated), (1_500, 1));
        let v1 = waiting_task(&store, false, 1_500, Some(900));
        assert_eq!(row(&v1), (900, 0));
    }

    /// A task whose outcome is unknown (a restart in its turn, a launch of
    /// unknown outcome) expires at its deadline too: it holds its session's
    /// queue until then, never for good, and nothing is resubmitted. Its
    /// open return grant ends with it.
    #[test]
    fn a_task_with_an_unknown_outcome_expires_at_its_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let mut r = task();
        r.principal = "local".into();
        r.task.expires_at = 1_000;
        assert!(store.enqueue(&r).unwrap());
        r.status.state = WorkState::OutcomeUnknown;
        r.status.detail = "submission interrupted".into();
        store.save_work(&r).unwrap();
        store
            .db
            .execute(
                "INSERT INTO return_grants(task_id,record,state) VALUES(?1,'{}','open')",
                [&r.task.task_id],
            )
            .unwrap();
        assert_eq!(store.settle_overdue(999, |_| None).unwrap(), 0);
        let session = r.task.target.session_id.clone();
        assert!(store.holds_unknown_outcome(&session).unwrap());
        assert!(
            store.active_tasks().unwrap().is_empty(),
            "none read per pass"
        );
        assert_eq!(store.settle_due(999, None).unwrap(), 0);
        assert_eq!(store.settle_due(1_000, None).unwrap(), 1);
        let expired = store.work(&r.task.task_id).unwrap().unwrap();
        assert_eq!(
            (expired.status.state, expired.status.detail.as_str()),
            (WorkState::Expired, "expired with its outcome unknown")
        );
        assert!(!store.holds_unknown_outcome(&session).unwrap());
        let grant: String = store
            .db
            .query_row(
                "SELECT state FROM return_grants WHERE task_id=?1",
                [&r.task.task_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(grant, "ended");
    }

    /// A delegated task (or a v1 one) of unknown outcome on `session`, its
    /// deadline `expires_at`, its detail `write interrupted`: its id.
    fn unknown_on(store: &Store, session: &str, delegated: bool, expires_at: u64) -> String {
        let mut r = task();
        r.task.target.session_id = session.into();
        r.task.expires_at = expires_at;
        r.delegated = delegated.then(admission);
        assert!(store.enqueue(&r).unwrap());
        r.status.state = WorkState::OutcomeUnknown;
        r.status.detail = "write interrupted".into();
        store.save_work(&r).unwrap();
        r.task.task_id
    }

    /// The ids `work_waits` has a row for.
    fn wait_rows(store: &Store) -> Vec<String> {
        let mut q = store
            .db
            .prepare("SELECT id FROM work_waits ORDER BY id")
            .unwrap();
        q.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// Design I.4.6, host-work-v1 §11.6 ("Unknown outcomes"): at its
    /// deadline on the delegated clock, a delegated task of unknown outcome
    /// doesn't expire: it stops holding its session (`work_waits` has no row
    /// for it any more), its detail `deadline passed; outcome unknown`,
    /// written once; no later pass reads or writes it. A v1 task of unknown
    /// outcome on the same session expires at its deadline on the wall
    /// clock, as before.
    #[test]
    fn a_delegated_unknown_outcome_stops_holding_at_its_deadline_a_v1_one_expires() {
        use crate::runtime::delegated::details::DEADLINE_PASSED_OUTCOME_UNKNOWN;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let session = crate::session::SessionId::new().to_string();
        let delegated = unknown_on(&store, &session, true, 1_500);
        let v1 = unknown_on(&store, &session, false, 1_500);
        let state = |id: &str| {
            let r = store.work(id).unwrap().unwrap();
            (r.status.state, r.status.detail)
        };
        let mut both = vec![delegated.clone(), v1.clone()];
        both.sort();
        assert_eq!(wait_rows(&store), both);
        assert!(store.holds_unknown_outcome(&session).unwrap());
        // `D` reaches the deadline, the wall clock doesn't.
        assert_eq!(store.settle_due(1_000, Some(1_500)).unwrap(), 1);
        assert_eq!(
            state(&delegated),
            (
                WorkState::OutcomeUnknown,
                DEADLINE_PASSED_OUTCOME_UNKNOWN.into()
            )
        );
        assert!(store.work(&delegated).unwrap().unwrap().deadline_passed);
        assert_eq!(
            state(&v1),
            (WorkState::OutcomeUnknown, "write interrupted".into())
        );
        assert_eq!(wait_rows(&store), vec![v1.clone()]);
        assert!(store.holds_unknown_outcome(&session).unwrap(), "the v1 one");
        // The wall clock reaches it: the v1 one expires; the delegated one
        // isn't read again.
        let before: String = store
            .db
            .query_row("SELECT record FROM work WHERE id=?1", [&delegated], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(store.settle_due(1_500, Some(9_000)).unwrap(), 1);
        assert_eq!(state(&v1), (WorkState::Expired, EXPIRED_UNKNOWN.into()));
        assert!(!store.holds_unknown_outcome(&session).unwrap());
        assert!(wait_rows(&store).is_empty());
        assert_eq!(store.settle_due(9_000, Some(9_000)).unwrap(), 0);
        let after: String = store
            .db
            .query_row("SELECT record FROM work WHERE id=?1", [&delegated], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(after, before);
        // A v1 record is written as before: no new field.
        assert!(!after.is_empty());
        let v1_record: String = store
            .db
            .query_row("SELECT record FROM work WHERE id=?1", [&v1], |r| r.get(0))
            .unwrap();
        assert!(!v1_record.contains("deadline_passed"), "{v1_record}");
    }

    /// `work_waits`' triggers change additively too: a store whose triggers
    /// keep a row for a delegated task of unknown outcome past its deadline
    /// (a v0.8.5 store) gets them made again when it opens, and
    /// its rows refilled from the records, once.
    #[test]
    fn work_waits_triggers_without_the_deadline_rule_are_made_again() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let session = crate::session::SessionId::new().to_string();
        let id = unknown_on(&store, &session, true, 1_500);
        assert_eq!(store.settle_due(1_000, Some(1_500)).unwrap(), 1);
        assert!(wait_rows(&store).is_empty());
        // The update trigger as it was: every task awaiting its result or of
        // unknown outcome gets a row.
        store
            .db
            .execute_batch(
                "DROP TRIGGER work_waits_changed;
                CREATE TRIGGER work_waits_changed AFTER UPDATE ON work BEGIN
                    DELETE FROM work_waits WHERE id=OLD.id;
                    INSERT INTO work_waits(id,state,due_ms,session_id,delegated)
                    SELECT NEW.id,NEW.state,1500,json_extract(NEW.record,'$.task.target.session_id'),1
                    WHERE NEW.state IN ('awaiting_result','outcome_unknown');
                END;",
            )
            .unwrap();
        store.save_work(&store.work(&id).unwrap().unwrap()).unwrap();
        assert_eq!(wait_rows(&store), vec![id.clone()]);
        assert!(store.holds_unknown_outcome(&session).unwrap());
        drop(store);
        let store = Store::open(dir.path()).unwrap();
        assert!(wait_rows(&store).is_empty());
        assert!(!store.holds_unknown_outcome(&session).unwrap());
        store.save_work(&store.work(&id).unwrap().unwrap()).unwrap();
        assert!(wait_rows(&store).is_empty());
        // Opened again: nothing to make again.
        drop(store);
        let store = Store::open(dir.path()).unwrap();
        assert!(wait_rows(&store).is_empty());
    }

    /// Design I.4.6 ("Capacity"), host-work-v1 §11.6: a delegated task of
    /// unknown outcome that nobody resolved drops its prompt and context a
    /// day after its deadline, with the upload only it names, and stops
    /// being an open record (it no longer counts toward `MAX_RECORDS`). It
    /// stays `outcome_unknown`, unresolved, with its alert, and can still be
    /// resolved. A day less a millisecond after it, nothing goes.
    #[test]
    fn an_unresolved_task_drops_payloads_a_day_after_its_deadline_and_keeps_its_alert() {
        use crate::runtime::delegated::details;
        use crate::runtime::delegated::resolve::resolve;
        use atem_client::session::attachments::Attachment;
        use atem_client::session::host_work::Resolution;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let owner = digest(b"phone");
        let upload = Attachment {
            attachment_id: uuid::Uuid::new_v4().to_string(),
            digest: digest(b"png"),
            size: 68,
            media_type: "image/png".into(),
        };
        let mut r = task();
        r.delegated = Some(admission());
        r.attachment_owner = owner.clone();
        r.task.attachments = vec![upload.clone()];
        r.task.expires_at = 1_000;
        assert!(store.enqueue(&r).unwrap());
        store
            .db
            .execute(
                "INSERT INTO attachments(owner,id,descriptor,size,bytes) VALUES(?1,?2,?3,68,x'00')",
                params![
                    owner,
                    upload.attachment_id,
                    serde_json::to_string(&upload).unwrap()
                ],
            )
            .unwrap();
        r.status.state = WorkState::OutcomeUnknown;
        r.status.detail = details::AGENT_EXITED.into();
        store.save_work(&r).unwrap();
        let id = r.task.task_id.clone();
        let unresolved = (
            WorkState::OutcomeUnknown,
            details::DEADLINE_PASSED_OUTCOME_UNKNOWN.to_string(),
            None,
        );
        let now = |store: &Store| {
            let w = store.work(&id).unwrap().unwrap();
            (w.status.state, w.status.detail, w.status.resolved)
        };
        let uploads = |store: &Store| -> u32 {
            store
                .db
                .query_row("SELECT count(*) FROM attachments", [], |r| r.get(0))
                .unwrap()
        };
        // Its deadline, on the delegated clock: unresolved, holding nothing.
        assert_eq!(store.settle_due(900, Some(1_000)).unwrap(), 1);
        assert_eq!(now(&store), unresolved);
        // A day after it, less a millisecond: nothing goes.
        assert_eq!(
            store
                .drop_payloads(1_000 + PAYLOAD_RETENTION_MS - 1)
                .unwrap(),
            Dropped::default()
        );
        assert_eq!(store.work(&id).unwrap().unwrap().task.prompt, "build API");
        assert_eq!(open_records(&store.db, "work").unwrap(), 1);
        // A day after it.
        assert_eq!(
            counts(store.drop_payloads(1_000 + PAYLOAD_RETENTION_MS).unwrap()),
            (1, 0, 1)
        );
        let kept = store.work(&id).unwrap().unwrap();
        assert_eq!(kept.task.prompt, "");
        assert_eq!(kept.task.context[0].text, "");
        assert_eq!(kept.task.context[0].digest, digest(b"API"));
        assert_eq!(kept.task.attachments, vec![upload]);
        assert_eq!(uploads(&store), 0);
        assert_eq!(open_records(&store.db, "work").unwrap(), 0);
        assert_eq!(now(&store), unresolved);
        // Its alert stays, with its reason.
        assert_eq!(
            store.unresolved().unwrap(),
            (1, BTreeMap::from([("member:phone".to_string(), 1)]))
        );
        let (alerts, more) = store.alert_page(None, 64).unwrap();
        assert!(!more);
        assert_eq!(
            alerts
                .iter()
                .map(|a| (a.task_id.as_str(), a.reason.as_str()))
                .collect::<Vec<_>>(),
            [(id.as_str(), details::AGENT_EXITED)]
        );
        // Later passes leave it so.
        assert_eq!(
            store.drop_payloads(5 * PAYLOAD_RETENTION_MS).unwrap(),
            Dropped::default()
        );
        assert_eq!(store.settle_due(5 * PAYLOAD_RETENTION_MS, None).unwrap(), 0);
        assert_eq!(now(&store), unresolved);
        // It can still be resolved, which ends its alert.
        let tx = store.immediate().unwrap();
        let resolved = resolve(
            &store,
            &tx,
            &id,
            "member:phone",
            &Resolution::Failed {
                detail: "given up".into(),
            },
            2_000,
        )
        .unwrap();
        tx.commit().unwrap();
        assert_eq!(
            (resolved.state, resolved.detail.as_str()),
            (WorkState::Failed, "given up")
        );
        assert_eq!(store.unresolved().unwrap().0, 0);
    }

    /// A task of `delegated` (or a v1 one) whose deadline is at 1 000, with
    /// the reply `text` its agent submitted, its memory reference and its
    /// published context, as `collab_reply` and the publication pass commit
    /// it; the task then awaits its result. Its id.
    fn replied(store: &Store, delegated: bool, text: &str) -> String {
        use crate::runtime::collab::results::{self, Binding, Reply, ResultRow, Submission};
        use crate::runtime::collab_context::ContextSpec;
        let mut r = task();
        r.task.expires_at = 1_000;
        r.delegated = delegated.then(admission);
        assert!(store.enqueue(&r).unwrap());
        let reply = Reply {
            binding: Binding {
                task_id: r.task.task_id.clone(),
                session_id: r.task.target.session_id.clone(),
                process_gen: r.task.target.process_gen.clone(),
                turn_id: "turn-1".into(),
            },
            text: text.into(),
            references: vec![ContextSpec::Memory {
                memory: Box::new(memory()),
            }],
            context: vec![],
            dropped: false,
            turn: false,
        };
        let tx = store.db.unchecked_transaction().unwrap();
        let row = ResultRow::new(reply, 500);
        assert!(matches!(
            results::submit(&tx, &row).unwrap(),
            Submission::Stored(_)
        ));
        results::published(
            &tx,
            &r.task.task_id,
            vec![snapshot("the reply's context")],
            600,
        )
        .unwrap();
        r.status.state = WorkState::AwaitingResult;
        store.save_work(&r).unwrap();
        tx.commit().unwrap();
        r.task.task_id
    }

    /// The task `id` written `state`, as the lifecycle writes it (its
    /// sender's `work_complete`, a resolution, its expiry).
    fn settle_as(store: &Store, id: &str, state: WorkState) {
        let mut r = store.work(id).unwrap().unwrap();
        r.status.state = state;
        store.save_work(&r).unwrap();
    }

    /// When the reply of `id` may drop (`results.retain_until_ms`).
    fn retain_until(store: &Store, id: &str) -> Option<u64> {
        store
            .db
            .query_row(
                "SELECT retain_until_ms FROM results WHERE task_id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap()
    }

    /// The reply of `id` as stored: its text, its context's text, its
    /// memory reference's text, whether it was dropped, its digest, state.
    fn reply_of(store: &Store, id: &str) -> (String, String, String, bool, String, String) {
        use crate::runtime::collab::results;
        use crate::runtime::collab_context::ContextSpec;
        let row = results::load(&store.db, id).unwrap().unwrap();
        let memory = match &row.reply.references[0] {
            ContextSpec::Memory { memory } => memory.content.clone(),
            other => panic!("{other:?}"),
        };
        (
            row.reply.text.clone(),
            row.reply.context[0].text.clone(),
            memory,
            row.reply.dropped,
            row.digest.clone(),
            row.state.as_str().to_string(),
        )
    }

    /// Design I.4.7 ("Retention"): a delegated task's reply text and context
    /// are kept 30 days after the task settles, past the day after its
    /// deadline when its task's own payloads go and the task closes (it is
    /// no open record then). A reply stored after its task settled (one
    /// after a `failed` resolution) is kept 30 days from then. Then they
    /// drop as a v1 reply's: its binding, digest and state stay. A v1
    /// task's reply goes with its task, as before; so does the reply of a
    /// delegated task not settled yet (unresolved), as today.
    #[test]
    fn delegated_reply_text_kept_30_days_after_settling() {
        use crate::runtime::delegated::details;
        use crate::session_protocol::membership::host_now;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let v1 = replied(&store, false, "the v1 reply");
        let delegated = replied(&store, true, "the delegated reply");
        let unresolved = replied(&store, true, "the unresolved one's reply");
        // Settled: completed by their senders; the unresolved one's outcome
        // became unknown (a reply refused at publication would leave it so).
        let before = host_now().wall_ms;
        settle_as(&store, &v1, WorkState::Completed);
        settle_as(&store, &delegated, WorkState::Completed);
        let after = host_now().wall_ms;
        let mut r = store.work(&unresolved).unwrap().unwrap();
        r.status.state = WorkState::OutcomeUnknown;
        r.status.detail = details::AGENT_EXITED.into();
        store.save_work(&r).unwrap();
        // A delegated task resolved `failed`, and the reply its agent
        // stored after that (design I.4.6): kept from when it was stored.
        let mut late = task();
        late.task.expires_at = 1_000;
        late.delegated = Some(admission());
        assert!(store.enqueue(&late).unwrap());
        late.status.state = WorkState::Failed;
        store.save_work(&late).unwrap();
        let late_id = late.task.task_id.clone();
        let stored_from = host_now().wall_ms;
        {
            use crate::runtime::collab::results::{self, Binding, Reply, ResultRow};
            let reply = Reply {
                binding: Binding {
                    task_id: late_id.clone(),
                    session_id: late.task.target.session_id.clone(),
                    process_gen: late.task.target.process_gen.clone(),
                    turn_id: "turn-1".into(),
                },
                text: "a reply after the resolution".into(),
                references: vec![],
                context: vec![],
                dropped: false,
                turn: false,
            };
            let tx = store.db.unchecked_transaction().unwrap();
            results::submit(&tx, &ResultRow::new(reply, stored_from)).unwrap();
            store.save_work(&late).unwrap();
            tx.commit().unwrap();
        }
        let stored_to = host_now().wall_ms;
        // A v1 reply has no retention of its own, nor has an unsettled one.
        assert_eq!(retain_until(&store, &v1), None);
        assert_eq!(retain_until(&store, &unresolved), None);
        let until = retain_until(&store, &delegated).expect("kept from its settling");
        assert!(
            (before + KEPT_REPLY_MS..=after + KEPT_REPLY_MS).contains(&until),
            "{until}"
        );
        let late_until = retain_until(&store, &late_id).expect("kept from its storing");
        assert!(
            (stored_from + KEPT_REPLY_MS..=stored_to + KEPT_REPLY_MS).contains(&late_until),
            "{late_until}"
        );
        let delegated_digest = reply_of(&store, &delegated).4;
        // A day after their deadline: every task's own payloads go and the
        // tasks close; the v1 reply and the unresolved one's go with them,
        // the settled delegated replies stay whole.
        assert_eq!(
            counts(store.drop_payloads(1_000 + PAYLOAD_RETENTION_MS).unwrap()),
            (4, 0, 0)
        );
        assert_eq!(open_records(&store.db, "work").unwrap(), 0);
        for id in [&v1, &delegated, &unresolved, &late_id] {
            assert_eq!(store.work(id).unwrap().unwrap().task.prompt, "");
        }
        assert_eq!(
            reply_of(&store, &v1),
            (
                String::new(),
                String::new(),
                String::new(),
                true,
                reply_of(&store, &v1).4,
                "submitted".into()
            )
        );
        assert!(reply_of(&store, &unresolved).3, "dropped as today");
        let kept = (
            "the delegated reply".to_string(),
            "the reply's context".to_string(),
            "a remembered fact".to_string(),
            false,
            delegated_digest.clone(),
            "submitted".to_string(),
        );
        assert_eq!(reply_of(&store, &delegated), kept);
        let late_text = || {
            crate::runtime::collab::results::load(&store.db, &late_id)
                .unwrap()
                .unwrap()
                .reply
        };
        assert_eq!(late_text().text, "a reply after the resolution");
        // Until its 30 days pass, nothing more goes.
        assert_eq!(
            store
                .drop_kept_replies(until - 1, KEPT_REPLY_BUDGET)
                .unwrap(),
            KeptDropped::default()
        );
        assert_eq!(reply_of(&store, &delegated), kept);
        // Then it goes, as a v1 reply goes: its digest and state stay.
        assert_eq!(
            store.drop_kept_replies(until, KEPT_REPLY_BUDGET).unwrap(),
            KeptDropped {
                expired: usize::from(late_until <= until) + 1,
                early: 0,
            }
        );
        assert_eq!(
            reply_of(&store, &delegated),
            (
                String::new(),
                String::new(),
                String::new(),
                true,
                delegated_digest,
                "submitted".into()
            )
        );
        // The late one at its own time.
        store
            .drop_kept_replies(late_until, KEPT_REPLY_BUDGET)
            .unwrap();
        assert!(late_text().dropped);
        // Nothing is read again.
        assert_eq!(
            store
                .drop_kept_replies(late_until + KEPT_REPLY_MS, KEPT_REPLY_BUDGET)
                .unwrap(),
            KeptDropped::default()
        );
    }

    /// Design I.4.7 ("in their own bytes budget"), step 4's open question 3
    /// (64 MiB per host, the oldest dropped first): while the kept replies
    /// hold more than the budget, the oldest (the earliest settled) go
    /// first, before their 30 days, as many as it takes, and the drop says
    /// how many went early. Insertion order doesn't count: a reply stored
    /// first but settled later goes later. One whose 30 days passed counts
    /// as expired, never as early.
    #[test]
    fn retention_budget_drops_the_oldest_first() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let text = |c: char| c.to_string().repeat(10_000);
        // Stored a, b, c; settled b, c, a (oldest first: b).
        let (a, b, c) = (
            replied(&store, true, &text('a')),
            replied(&store, true, &text('b')),
            replied(&store, true, &text('c')),
        );
        for id in [&a, &b, &c] {
            settle_as(&store, id, WorkState::Completed);
        }
        let base = 50 * PAYLOAD_RETENTION_MS;
        for (id, at) in [(&b, base), (&c, base + 1), (&a, base + 2)] {
            store
                .db
                .execute(
                    "UPDATE results SET retain_until_ms=?2 WHERE task_id=?1",
                    params![id, at],
                )
                .unwrap();
        }
        store.drop_payloads(1_000 + PAYLOAD_RETENTION_MS).unwrap();
        let kept = |id: &str| !reply_of(&store, id).3;
        assert!(kept(&a) && kept(&b) && kept(&c));
        // Each holds a little over 10 000 bytes (its text, its context's
        // and its memory reference's): 25 000 holds two of them.
        let now = 2 * PAYLOAD_RETENTION_MS;
        assert_eq!(
            store.drop_kept_replies(now, 25_000).unwrap(),
            KeptDropped {
                expired: 0,
                early: 1
            }
        );
        assert!(!kept(&b) && kept(&c) && kept(&a), "the oldest went first");
        let gone = reply_of(&store, &b);
        assert_eq!((gone.0.as_str(), gone.5.as_str()), ("", "submitted"));
        // Within the budget: nothing more.
        assert_eq!(
            store.drop_kept_replies(now, 25_000).unwrap(),
            KeptDropped::default()
        );
        // A smaller budget: the next oldest.
        assert_eq!(
            store.drop_kept_replies(now, 15_000).unwrap(),
            KeptDropped {
                expired: 0,
                early: 1
            }
        );
        assert!(!kept(&c) && kept(&a));
        // Its 30 days passed: expired, not early.
        assert_eq!(
            store.drop_kept_replies(base + 2, 15_000).unwrap(),
            KeptDropped {
                expired: 1,
                early: 0
            }
        );
        assert!(!kept(&a));
        let total: u64 = store.db.query_row(KEPT_TOTAL, [], |r| r.get(0)).unwrap();
        assert_eq!(total, 0, "the kept total follows every drop");
        // None of its queries scans the kept table (the kept replies' own
        // index, the oldest by a walk a `LIMIT` stops).
        for sql in [KEPT_DUE, KEPT_TOTAL, KEPT_OLDEST] {
            let (steps, scans) = kept_table_scans(&store.db, sql);
            assert!(scans.is_empty(), "{sql}: {steps:?}");
        }
    }

    /// The kept replies' total (`kept_replies`, design I.4.7) as stored.
    fn kept_total(store: &Store) -> Option<u64> {
        store
            .db
            .query_row("SELECT bytes FROM kept_replies WHERE id=1", [], |r| {
                r.get(0)
            })
            .optional()
            .unwrap()
    }

    /// Ruling T25a (review I1): a database whose kept total row is missing
    /// (a crash right after its table was made, on the first open of this
    /// build) never fails a cleanup: the drop reads a missing total as
    /// nothing kept, and the next open makes the row again.
    #[test]
    fn a_missing_kept_total_heals_and_never_fails_a_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(kept_total(&store), Some(0));
        store.db.execute("DELETE FROM kept_replies", []).unwrap();
        assert_eq!(
            store
                .drop_kept_replies(PAYLOAD_RETENTION_MS, KEPT_REPLY_BUDGET)
                .unwrap(),
            KeptDropped::default()
        );
        drop(store);
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(kept_total(&store), Some(0));
        assert_eq!(
            store
                .drop_kept_replies(PAYLOAD_RETENTION_MS, KEPT_REPLY_BUDGET)
                .unwrap(),
            KeptDropped::default()
        );
    }

    /// Review M5: the kept replies' total is the database's (a trigger keeps
    /// it with every keep and drop), so it survives a restart: reopened, the
    /// store has the same total and its budget drops as before.
    #[test]
    fn the_kept_total_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let text = |c: char| c.to_string().repeat(10_000);
        let (a, b) = (
            replied(&store, true, &text('a')),
            replied(&store, true, &text('b')),
        );
        for id in [&a, &b] {
            settle_as(&store, id, WorkState::Completed);
        }
        store.drop_payloads(1_000 + PAYLOAD_RETENTION_MS).unwrap();
        let total = kept_total(&store).unwrap();
        // Each: its text, its memory reference's and its context's.
        assert_eq!(total, 2 * (10_000 + 17 + 19));
        drop(store);
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(kept_total(&store), Some(total));
        assert_eq!(
            store
                .drop_kept_replies(2 * PAYLOAD_RETENTION_MS, total - 1)
                .unwrap(),
            KeptDropped {
                expired: 0,
                early: 1
            }
        );
        assert_eq!(kept_total(&store), Some(total / 2));
        drop(store);
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(kept_total(&store), Some(total / 2));
    }

    /// A task whose record this build can't read never fails a pass: it is
    /// settled once (failed, "record unreadable", in its status when the
    /// record is a JSON object, other bytes kept as they are), its return
    /// grant ends and it is closed, so nothing reads it again. Not JSON, or
    /// an object without a deadline: at once; a shape this build doesn't
    /// know: at its deadline, or when the queue reads it. One that settled
    /// before it became unreadable is closed as it is when its payloads
    /// are due.
    #[test]
    fn a_task_whose_record_cant_be_read_is_settled_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let mut ids = Vec::new();
        for (state, record) in [
            (WorkState::AwaitingResult, "'{not json'"),
            (WorkState::OutcomeUnknown, "'{\"x\":1}'"),
            (
                WorkState::AwaitingResult,
                "json_set(record,'$.status.state','nonsense')",
            ),
            (
                WorkState::Queued,
                "json_set(record,'$.status.state','nonsense')",
            ),
            (
                WorkState::Completed,
                "json_set(record,'$.status.state','nonsense')",
            ),
            (WorkState::Expired, "'{not json'"),
        ] {
            let mut r = task();
            r.task.expires_at = 1_000;
            assert!(store.enqueue(&r).unwrap());
            r.status.state = state;
            store.save_work(&r).unwrap();
            store
                .db
                .execute(
                    "INSERT INTO return_grants(task_id,record,state) VALUES(?1,'{}','open')",
                    [&r.task.task_id],
                )
                .unwrap();
            store
                .db
                .execute(
                    &format!("UPDATE work SET record={record} WHERE id=?1"),
                    [&r.task.task_id],
                )
                .unwrap();
            ids.push(r.task.task_id);
        }
        let column = |sql: &str, id: &str| -> Option<String> {
            store
                .db
                .query_row(sql, [id], |r| r.get(0))
                .optional()
                .unwrap()
        };
        let state = |id: &str| column("SELECT state FROM work WHERE id=?1", id).unwrap();
        let record = |id: &str| column("SELECT record FROM work WHERE id=?1", id).unwrap();
        let grant =
            |id: &str| column("SELECT state FROM return_grants WHERE task_id=?1", id).unwrap();
        let open = |id: &str| {
            column(
                "SELECT id FROM open_records WHERE kind='work' AND id=?1",
                id,
            )
            .is_some()
        };
        let detail = |id: &str| {
            let record: serde_json::Value = serde_json::from_str(&record(id)).unwrap();
            (
                record["status"]["state"].as_str().unwrap().to_string(),
                record["status"]["detail"].as_str().unwrap().to_string(),
            )
        };
        let unreadable = ("failed".to_string(), RECORD_UNREADABLE.to_string());
        // A reply still publishing for one that isn't JSON: the publication
        // pass reads past it.
        store
            .db
            .execute(
                "INSERT INTO results(task_id,result_id,state,detail,digest,created_ms,
                record,next_try_ms,attempts) VALUES(?1,?2,'publishing','','d',0,'{}',0,0)",
                params![ids[0], uuid::Uuid::new_v4().to_string()],
            )
            .unwrap();
        assert!(
            crate::runtime::collab::results::publishing_due(&store.db, 1, false)
                .unwrap()
                .is_empty()
        );
        // Not JSON, or an object without a deadline: at once, and once.
        assert_eq!(store.settle_overdue(999, |_| None).unwrap(), 2);
        assert_eq!(store.settle_overdue(999, |_| None).unwrap(), 0);
        for id in &ids[..2] {
            assert_eq!((state(id), grant(id)), ("failed".into(), "ended".into()));
            assert!(!open(id), "closed");
        }
        assert_eq!(record(&ids[0]), "{not json", "kept as it is");
        assert_eq!(detail(&ids[1]), unreadable);
        // A shape this build doesn't know, queued: when the queue is read.
        assert!(store.active_tasks().unwrap().is_empty());
        assert_eq!(
            (state(&ids[3]), grant(&ids[3])),
            ("failed".into(), "ended".into())
        );
        assert_eq!(detail(&ids[3]), unreadable);
        assert!(!open(&ids[3]));
        // Awaiting its result: at its deadline.
        assert_eq!(state(&ids[2]), "awaiting_result");
        assert_eq!(store.settle_due(1_000, None).unwrap(), 1);
        assert_eq!(detail(&ids[2]), unreadable);
        assert_eq!(grant(&ids[2]), "ended");
        // Settled before: closed as it is when its payloads are due (or
        // when the open tasks are read).
        assert!(open(&ids[4]) && open(&ids[5]));
        let before = record(&ids[4]);
        store.drop_payloads(1_000 + PAYLOAD_RETENTION_MS).unwrap();
        assert!(!open(&ids[4]) && !open(&ids[5]));
        assert_eq!(
            (state(&ids[4]), record(&ids[4]), grant(&ids[4])),
            ("completed".into(), before, "open".into())
        );
        assert_eq!(
            (state(&ids[5]), record(&ids[5])),
            ("expired".into(), "{not json".into())
        );
        assert!(store.open_tasks().unwrap().is_empty());
        assert_eq!(store.settle_overdue(2_000, |_| None).unwrap(), 0);
    }

    /// Before its deadline, a task awaiting its result or of unknown outcome
    /// whose sender's authority is gone fails with the reason given, its
    /// return grant ended whether open or consumed; the others stay. What
    /// the unsettled tasks name is read without opening the store for
    /// writing.
    #[test]
    fn tasks_whose_senders_authority_is_gone_fail() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Store::named_principals_at(dir.path()).unwrap().is_empty());
        let store = Store::open(dir.path()).unwrap();
        let mut ids = Vec::new();
        for (principal, state, grant) in [
            ("service:gone", WorkState::AwaitingResult, "consumed"),
            ("service:gone", WorkState::OutcomeUnknown, "open"),
            ("member:kept", WorkState::AwaitingResult, "open"),
        ] {
            let mut r = task();
            r.principal = principal.into();
            assert!(store.enqueue(&r).unwrap());
            r.status.state = state;
            store.save_work(&r).unwrap();
            store
                .db
                .execute(
                    "INSERT INTO return_grants(task_id,record,state) VALUES(?1,'{}',?2)",
                    params![r.task.task_id, grant],
                )
                .unwrap();
            ids.push(r.task.task_id);
        }
        let mut asked = Vec::new();
        let settled = store
            .settle_overdue(99, |accepted| {
                asked.push(accepted.clone());
                (accepted.principal == "service:gone").then_some("gone")
            })
            .unwrap();
        assert_eq!(settled, 2);
        assert_eq!(asked.len(), 3);
        assert!(asked.contains(&store.work(&ids[2]).unwrap().unwrap().accepted()));
        for (n, id) in ids.iter().enumerate() {
            let r = store.work(id).unwrap().unwrap();
            let grant: String = store
                .db
                .query_row(
                    "SELECT state FROM return_grants WHERE task_id=?1",
                    [id],
                    |r| r.get(0),
                )
                .unwrap();
            if n < 2 {
                assert_eq!(
                    (r.status.state, r.status.detail.as_str()),
                    (WorkState::Failed, "gone")
                );
                assert_eq!(grant, "ended");
            } else {
                assert_eq!(r.status.state, WorkState::AwaitingResult);
                assert_eq!(grant, "open");
            }
        }
        assert_eq!(
            Store::named_principals_at(dir.path()).unwrap(),
            HashSet::from(["member:kept".to_string()])
        );
    }

    fn snapshot(text: &str) -> ContextSnapshot {
        ContextSnapshot {
            kind: ContextKind::Vault,
            id: "contract".into(),
            version: 1,
            digest: digest(text.as_bytes()),
            text: text.into(),
        }
    }

    fn memory() -> crate::memory::model::Memory {
        crate::memory::model::Memory {
            id: "mem_f00dbabe".into(),
            content: "a remembered fact".into(),
            content_hash: digest(b"a remembered fact"),
            ..Default::default()
        }
    }

    /// A message from `local`, to nobody in particular.
    fn envelope(expires_at: u64) -> Message {
        Message {
            kind: Default::default(),
            reply_to: None,
            from_session: Some(crate::session::SessionId::new().to_string()),
            mark: None,
            message_id: uuid::Uuid::new_v4().to_string(),
            workflow_id: uuid::Uuid::new_v4().to_string(),
            sender: "local".into(),
            created_at: 1,
            expires_at,
            text: "the message's text".into(),
            context: vec![snapshot("the message's context")],
            recipients: vec![],
        }
    }

    /// Rows a day past their deadline keep everything but their payloads
    /// once settled: a task's prompt and context text with its reply's
    /// text and context, a message's text and context text with its outbox
    /// envelope's and publication's, and the uploads that only such tasks
    /// name (bytes and cached PNG). Rows inside the margin, live tasks and
    /// what a live task needs (an upload, the reply its delivery carries) keep
    /// theirs. Nothing is deleted but upload bytes, and a second pass reads
    /// nothing it already dropped.
    #[test]
    fn settled_records_keep_everything_but_their_payloads_a_day_past_their_deadline() {
        use crate::runtime::collab::results::{self, Binding, Origin, Reply};
        use crate::runtime::collab_context::ContextSpec;
        use atem_client::session::attachments::Attachment;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.bind(&host()).unwrap();
        let now = 10 * PAYLOAD_RETENTION_MS;
        let (old, recent) = (now - PAYLOAD_RETENTION_MS, now - PAYLOAD_RETENTION_MS + 1);
        let owner = digest(b"sender");
        let upload = |name: &[u8]| Attachment {
            attachment_id: uuid::Uuid::new_v4().to_string(),
            digest: digest(name),
            size: 68,
            media_type: "image/png".into(),
        };
        let put = |task: WorkRecord, state: WorkState| -> WorkRecord {
            let mut r = task;
            r.attachment_owner = owner.clone();
            r.status.state = state;
            let text = serde_json::to_value(state).unwrap();
            store
                .db
                .execute(
                    "INSERT INTO work(id,record,state) VALUES(?1,?2,?3)",
                    params![
                        r.task.task_id,
                        serde_json::to_string(&r).unwrap(),
                        text.as_str().unwrap()
                    ],
                )
                .unwrap();
            for a in &r.task.attachments {
                store
                    .db
                    .execute(
                        "INSERT OR IGNORE INTO attachments(owner,id,descriptor,size,bytes)
                        VALUES(?1,?2,?3,68,x'00')",
                        params![owner, a.attachment_id, serde_json::to_string(a).unwrap()],
                    )
                    .unwrap();
            }
            r
        };
        let due = |expires_at: u64, attachments: Vec<Attachment>| {
            let mut r = task();
            r.task.expires_at = expires_at;
            r.task.attachments = attachments;
            r
        };
        // A task's reply, as `atem message reply` commits it; its digest.
        let reply = |task: &WorkRecord, state: &str, carrier: Option<&str>| -> String {
            let reply = Reply {
                binding: Binding {
                    task_id: task.task.task_id.clone(),
                    session_id: task.task.target.session_id.clone(),
                    process_gen: task.task.target.process_gen.clone(),
                    turn_id: "turn-1".into(),
                },
                text: "the reply".into(),
                references: vec![ContextSpec::Memory {
                    memory: Box::new(memory()),
                }],
                context: vec![snapshot("the reply's context")],
                dropped: false,
                turn: false,
            };
            store
                .db
                .execute(
                    "INSERT INTO results(task_id,result_id,state,detail,digest,created_ms,
                    submitted_at,record,next_try_ms,attempts,work_id)
                    VALUES(?1,?2,?3,'',?4,0,iif(?3='submitted',1,NULL),?5,0,0,?6)",
                    params![
                        task.task.task_id,
                        results::result_id(&task.task.task_id),
                        state,
                        reply.digest(),
                        serde_json::to_string(&reply).unwrap(),
                        carrier
                    ],
                )
                .unwrap();
            reply.digest()
        };
        let count = |table: &str| -> i64 {
            store
                .db
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .unwrap()
        };
        let (gone_upload, kept_upload, unnamed_upload) =
            (upload(b"gone"), upload(b"kept"), upload(b"unnamed"));
        store
            .db
            .execute(
                "INSERT INTO attachments(owner,id,descriptor,size,bytes) VALUES(?1,?2,?3,68,x'00')",
                params![
                    owner,
                    unnamed_upload.attachment_id,
                    serde_json::to_string(&unnamed_upload).unwrap()
                ],
            )
            .unwrap();
        // Settled, a day past its deadline: its payloads go, its reply's
        // too, and the upload only it names.
        let settled = put(
            WorkRecord {
                // A message's task: its mark is the sender's text too.
                message: Some(MessageFrame {
                    message_id: uuid::Uuid::new_v4().to_string(),
                    mark: Some(atem_client::session::mark::MarkTask {
                        mark_id: "mark_1".into(),
                        url: "http://localhost:3000/".into(),
                        title: "the sender's title".into(),
                        screenshot: gone_upload.clone(),
                        annotations: vec![],
                    }),
                }),
                ..due(old, vec![gone_upload.clone(), kept_upload.clone()])
            },
            WorkState::Completed,
        );
        let id = settled.task.task_id.clone();
        let replied = reply(&settled, "submitted", None);
        for sql in [
            "INSERT INTO return_grants(task_id,record,state) VALUES(?1,'{}','ended')",
            "INSERT INTO resolutions(message_id,recipient_id,task_id,route_id,session_id,process_gen,record)
            VALUES('none','none',?1,'r','s','p','{}')",
        ] {
            store.db.execute(sql, [&id]).unwrap();
        }
        // Inside the margin, or live: kept. A live task keeps its upload.
        let inside = put(due(recent, vec![]), WorkState::Failed);
        let live = put(due(old, vec![kept_upload.clone()]), WorkState::Submitted);
        // Settled, but its reply still publishing, or carried by a delivery
        // still queued: kept.
        let publishing = put(due(old, vec![]), WorkState::Expired);
        reply(&publishing, "publishing", None);
        let carried = put(due(old, vec![]), WorkState::Expired);
        let delivery = put(due(old, vec![]), WorkState::Queued);
        reply(&carried, "submitted", Some(&delivery.task.task_id));
        // Messages: one whose tasks all settled loses its payload (its
        // outbox envelope's too); one with a live task keeps it. Their
        // settled tasks lose theirs either way.
        let message = |tasks: &[&WorkRecord]| -> String {
            let mut message = envelope(old);
            message.recipients = tasks
                .iter()
                .map(|t| atem_client::session::messages::Recipient {
                    recipient_id: t.task.task_id.clone(),
                    host: host(),
                    destination: atem_client::session::messages::Destination::Agent {
                        route_id: "backend".into(),
                        route_revision: 1,
                        target: t.task.target.clone(),
                    },
                })
                .collect();
            let record = MessageRecord {
                sender_key: serde_json::json!("local"),
                receipt: MessageReceipt {
                    message_id: message.message_id.clone(),
                    digest: message.digest(),
                    sender: "local".into(),
                    recipients: tasks
                        .iter()
                        .map(|t| RecipientReceipt {
                            recipient_id: t.task.task_id.clone(),
                            delivery: Delivery::Work {
                                work: (&t.status).into(),
                            },
                        })
                        .collect(),
                },
                message,
            };
            let id = record.message.message_id.clone();
            store
                .db
                .execute(
                    "INSERT INTO messages(id,record) VALUES(?1,?2)",
                    params![id, serde_json::to_string(&record).unwrap()],
                )
                .unwrap();
            store
                .db
                .execute(
                    "INSERT INTO outbox(message_id,envelope,state,detail,next_try_ms,created_ms)
                    VALUES(?1,?2,'accepted','',0,0)",
                    params![id, serde_json::to_string(&record.message).unwrap()],
                )
                .unwrap();
            store
                .db
                .execute(
                    "INSERT INTO origins(message_id,record) VALUES(?1,'{}')",
                    [&id],
                )
                .unwrap();
            for t in tasks {
                store
                    .db
                    .execute(
                        "INSERT INTO resolutions(message_id,recipient_id,task_id,route_id,
                        session_id,process_gen,record) VALUES(?1,'r',?2,'backend',?3,'p','{}')",
                        params![id, t.task.task_id, t.task.target.session_id],
                    )
                    .unwrap();
            }
            id
        };
        let finished = [
            put(due(old, vec![]), WorkState::Completed),
            put(due(old, vec![]), WorkState::Cancelled),
        ];
        reply(&finished[0], "submitted", None);
        let done = message(&[&finished[0], &finished[1]]);
        let held = [
            put(due(old, vec![]), WorkState::Expired),
            put(due(old, vec![]), WorkState::AwaitingResult),
        ];
        let waiting = message(&[&held[0], &held[1]]);
        // Local sends never accepted: a refused one loses its payload (its
        // publication's memory text too), one still publishing keeps it.
        let mut sends = Vec::new();
        for state in ["refused", "publishing"] {
            let message = envelope(old);
            let publication = crate::runtime::collab::Publication {
                atem_id: "atem-host".into(),
                origin: Origin {
                    target: settled.task.target.clone(),
                    control_gen: 1,
                    route: None,
                },
                launch: false,
                workspace: None,
                context: vec![ContextSpec::Memory {
                    memory: Box::new(memory()),
                }],
                remote: None,
            };
            store
                .db
                .execute(
                    "INSERT INTO outbox(message_id,envelope,state,detail,next_try_ms,created_ms)
                    VALUES(?1,?2,?3,'',0,0)",
                    params![
                        message.message_id,
                        serde_json::to_string(&message).unwrap(),
                        state
                    ],
                )
                .unwrap();
            store
                .db
                .execute(
                    "INSERT INTO publications(message_id,record) VALUES(?1,?2)",
                    params![
                        message.message_id,
                        serde_json::to_string(&publication).unwrap()
                    ],
                )
                .unwrap();
            sends.push(message.message_id);
        }
        let mut l = launch();
        l.expires_at = old;
        l.status.state = LaunchState::Failed;
        assert!(store.reserve_launch(&l).unwrap());

        let receipt = store.message(&done).unwrap().unwrap().receipt;
        // The verified cache files of the uploads.
        let cache = |a: &Attachment| {
            let dir = dir.path().join("attachments").join(&owner);
            std::fs::create_dir_all(&dir).unwrap();
            dir.join(format!("{}.png", a.attachment_id))
        };
        for a in [&gone_upload, &kept_upload] {
            std::fs::write(cache(a), b"png").unwrap();
        }
        let tables = [
            "work",
            "results",
            "return_grants",
            "resolutions",
            "messages",
            "outbox",
            "origins",
            "publications",
            "launches",
        ];
        let rows: Vec<i64> = tables.iter().map(|t| count(t)).collect();
        // Nothing is due a millisecond earlier.
        assert_eq!(store.drop_payloads(now - 1).unwrap(), Dropped::default());
        assert_eq!(counts(store.drop_payloads(now).unwrap()), (4, 2, 1));
        // Every record stays.
        assert_eq!(rows, tables.iter().map(|t| count(t)).collect::<Vec<_>>());
        let work = |r: &WorkRecord| store.work(&r.task.task_id).unwrap().unwrap();
        assert_eq!(
            work(&settled).message,
            Some(MessageFrame {
                message_id: settled.message.as_ref().unwrap().message_id.clone(),
                mark: None,
            }),
            "the mark goes, the message id stays"
        );
        for gone in [&settled, &finished[0], &finished[1], &held[0]] {
            let kept = work(gone);
            assert_eq!(kept.task.prompt, "", "{}", gone.task.task_id);
            assert_eq!(kept.task.context[0].text, "");
            assert_eq!(kept.task.context[0].digest, gone.task.context[0].digest);
            assert_eq!(kept.task.attachments, gone.task.attachments);
            assert_eq!(kept.status, gone.status);
            assert_eq!(kept.digest, gone.digest);
        }
        for kept in [&inside, &live, &publishing, &carried, &delivery, &held[1]] {
            assert_eq!(work(kept).task, kept.task, "{}", kept.task.task_id);
        }
        let stored_reply =
            |r: &WorkRecord| results::load(&store.db, &r.task.task_id).unwrap().unwrap();
        let row = stored_reply(&settled);
        assert!(row.reply.dropped);
        assert_eq!(
            (row.reply.text.as_str(), row.digest.as_str(), row.state),
            ("", replied.as_str(), results::ReplyState::Submitted)
        );
        assert_eq!(row.reply.context[0].text, "");
        assert_eq!(row.reply.context[0].digest, digest(b"the reply's context"));
        let ContextSpec::Memory { memory: m } = &row.reply.references[0] else {
            panic!("a memory reference");
        };
        assert_eq!(
            (m.content.as_str(), m.content_hash.as_str()),
            ("", memory().content_hash.as_str())
        );
        let wire = row.wire();
        assert!(wire.dropped && wire.text.is_empty() && wire.context.is_empty());
        assert!(wire.valid());
        for kept in [&publishing, &carried] {
            let row = stored_reply(kept);
            assert!(!row.reply.dropped);
            assert_eq!(row.reply.text, "the reply");
        }
        let message_text = |id: &str| {
            let record = store.message(id).unwrap().unwrap();
            (record.message.text, record.message.context[0].text.clone())
        };
        assert_eq!(message_text(&done), (String::new(), String::new()));
        assert_eq!(store.message(&done).unwrap().unwrap().receipt, receipt);
        // `atem message status` says so, and still lists the context.
        let view = &crate::runtime::collab::views(&store, Some(&done), None, true).unwrap()[0];
        let result = view.tasks[0].result.as_ref().unwrap();
        assert!(result.dropped && result.text.is_empty());
        assert_eq!(result.context[0].digest, digest(b"the reply's context"));
        assert_eq!(
            message_text(&waiting),
            ("the message's text".into(), "the message's context".into())
        );
        let outbox = |id: &str| -> Message {
            serde_json::from_str(
                &store
                    .db
                    .query_row(
                        "SELECT envelope FROM outbox WHERE message_id=?1",
                        [id],
                        |r| r.get::<_, String>(0),
                    )
                    .unwrap(),
            )
            .unwrap()
        };
        let publication = |id: &str| -> crate::runtime::collab::Publication {
            serde_json::from_str(
                &store
                    .db
                    .query_row(
                        "SELECT record FROM publications WHERE message_id=?1",
                        [id],
                        |r| r.get::<_, String>(0),
                    )
                    .unwrap(),
            )
            .unwrap()
        };
        let memory_text = |id: &str| match &publication(id).context[0] {
            ContextSpec::Memory { memory } => memory.content.clone(),
            ContextSpec::Vault { .. } => unreachable!(),
        };
        for (id, text, memory) in [
            (&done, "", None),
            (&waiting, "the message's text", None),
            (&sends[0], "", Some("")),
            (&sends[1], "the message's text", Some("a remembered fact")),
        ] {
            assert_eq!(outbox(id).text, text, "{id}");
            if let Some(memory) = memory {
                assert_eq!(memory_text(id), memory, "{id}");
            }
        }
        let uploads = |a: &Attachment| -> i64 {
            store
                .db
                .query_row(
                    "SELECT count(*) FROM attachments WHERE id=?1",
                    [&a.attachment_id],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!(uploads(&gone_upload), 0);
        assert_eq!(uploads(&kept_upload), 1);
        assert_eq!(uploads(&unnamed_upload), 1);
        assert!(!cache(&gone_upload).exists());
        assert!(cache(&kept_upload).exists());
        // A second pass reads nothing it already dropped, and drops nothing.
        assert_eq!(
            store.payloads_due(now - PAYLOAD_RETENTION_MS).unwrap(),
            Due::default()
        );
        assert_eq!(store.drop_payloads(now).unwrap(), Dropped::default());
        // Once the live task and the delivery settled, theirs go too (and
        // with the delivery, the reply it carried), and the last upload.
        for (r, state) in [(&live, "failed"), (&delivery, "cancelled")] {
            store
                .db
                .execute(
                    "UPDATE work SET state=?2 WHERE id=?1",
                    params![r.task.task_id, state],
                )
                .unwrap();
        }
        assert_eq!(
            store.payloads_due(now - PAYLOAD_RETENTION_MS).unwrap(),
            Due {
                tasks: vec![
                    live.task.task_id.clone(),
                    carried.task.task_id.clone(),
                    delivery.task.task_id.clone()
                ],
                messages: vec![],
                launches: vec![],
            }
        );
        assert_eq!(counts(store.drop_payloads(now).unwrap()), (3, 0, 1));
        assert!(stored_reply(&carried).reply.dropped);
        assert!(!cache(&kept_upload).exists());
        assert_eq!(rows, tables.iter().map(|t| count(t)).collect::<Vec<_>>());
    }

    /// A send never accepted, with its publication.
    fn publication() -> crate::runtime::collab::Publication {
        crate::runtime::collab::Publication {
            atem_id: "atem-host".into(),
            origin: crate::runtime::collab::results::Origin {
                target: task().task.target,
                control_gen: 1,
                route: None,
            },
            launch: false,
            workspace: None,
            context: vec![crate::runtime::collab_context::ContextSpec::Memory {
                memory: Box::new(memory()),
            }],
            remote: None,
        }
    }

    /// The record caps count open records only: a store holding
    /// `MAX_RECORDS` tasks, messages, local sends and launches settled a
    /// day past their deadline refuses each new one until the pass closes
    /// them, then takes it again (and counts it while it is open).
    #[test]
    fn the_record_caps_count_open_records_only() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.bind(&host()).unwrap();
        let now = 10 * PAYLOAD_RETENTION_MS;
        let old = now - PAYLOAD_RETENTION_MS;
        let receipt = |message: &Message| MessageRecord {
            sender_key: serde_json::json!("local"),
            receipt: MessageReceipt {
                message_id: message.message_id.clone(),
                digest: digest(b"message"),
                sender: "local".into(),
                recipients: vec![],
            },
            message: message.clone(),
        };
        let tx = store.db.unchecked_transaction().unwrap();
        for _ in 0..MAX_RECORDS {
            let mut t = task();
            t.task.expires_at = old;
            t.status.state = WorkState::Completed;
            let m = envelope(old);
            let send = envelope(old);
            let mut l = launch();
            l.expires_at = old;
            l.status.state = LaunchState::Failed;
            for (sql, id, record) in [
                (
                    "INSERT INTO work(id,record,state) VALUES(?1,?2,'completed')",
                    &t.task.task_id,
                    serde_json::to_string(&t).unwrap(),
                ),
                (
                    "INSERT INTO messages(id,record) VALUES(?1,?2)",
                    &m.message_id,
                    serde_json::to_string(&receipt(&m)).unwrap(),
                ),
                (
                    "INSERT INTO outbox(message_id,envelope,state,detail,next_try_ms,created_ms)
                    VALUES(?1,?2,'refused','',0,0)",
                    &send.message_id,
                    serde_json::to_string(&send).unwrap(),
                ),
                (
                    "INSERT INTO launches(id,record) VALUES(?1,?2)",
                    &l.status.request_id,
                    serde_json::to_string(&l).unwrap(),
                ),
            ] {
                tx.execute(sql, params![id, record]).unwrap();
            }
        }
        tx.commit().unwrap();
        let config = Collab::default();
        let open = || -> Vec<usize> {
            ["work", "messages", "outbox", "launches"]
                .iter()
                .map(|t| open_records(&store.db, t).unwrap())
                .collect()
        };
        let take = || -> Vec<Result<()>> {
            let m = envelope(now + 60_000);
            let send = envelope(now + 60_000);
            vec![
                store.enqueue(&task()).map(drop),
                store.accept_message(&receipt(&m), &[]),
                crate::runtime::collab::reserve_context(&store, &config, &send, &publication()),
                store.reserve_launch(&launch()).map(drop),
            ]
        };
        assert_eq!(open(), [MAX_RECORDS; 4]);
        assert!(!store.has_room().unwrap());
        for refused in take() {
            assert!(
                refused
                    .unwrap_err()
                    .to_string()
                    .contains("capacity reached"),
                "full"
            );
        }
        assert_eq!(
            counts(store.drop_payloads(now).unwrap()),
            (MAX_RECORDS, 2 * MAX_RECORDS, 0)
        );
        assert_eq!(open(), [0; 4]);
        assert!(store.has_room().unwrap());
        for taken in take() {
            taken.unwrap();
        }
        assert_eq!(open(), [1; 4]);
    }

    /// The payload pass, the cap counts and the open-record readers read
    /// `open_records` first and the record tables only by their primary
    /// key: a closed record is never stepped over or parsed again, however
    /// many there are. The readers of one state go through `work_state`.
    #[test]
    fn closed_records_are_never_stepped_over() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        for sql in [TASKS_IN, NAMED_PRINCIPALS] {
            let (steps, scans) = kept_table_scans(&store.db, sql);
            assert!(scans.is_empty(), "{sql}: {steps:?}");
            assert!(
                steps
                    .iter()
                    .any(|s| s == "SEARCH work USING INDEX work_state (state=?)"),
                "{sql}: {steps:?}"
            );
        }
        for sql in [
            DUE_TASKS,
            DUE_MESSAGES,
            DUE_SENDS,
            DUE_LAUNCHES,
            NAMED_UPLOAD,
            OPEN_COUNT,
            OPEN_LAUNCHES,
            OPEN_TASKS,
        ] {
            let (steps, scans) = kept_table_scans(&store.db, sql);
            assert!(scans.is_empty(), "{sql}: {steps:?}");
            let first = steps
                .iter()
                .find(|s| s.starts_with("SEARCH"))
                .unwrap_or_else(|| panic!("{sql}: {steps:?}"));
            assert!(
                first == "SEARCH o USING PRIMARY KEY (kind=?)"
                    || first == "SEARCH open_records USING PRIMARY KEY (kind=?)",
                "{sql}: {steps:?}"
            );
            for step in &steps {
                assert!(
                    step.starts_with("SEARCH")
                        || step == "SCAN CONSTANT ROW"
                        || step.contains("VIRTUAL TABLE")
                        || step.contains("SUBQUERY")
                        || step.starts_with("USE TEMP B-TREE"),
                    "{sql}: {step}"
                );
                assert!(!step.contains("work_state"), "{sql}: {step}");
            }
        }
    }

    /// The cached PNG of an upload a pass drops (`cache_seen_at_commit`).
    static CACHED: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);
    /// Whether it still existed when the pass committed.
    static CACHED_AT_COMMIT: std::sync::Mutex<Option<bool>> = std::sync::Mutex::new(None);

    fn cache_seen_at_commit(sql: &str) {
        if sql.trim() == "COMMIT"
            && let Some(path) = CACHED.lock().unwrap().as_ref()
        {
            *CACHED_AT_COMMIT.lock().unwrap() = Some(path.exists());
        }
    }

    /// A dropped upload's cached PNG is gone before the pass commits, so
    /// no crash leaves it behind with its row gone.
    #[test]
    fn a_dropped_uploads_cache_file_goes_before_the_commit() {
        use atem_client::session::attachments::Attachment;
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let owner = digest(b"sender");
        let upload = Attachment {
            attachment_id: uuid::Uuid::new_v4().to_string(),
            digest: digest(b"png"),
            size: 68,
            media_type: "image/png".into(),
        };
        let mut r = task();
        r.attachment_owner = owner.clone();
        r.task.attachments = vec![upload.clone()];
        r.task.expires_at = 1;
        r.status.state = WorkState::Cancelled;
        store
            .db
            .execute(
                "INSERT INTO work(id,record,state) VALUES(?1,?2,'cancelled')",
                params![r.task.task_id, serde_json::to_string(&r).unwrap()],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO attachments(owner,id,descriptor,size,bytes) VALUES(?1,?2,?3,68,x'00')",
                params![
                    owner,
                    upload.attachment_id,
                    serde_json::to_string(&upload).unwrap()
                ],
            )
            .unwrap();
        let cache = dir.path().join("attachments").join(&owner);
        std::fs::create_dir_all(&cache).unwrap();
        let cache = cache.join(format!("{}.png", upload.attachment_id));
        std::fs::write(&cache, b"png").unwrap();
        *CACHED.lock().unwrap() = Some(cache.clone());
        store.db.trace(Some(cache_seen_at_commit));
        let dropped = store.drop_payloads(1 + PAYLOAD_RETENTION_MS).unwrap();
        store.db.trace(None);
        assert_eq!(dropped.uploads, 1);
        assert_eq!(*CACHED_AT_COMMIT.lock().unwrap(), Some(false));
        assert!(!cache.exists());
    }

    /// A tracked record deleted (nothing deletes one today) leaves no open
    /// record behind to count toward a cap forever.
    #[test]
    fn a_deleted_record_is_no_longer_open() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        for (table, sql) in [
            (
                "work",
                "INSERT INTO work(id,record,state) VALUES('x','{}','queued')",
            ),
            (
                "messages",
                "INSERT INTO messages(id,record) VALUES('x','{}')",
            ),
            (
                "outbox",
                "INSERT INTO outbox(message_id,envelope,state,detail,next_try_ms,created_ms)
                VALUES('x','{}','publishing','',0,0)",
            ),
            (
                "launches",
                "INSERT INTO launches(id,record) VALUES('x','{}')",
            ),
        ] {
            store.db.execute(sql, []).unwrap();
            assert_eq!(open_records(&store.db, table).unwrap(), 1, "{table}");
            let id = if table == "outbox" {
                "message_id"
            } else {
                "id"
            };
            store
                .db
                .execute(&format!("DELETE FROM {table} WHERE {id}='x'"), [])
                .unwrap();
            assert_eq!(open_records(&store.db, table).unwrap(), 0, "{table}");
        }
    }

    /// A v0.8.2 `host-work.sqlite` (its five tables and rows as v0.8.2
    /// wrote them) opens and works unchanged: its records load and answer,
    /// a retry is deduplicated, their payloads go a day past their deadline
    /// with every key of each record kept, and no v0.8.2 table changes but
    /// `work`'s nullable `hint_id`, which v0.8.2's statements never name.
    #[test]
    fn a_v082_database_opens_and_works_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host-work.sqlite");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        // v0.8.2's `Store::open`, statement for statement.
        const V082_OPEN: &str = "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS identity (id INTEGER PRIMARY KEY CHECK(id=1), host TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS launches (id TEXT PRIMARY KEY, record TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS work (id TEXT PRIMARY KEY, record TEXT NOT NULL, state TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS work_state ON work(state);
            CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, record TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS attachments (
                owner TEXT NOT NULL, id TEXT NOT NULL, descriptor TEXT NOT NULL,
                size INTEGER NOT NULL, bytes BLOB NOT NULL, PRIMARY KEY(owner,id));";
        let v082 = Connection::open(&path).unwrap();
        v082.execute_batch(V082_OPEN).unwrap();
        let (task, message, launch, upload) = (
            "11111111-1111-4111-8111-111111111111",
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
            "44444444-4444-4444-8444-444444444444",
        );
        let owner = digest(b"sender");
        let target = serde_json::json!({"account_id":"account","atem_device_id":"host",
            "host_trust_gen":1,"session_id":"ses-aaaaaaaaaaaa",
            "process_gen":"55555555-5555-4555-8555-555555555555"});
        let attachment = serde_json::json!({"attachment_id":upload,"digest":digest(b"png"),
            "size":68,"media_type":"image/png"});
        let status = serde_json::json!({"task_id":task,"receipt_id":"66666666-6666-4666-8666-666666666666",
            "state":"completed","detail":"explicit correlated result published",
            "result":{"kind":"vault","id":"result","version":1,"digest":digest(b"done"),"text":"done"}});
        let work = serde_json::json!({"principal":"member:phone","attachment_owner":owner,
            "control_gen":1,"route_id":"backend","route_revision":1,"profile_id":"backend",
            "profile_revision":1,"project":"local:home","digest":digest(b"task"),
            "task":{"task_id":task,"workflow_id":"77777777-7777-4777-8777-777777777777",
                "target":target,"expires_at":100,"prompt":"build the API",
                "context":[{"kind":"vault","id":"contract","version":1,"digest":digest(b"API"),"text":"API"}],
                "attachments":[attachment]},
            "status":status});
        let sent = serde_json::json!({"message_id":message,"workflow_id":"77777777-7777-4777-8777-777777777777",
            "sender":"member:phone","created_at":1,"expires_at":100,
            "recipients":[{"recipient_id":task,"host":host(),
                "destination":{"kind":"agent","route_id":"backend","route_revision":1,"target":target}}],
            "text":"build the API","context":[]});
        let record = serde_json::json!({"sender_key":{"kty":"test"},"message":sent,
            "receipt":{"message_id":message,"digest":digest(b"message"),"sender":"member:phone",
                "recipients":[{"recipient_id":task,"delivery":{"state":"work","work":{
                    "task_id":task,"receipt_id":status["receipt_id"],"state":"queued",
                    "detail":"waiting for a ready agent","result":null}}}]}});
        let launched = serde_json::json!({"principal":"member:phone","profile_id":"backend",
            "profile_revision":1,"expires_at":100,"digest":digest(b"launch"),
            "status":{"request_id":launch,"session_id":"ses-aaaaaaaaaaaa",
                "process_gen":target["process_gen"],"state":"started"}});
        v082.execute(
            "INSERT INTO identity(id,host) VALUES(1,?1)",
            [serde_json::to_string(&host()).unwrap()],
        )
        .unwrap();
        for (sql, id, value) in [
            (
                "INSERT INTO work(id,record,state) VALUES(?1,?2,'completed')",
                task,
                &work,
            ),
            (
                "INSERT INTO messages(id,record) VALUES(?1,?2)",
                message,
                &record,
            ),
            (
                "INSERT INTO launches(id,record) VALUES(?1,?2)",
                launch,
                &launched,
            ),
        ] {
            v082.execute(sql, params![id, value.to_string()]).unwrap();
        }
        v082.execute(
            "INSERT INTO attachments(owner,id,descriptor,size,bytes) VALUES(?1,?2,?3,68,x'00')",
            params![owner, upload, attachment.to_string()],
        )
        .unwrap();
        let schema = |db: &Connection| -> Vec<(String, String)> {
            db.prepare(
                "SELECT name,sql FROM sqlite_master WHERE name IN
                ('identity','launches','work','work_state','messages','attachments') ORDER BY name",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
        };
        let before = schema(&v082);
        assert_eq!(before.len(), 6);
        drop(v082);

        let store = Store::open(dir.path()).unwrap();
        store.bind(&host()).unwrap();
        // What it holds counts toward the caps until it is closed.
        let open = |db: &Connection| -> Vec<usize> {
            ["work", "messages", "outbox", "launches"]
                .iter()
                .map(|t| open_records(db, t).unwrap())
                .collect()
        };
        assert_eq!(open(&store.db), [1, 1, 0, 1]);
        let stored = store.work(task).unwrap().unwrap();
        assert_eq!(stored.task.prompt, "build the API");
        let receipt = store
            .message_receipt(&store.message(message).unwrap().unwrap())
            .unwrap();
        assert!(matches!(&receipt.recipients[0].delivery,
            Delivery::Work { work } if work.state == WorkState::Completed));
        assert_eq!(
            store.launch(launch).unwrap().unwrap().status.state,
            LaunchState::Started
        );
        // A retry: the same task is the recorded one; another is refused.
        assert!(!store.enqueue(&stored).unwrap());
        let mut other = stored.clone();
        other.digest = digest(b"another task");
        assert!(store.enqueue(&other).is_err());
        assert_eq!(
            counts(store.drop_payloads(100 + PAYLOAD_RETENTION_MS).unwrap()),
            (1, 1, 1)
        );
        // Each record keeps every key it had; only the payloads are empty.
        let raw = |sql: &str, id: &str| -> serde_json::Value {
            serde_json::from_str(
                &store
                    .db
                    .query_row(sql, [id], |r| r.get::<_, String>(0))
                    .unwrap(),
            )
            .unwrap()
        };
        let mut expected = work.clone();
        expected["task"]["prompt"] = "".into();
        expected["task"]["context"][0]["text"] = "".into();
        assert_eq!(raw("SELECT record FROM work WHERE id=?1", task), expected);
        let mut expected = record.clone();
        expected["message"]["text"] = "".into();
        assert_eq!(
            raw("SELECT record FROM messages WHERE id=?1", message),
            expected
        );
        assert_eq!(
            raw("SELECT record FROM launches WHERE id=?1", launch),
            launched
        );
        assert!(!store.enqueue(&stored).unwrap());
        assert!(store.enqueue(&other).is_err());
        assert_eq!(open(&store.db), [0, 0, 0, 0], "closed");
        // Its tables as v0.8.2 made them, but for `work`'s added `hint_id`
        // (designs/offline-tasks.md §4.4: a nullable column v0.8.2's own
        // statements never name, so they work unchanged below).
        let mut upgraded = before.clone();
        for (name, sql) in upgraded.iter_mut() {
            if name == "work" {
                *sql = sql.replacen(
                    "state TEXT NOT NULL)",
                    "state TEXT NOT NULL, hint_id TEXT)",
                    1,
                );
            }
        }
        assert_ne!(upgraded, before);
        assert_eq!(schema(&store.db), upgraded);
        drop(store);
        // v0.8.2 still opens, reads and writes it with its own statements,
        // and what it writes is counted (the insert triggers).
        let v082 = Connection::open(&path).unwrap();
        v082.execute_batch(V082_OPEN).unwrap();
        let mut later = work.clone();
        later["task"]["task_id"] = "88888888-8888-4888-8888-888888888888".into();
        later["status"]["task_id"] = later["task"]["task_id"].clone();
        let id = later["task"]["task_id"].as_str().unwrap();
        let writes: [(&str, &[&dyn rusqlite::ToSql]); 6] = [
            (
                "INSERT INTO work(id,record,state) VALUES(?1,?2,?3)",
                params![id, later.to_string(), "queued"],
            ),
            (
                "UPDATE work SET record=?2,state=?3 WHERE id=?1",
                params![id, later.to_string(), "completed"],
            ),
            (
                "INSERT INTO messages(id,record) VALUES(?1,?2)",
                params!["99999999-9999-4999-8999-999999999999", record.to_string()],
            ),
            (
                "INSERT INTO launches(id,record) VALUES(?1,?2)",
                params!["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", launched.to_string()],
            ),
            (
                "UPDATE launches SET record=?2 WHERE id=?1",
                params!["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", launched.to_string()],
            ),
            (
                "INSERT INTO attachments(owner,id,descriptor,size,bytes) VALUES(?1,?2,?3,68,x'00')",
                params![owner, upload, attachment.to_string()],
            ),
        ];
        for (sql, params) in writes {
            assert_eq!(v082.execute(sql, params).unwrap(), 1, "{sql}");
        }
        let read: String = v082
            .query_row("SELECT record FROM work WHERE id=?1", [id], |r| r.get(0))
            .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&read).unwrap(),
            later
        );
        let check: String = v082
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(check, "ok");
        assert_eq!(schema(&v082), upgraded);
        drop(v082);
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(open(&store.db), [1, 1, 0, 1]);
        assert_eq!(
            store.work(id).unwrap().unwrap().task.prompt,
            "build the API"
        );
    }

    #[test]
    fn config_and_environment_require_private_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!Config::load(dir.path()).unwrap().enabled);
        assert!(ensure_config(dir.path()).unwrap());
        assert!(!Config::load(dir.path()).unwrap().enabled);
        assert!(!ensure_config(dir.path()).unwrap());
        let config = dir.path().join(CONFIG_FILE);
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Config::load(dir.path()).is_err());
        let link = dir.path().join("link");
        symlink(&config, &link).unwrap();
        assert!(private_read(&link, 10_000).is_err());
        assert!(private_read(dir.path(), 10_000).is_err());
    }

    #[test]
    fn message_and_work_commit_atomically_and_survive_recovery() {
        use atem_client::session::messages::{Destination, Recipient};
        let dir = tempfile::tempdir().unwrap();
        let first = task();
        let mut second = task();
        let mut message = Message {
            kind: Default::default(),
            reply_to: None,
            from_session: None,
            mark: None,
            message_id: uuid::Uuid::new_v4().to_string(),
            workflow_id: first.task.workflow_id.clone(),
            sender: first.principal.clone(),
            created_at: 1,
            expires_at: 100,
            text: "do the work".into(),
            context: vec![],
            recipients: vec![Recipient {
                recipient_id: first.task.task_id.clone(),
                host: host(),
                destination: Destination::Agent {
                    route_id: "backend".into(),
                    route_revision: 1,
                    target: first.task.target.clone(),
                },
            }],
        };
        let mut record = MessageRecord {
            sender_key: serde_json::json!({}),
            message: message.clone(),
            receipt: MessageReceipt {
                message_id: message.message_id.clone(),
                digest: message.digest(),
                sender: message.sender.clone(),
                recipients: vec![RecipientReceipt {
                    recipient_id: first.task.task_id.clone(),
                    delivery: Delivery::Work {
                        work: (&first.status).into(),
                    },
                }],
            },
        };
        let store = Store::open(dir.path()).unwrap();
        store.bind(&host()).unwrap();
        // A conflicting task halfway through the transaction rolls back the
        // envelope and every earlier recipient, so a retry can still succeed.
        second.task.task_id = first.task.task_id.clone();
        assert!(
            store
                .accept_message(&record, &[first.clone(), second])
                .is_err()
        );
        assert!(store.message(&message.message_id).unwrap().is_none());
        assert!(store.work(&first.task.task_id).unwrap().is_none());
        store
            .accept_message(&record, std::slice::from_ref(&first))
            .unwrap();
        let mut submitted = first;
        submitted.status.state = WorkState::Submitting;
        store.save_work(&submitted).unwrap();
        drop(store);
        let store = Store::open(dir.path()).unwrap();
        store.recover(&BTreeMap::new(), &|_| false).unwrap();
        record = store.message(&message.message_id).unwrap().unwrap();
        let receipt = store.message_receipt(&record).unwrap();
        assert!(
            matches!(&receipt.recipients[0].delivery, Delivery::Work { work } if work.state == WorkState::OutcomeUnknown)
        );
        message.text.push('!');
        assert_ne!(record.receipt.digest, message.digest());
    }

    #[test]
    fn approved_arguments_and_environment_are_preserved_but_extra_names_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path().canonicalize().unwrap();
        let env_file = cwd.join("provider.json");
        std::fs::write(&env_file, r#"{"CUSTOM_BASE_URL":"http://127.0.0.1:9000"}"#).unwrap();
        std::fs::set_permissions(&env_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let p = Profile {
            id: "backend".into(),
            revision: 1,
            label: "Backend".into(),
            provider: "codex".into(),
            args: vec!["--profile".into(), "oss".into()],
            principals: vec!["member:phone".into()],
            env_names: vec!["CUSTOM_BASE_URL".into()],
            env_file: Some(env_file.clone()),
            auth: None,
            model: None,
            models: None,
        };
        let launch = |p: &Profile| {
            p.launch_in(
                &cwd,
                crate::session::SessionId::new().to_string(),
                uuid::Uuid::new_v4().to_string(),
                true,
            )
        };
        let (request, env) = launch(&p).unwrap();
        assert_eq!(request.args, vec!["--profile", "oss"]);
        // The workspace's directory, and what the launch decided of it.
        assert_eq!(request.cwd, cwd);
        assert!(request.no_repo_config && request.workspace.is_none());
        assert!(
            env.0
                .iter()
                .any(|(k, v)| k == "CUSTOM_BASE_URL" && v == "http://127.0.0.1:9000")
        );
        std::fs::write(&env_file, r#"{"UNAPPROVED":"value"}"#).unwrap();
        assert!(launch(&p).is_err());
        assert!(p.env().is_err());
    }

    fn load_error(dir: &Path) -> String {
        match Config::load(dir) {
            Ok(_) => panic!("the configuration loaded"),
            Err(error) => error.to_string(),
        }
    }

    fn write_config(dir: &Path, text: &str) {
        let path = dir.join(CONFIG_FILE);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// A version 2 file with only the `[host_senders]` opt-in (hosting
    /// off).
    const SENDERS_ON: &str =
        "version = 2\n[workspaces]\nroots = [\"~\"]\n[host_senders]\nenabled = true\n";

    /// A version 2 file with only the `[delegated]` opt-in (hosting off).
    const DELEGATED_ON: &str =
        "version = 2\n[workspaces]\nroots = [\"~\"]\n[delegated]\nenabled = true\n";

    /// A version 2 file: hosting on, this user's home as the one
    /// workspace root (it exists wherever the tests run), a Codex profile
    /// and its route.
    const PROFILE: &str = r#"
version = 2
enabled = true

[workspaces]
roots = ["~"]

[[profiles]]
id = "backend-codex"
revision = 1
label = "Backend Codex"
provider = "codex"

[[routes]]
id = "backend"
revision = 1
profile_id = "backend-codex"
"#;

    /// A profile or route that names no principals is open to the paired
    /// Astation; unpaired, it names what to do.
    #[test]
    fn principals_default_to_the_paired_astation() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), PROFILE);
        let error = load_error(dir.path());
        assert!(
            error.starts_with("profile `backend-codex`: no principals")
                && error.contains("atem pair"),
            "{error}"
        );
        crate::pairing::tests::write_bound(dir.path(), "astation-X1", 2, "binding-1", ("s", "t"));
        let config = Config::load(dir.path()).unwrap();
        assert_eq!(config.profiles[0].principals, ["member:astation-X1"]);
        assert_eq!(config.routes[0].principals, ["member:astation-X1"]);
        // A list of its own replaces the default.
        write_config(
            dir.path(),
            &PROFILE.replace(
                "provider = \"codex\"\n",
                "provider = \"codex\"\nprincipals = [\"service:svc-1\"]\n",
            ),
        );
        let config = Config::load(dir.path()).unwrap();
        assert_eq!(config.profiles[0].principals, ["service:svc-1"]);
        assert_eq!(config.routes[0].principals, ["member:astation-X1"]);
    }

    /// The parser's own reason with its line; a broken rule names the
    /// profile and the rule.
    #[test]
    fn invalid_files_say_what_and_where() {
        let dir = tempfile::tempdir().unwrap();
        crate::pairing::tests::write_bound(dir.path(), "astation-X1", 2, "binding-1", ("s", "t"));
        write_config(
            dir.path(),
            &PROFILE.replace("label = \"Backend Codex\"\n", ""),
        );
        let error = load_error(dir.path());
        assert!(error.starts_with("invalid runtime.toml (line "), "{error}");
        assert!(error.contains("missing field `label`"), "{error}");
        write_config(
            dir.path(),
            &PROFILE.replace(
                "provider = \"codex\"\n",
                "provider = \"codex\"\nprincipals = [\"member:YOUR ASTATION\"]\n",
            ),
        );
        let error = load_error(dir.path());
        assert!(
            error.starts_with("profile `backend-codex`: `member:YOUR ASTATION` is not a principal"),
            "{error}"
        );
        write_config(
            dir.path(),
            &PROFILE.replace("provider = \"codex\"", "provider = \"vim\""),
        );
        let error = load_error(dir.path());
        assert_eq!(
            error,
            "profile `backend-codex`: provider must be `claude` or `codex`"
        );
        write_config(
            dir.path(),
            &PROFILE.replace("profile_id = \"backend-codex\"", "profile_id = \"nope\""),
        );
        let error = load_error(dir.path());
        assert_eq!(error, "route `backend`: profile_id `nope` names no profile");
    }

    /// A profile's and a route's revision is one every reader takes, 1 to
    /// 2^53 − 1 (a `host_profiles` or `host_routes` result, a
    /// `host_launch` or `work_enqueue` naming it): a file with a bigger one
    /// (TOML holds up to 2^63 − 1) doesn't load, naming the profile or
    /// route and the rule; 2^53 − 1 itself loads. A profile's label is the
    /// readers' rule (`host_work::is_label`): 1-128 bytes, so 64 two-byte
    /// characters but not 65; a control character, C1 and DEL included, is
    /// refused, a format character (U+200B) isn't.
    #[test]
    fn revisions_and_labels_are_what_every_reader_takes() {
        let dir = tempfile::tempdir().unwrap();
        crate::pairing::tests::write_bound(dir.path(), "astation-X1", 2, "binding-1", ("s", "t"));
        let profile = "revision = 1\nlabel";
        let route = "[[routes]]\nid = \"backend\"\nrevision = 1";
        assert!(PROFILE.contains(profile) && PROFILE.contains(route));
        let profile_revision = |n: u64| PROFILE.replace(profile, &format!("revision = {n}\nlabel"));
        let route_revision = |n: u64| {
            PROFILE.replace(
                route,
                &format!("[[routes]]\nid = \"backend\"\nrevision = {n}"),
            )
        };
        let max = atem_client::canonical::MAX_SAFE_INTEGER;
        for n in [0, max + 1, i64::MAX as u64] {
            write_config(dir.path(), &profile_revision(n));
            assert_eq!(
                load_error(dir.path()),
                format!("profile `backend-codex`: {REVISION_RULE}"),
                "{n}"
            );
            write_config(dir.path(), &route_revision(n));
            assert_eq!(
                load_error(dir.path()),
                format!("route `backend`: {REVISION_RULE}"),
                "{n}"
            );
        }
        write_config(dir.path(), &profile_revision(max));
        assert_eq!(Config::load(dir.path()).unwrap().profiles[0].revision, max);
        write_config(dir.path(), &route_revision(max));
        assert_eq!(Config::load(dir.path()).unwrap().routes[0].revision, max);
        // Bytes, not characters: 64 two-byte characters fit, 65 don't.
        let (fits, over) = ("é".repeat(64), "é".repeat(65));
        for (label, ok) in [
            ("Back\\u0085end", false),
            ("Back\\u007fend", false),
            ("Back\\tend", false),
            ("Back\\u200bend", true),
            (fits.as_str(), true),
            (over.as_str(), false),
        ] {
            write_config(
                dir.path(),
                &PROFILE.replace("\"Backend Codex\"", &format!("\"{label}\"")),
            );
            match Config::load(dir.path()) {
                Ok(config) => {
                    assert!(ok, "{label}");
                    assert!(atem_client::session::host_work::is_label(
                        &config.profiles[0].label
                    ));
                }
                Err(error) => {
                    assert!(!ok, "{label}");
                    assert_eq!(
                        error.to_string(),
                        "profile `backend-codex`: label must be 1-128 bytes with no control character"
                    );
                }
            }
        }
    }

    /// [`PROFILE`] with `extra` after its route, loaded through `inherit`
    /// and `validate` (no disk): its error, if any.
    fn v2_error(text: &str) -> Option<String> {
        let mut config: Config = match toml::from_str(text) {
            Ok(config) => config,
            Err(error) => return Some(error.to_string()),
        };
        config.inherit(Some("member:owner".into()));
        config.validate().err().map(|e| e.to_string())
    }

    /// designs/agent-workspaces.md §2, §8: this build reads version 2 only.
    /// A version 1 file (or none, or another) is refused saying so and
    /// where to read why, before the strict reader's own reason; so is a
    /// profile with `cwd` or `project`, naming the field. Hosting stays off;
    /// Atem never rewrites the file.
    #[test]
    fn an_unsupported_runtime_toml_is_refused_naming_why() {
        let dir = tempfile::tempdir().unwrap();
        crate::pairing::tests::write_bound(dir.path(), "astation-X1", 2, "binding-1", ("s", "t"));
        let v1 = "version = 1\nenabled = true\n[[profiles]]\nid = \"backend\"\nrevision = 1\n\
                  label = \"Backend\"\nprovider = \"codex\"\ncwd = \"/tmp/backend\"\n\
                  project = \"local:backend\"\n";
        write_config(dir.path(), v1);
        let error = load_error(dir.path());
        assert!(
            error.starts_with("runtime.toml version 1 isn't supported: "),
            "{error}"
        );
        assert!(error.ends_with(CONFIG_DESIGN), "{error}");
        write_config(dir.path(), "enabled = false\n");
        let error = load_error(dir.path());
        assert!(
            error.starts_with("runtime.toml needs `version = 2`"),
            "{error}"
        );
        write_config(dir.path(), "version = 3\n");
        assert!(load_error(dir.path()).starts_with("runtime.toml version 3 isn't supported"));
        for field in ["cwd = \"/tmp/backend\"", "project = \"local:backend\""] {
            write_config(
                dir.path(),
                &PROFILE.replace(
                    "provider = \"codex\"\n",
                    &format!("provider = \"codex\"\n{field}\n"),
                ),
            );
            let error = load_error(dir.path());
            let name = field.split(' ').next().unwrap();
            assert!(
                error.starts_with(&format!(
                    "profile `backend-codex`: `{name}` isn't supported in version 2"
                )),
                "{error}"
            );
            assert!(error.contains(CONFIG_DESIGN), "{error}");
        }
        // The same version check without the file (a configuration built in
        // memory).
        let mut config: Config = toml::from_str(PROFILE).unwrap();
        config.inherit(Some("member:owner".into()));
        config.version = 1;
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .starts_with("runtime.toml version 1 isn't supported")
        );
    }

    /// `[workspaces]`: `roots` required (at least one, at most 64, each
    /// absolute or `~/…`, no `.` or `..`, listed once); the defaults.
    /// `[[repos]]`: a project key, a URL, ref patterns of the wire's form.
    /// A route's `paths`: relative to a root.
    #[test]
    fn workspaces_repos_and_route_paths_are_checked() {
        let config: Config = toml::from_str(PROFILE).unwrap();
        assert_eq!(
            (
                config.workspaces.idle_days,
                config.workspaces.max,
                config.workspaces.min_free_gb
            ),
            (14, 64, 10)
        );
        assert!(config.repos.is_empty() && config.routes[0].paths.is_empty());
        let roots = "[workspaces]\nroots = [\"~\"]\n";
        let with_roots = |replacement: &str| PROFILE.replace(roots, replacement);
        for (text, problem) in [
            (with_roots(""), "[workspaces]: roots must list at least one"),
            (
                with_roots("[workspaces]\nroots = []\n"),
                "[workspaces]: roots must list at least one",
            ),
            (
                with_roots("[workspaces]\nroots = [\"relative/dir\"]\n"),
                "must be an absolute path or `~/…`",
            ),
            (
                with_roots("[workspaces]\nroots = [\"/srv/../etc\"]\n"),
                "must be an absolute path or `~/…`",
            ),
            (
                with_roots("[workspaces]\nroots = [\"~user\"]\n"),
                "must be an absolute path or `~/…`",
            ),
            (
                with_roots("[workspaces]\nroots = [\"/srv\", \"/srv\"]\n"),
                "root \"/srv\" is listed twice",
            ),
        ] {
            let error = v2_error(&text).unwrap();
            assert!(error.contains(problem), "{text}: {error}");
            assert!(error.ends_with(CONFIG_DESIGN), "{error}");
        }
        let too_many: Vec<String> = (0..65).map(|i| format!("\"/srv/r{i}\"")).collect();
        let error = v2_error(&with_roots(&format!(
            "[workspaces]\nroots = [{}]\n",
            too_many.join(",")
        )))
        .unwrap();
        assert!(error.contains("at most 64 roots"), "{error}");
        // Repos.
        let repo = |fields: &str| format!("{PROFILE}\n[[repos]]\n{fields}\n");
        let ok = repo(
            "repo = \"github.com/agora-build/atem\"\nurl = \"git@github.com:Agora-Build/Atem.git\"",
        );
        let mut config: Config = toml::from_str(&ok).unwrap();
        config.inherit(Some("member:owner".into()));
        config.validate().unwrap();
        assert_eq!(config.repos[0].refs, ["*"]);
        assert!(!config.repos[0].agent_config);
        let url = "url = \"git@github.com:Agora-Build/Atem.git\"";
        for (fields, problem) in [
            (
                format!("repo = \"github.com/Agora-Build/Atem\"\n{url}"),
                "repo must be a project key",
            ),
            (
                format!("repo = \"https://github.com/agora-build/atem\"\n{url}"),
                "repo must be a project key",
            ),
            (
                "repo = \"github.com/agora-build/atem\"\nurl = \"\"".to_string(),
                "url must name where to clone it from",
            ),
            (
                format!("repo = \"github.com/agora-build/atem\"\n{url}\nrefs = []"),
                "refs must list 1 to 64 patterns",
            ),
        ] {
            let error = v2_error(&repo(&fields)).unwrap();
            assert!(error.contains(problem), "{fields}: {error}");
        }
        for pattern in ["**", "a*b", "-x", "release/**", "a..b", "*/x"] {
            let error = v2_error(&repo(&format!(
                "repo = \"github.com/agora-build/atem\"\n{url}\nrefs = [\"main\", {pattern:?}]"
            )))
            .unwrap();
            assert!(
                error.starts_with("repo `github.com/agora-build/atem`: ref pattern"),
                "{pattern}: {error}"
            );
        }
        let error = v2_error(&format!(
            "{}{}",
            repo(&format!("repo = \"github.com/a/b\"\n{url}")),
            format_args!("[[repos]]\nrepo = \"github.com/a/b\"\n{url}\n")
        ))
        .unwrap();
        assert!(error.contains("repo is listed twice"), "{error}");
        // A pattern listed twice: the wire's bounds refuse it (review I2).
        let error = v2_error(&repo(&format!(
            "repo = \"github.com/agora-build/atem\"\n{url}\nrefs = [\"main\", \"release/*\", \"main\"]"
        )))
        .unwrap();
        assert!(
            error.starts_with(
                "repo `github.com/agora-build/atem`: ref pattern \"main\" is listed twice"
            ),
            "{error}"
        );
        // A route's paths.
        for path in [
            "/abs", "a/../b", "..", "a//b", "a/", ".", ".hidden", "a/.cache",
        ] {
            let error = v2_error(&format!("{PROFILE}paths = [{path:?}]")).unwrap();
            assert!(
                error.starts_with(&format!("route `backend`: paths: {path:?} must be")),
                "{path}: {error}"
            );
        }
        assert!(v2_error(&format!("{PROFILE}paths = [\"proj-a\", \"team/b\"]")).is_none());
    }

    /// A ref pattern: an exact name, `prefix/*` (any depth under it, not
    /// the prefix itself), `*` (every name).
    #[test]
    fn ref_patterns_match_as_documented() {
        let patterns = |p: &[&str]| p.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(ref_allowed(&patterns(&["main"]), "main"));
        assert!(!ref_allowed(&patterns(&["main"]), "main2"));
        let release = patterns(&["release/*"]);
        assert!(ref_allowed(&release, "release/1"));
        assert!(ref_allowed(&release, "release/a/b"));
        assert!(!ref_allowed(&release, "release"));
        assert!(!ref_allowed(&release, "release/"));
        assert!(!ref_allowed(&release, "releases/1"));
        let all = patterns(&["*"]);
        assert!(ref_allowed(&all, "main") && ref_allowed(&all, "v2/x/y"));
        assert!(ref_allowed(&patterns(&["main", "v2/*"]), "v2/x"));
        assert!(!ref_allowed(&[], "main"));
    }

    /// A route covers a workspace's path by component; with no `paths`,
    /// every one.
    #[test]
    fn a_route_covers_paths_by_component() {
        let mut config: Config = toml::from_str(PROFILE).unwrap();
        let route = &mut config.routes[0];
        assert!(route.covers_path("anything/at/all") && route.covers_path(""));
        assert_eq!(route.launch_path(), None);
        route.paths = vec!["proj-a".into()];
        assert!(route.covers_path("proj-a") && route.covers_path("proj-a/sub"));
        assert!(!route.covers_path("proj-ab") && !route.covers_path("x/proj-a"));
        assert_eq!(route.launch_path(), Some("proj-a"));
        route.paths.push("team/b".into());
        assert!(route.covers_path("team/b/c") && !route.covers_path("team"));
        assert_eq!(route.launch_path(), None);
    }

    /// An enabled host's roots are checked on disk at load: each must be an
    /// existing directory of this user's with no symlinked component, and
    /// none may be inside another; the error names the root and points to
    /// the design. A disabled file loads whatever its roots.
    #[test]
    fn an_enabled_hosts_roots_are_checked_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        crate::pairing::tests::write_bound(&base, "astation-X1", 2, "binding-1", ("s", "t"));
        let with_roots = |roots: &[&Path]| {
            let list: Vec<String> = roots.iter().map(|r| format!("{r:?}")).collect();
            PROFILE.replace("roots = [\"~\"]", &format!("roots = [{}]", list.join(", ")))
        };
        let (a, inner, missing) = (base.join("a"), base.join("a/inner"), base.join("missing"));
        std::fs::create_dir_all(&inner).unwrap();
        write_config(&base, &with_roots(&[&a]));
        let config = Config::load(&base).unwrap();
        assert_eq!(config.roots().unwrap().configured(), [a.to_str().unwrap()]);
        write_config(&base, &with_roots(&[&missing]));
        let error = load_error(&base);
        assert!(
            error.starts_with("[workspaces]: workspace root "),
            "{error}"
        );
        assert!(error.contains(missing.to_str().unwrap()), "{error}");
        assert!(error.ends_with(CONFIG_DESIGN), "{error}");
        write_config(&base, &with_roots(&[&a, &inner]));
        let error = load_error(&base);
        assert!(error.contains("overlap"), "{error}");
        assert!(
            error.contains(a.to_str().unwrap()) && error.contains(inner.to_str().unwrap()),
            "{error}"
        );
        // Hosting off: loads, and `atem runtime check` says why the roots
        // wouldn't do.
        write_config(
            &base,
            &with_roots(&[&missing]).replace("enabled = true", "enabled = false"),
        );
        let config = Config::load(&base).unwrap();
        assert!(config.roots().is_err());
        assert!(
            bounds_lines(&config)
                .iter()
                .any(|line| line.starts_with("  not usable once hosting is on: ")),
            "{:?}",
            bounds_lines(&config)
        );
        // A repo whose key isn't its url's: warned.
        let mut repos = config.clone();
        repos.repos = vec![
            RepoConfig {
                repo: "github.com/agora-build/atem".into(),
                url: "git@github.com:Agora-Build/Atem.git".into(),
                refs: vec!["*".into()],
                agent_config: false,
            },
            RepoConfig {
                repo: "github.com/agora-build/other".into(),
                url: "https://github.com/agora-build/atem".into(),
                refs: vec!["*".into()],
                agent_config: false,
            },
            RepoConfig {
                repo: "example.com/local/fixture".into(),
                url: "file:///srv/fixture.git".into(),
                refs: vec!["*".into()],
                agent_config: false,
            },
        ];
        let warned: Vec<String> = bounds_lines(&repos)
            .into_iter()
            .filter(|l| l.contains("warning:"))
            .collect();
        assert_eq!(warned.len(), 2, "{warned:?}");
        assert!(
            warned[0].contains("\"github.com/agora-build/atem\""),
            "{warned:?}"
        );
        assert!(warned[1].contains("names no host and path"), "{warned:?}");
        // The limits on created workspaces (what `idle_days` does) and the repos.
        let lines = bounds_lines(&config);
        for what in [
            "max = 64; min_free_gb = 10; idle_days = 14 (a created Git workspace idle 14 days, with nothing unsaved, expires)",
            "0 repo(s) Atem may clone.",
        ] {
            assert!(lines.iter().any(|line| line.contains(what)), "{lines:?}");
        }
    }

    /// The installed example (`atem runtime start` writes it) loads, as
    /// version 2 with its roots, and with hosting off.
    #[test]
    fn the_example_loads() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), EXAMPLE);
        let config = Config::load(dir.path()).unwrap();
        assert_eq!(config.version, CONFIG_VERSION);
        assert!(!config.enabled);
        assert_eq!(config.workspaces.roots, ["~/Dev"]);
        assert!(config.profiles.is_empty() && config.routes.is_empty());
        // Both opt-ins shown, off: `[delegated]`'s key commented out.
        assert_eq!(config.delegated.enabled, None);
        assert!(!config.host_senders.enabled && config.opted_in_by().is_none());
    }

    /// The installed example with only `[host_senders] enabled = true` set
    /// (R-D1): it loads, opted in by `[host_senders]`, which turns
    /// delegated tasks on too; nothing beside it says `false`.
    #[test]
    fn the_example_with_host_senders_on_loads_opted_in_by_host_senders() {
        let dir = tempfile::tempdir().unwrap();
        let on = EXAMPLE.replace(
            "[host_senders]\nenabled = false",
            "[host_senders]\nenabled = true",
        );
        assert_ne!(on, EXAMPLE);
        write_config(dir.path(), &on);
        let config = Config::load(dir.path()).unwrap();
        assert!(config.host_senders.enabled);
        assert_eq!(config.delegated.enabled, None);
        assert_eq!(
            config.opted_in_by(),
            Some("runtime.toml [host_senders] enabled = true")
        );
    }

    /// The example's commented profiles load once uncommented: each
    /// `# [[profiles]]` block up to its lone `#`.
    #[test]
    fn the_example_profiles_load_uncommented() {
        let mut text = "version = 2\n[workspaces]\nroots = [\"~\"]\n".to_string();
        let mut lines = EXAMPLE.lines();
        let mut blocks = 0;
        while let Some(line) = lines.next() {
            if line == "# [[profiles]]" {
                blocks += 1;
                text.push_str("\n[[profiles]]\n");
                for line in lines.by_ref().take_while(|l| *l != "#") {
                    text.push_str(line.strip_prefix("# ").unwrap());
                    text.push('\n');
                }
            }
        }
        assert_eq!(blocks, 2);
        let config: Config = toml::from_str(&text).unwrap();
        config.validate().unwrap();
        let claude = config.profile("mobile-claude").unwrap();
        assert_eq!(claude.auth_modes(), [AuthMode::Oauth, AuthMode::Env]);
        assert_eq!(
            claude.launch_args(claude.model.as_deref()),
            ["--model", "sonnet"]
        );
    }

    #[test]
    fn labels_and_collab_parse_with_defaults() {
        let mut config: Config = toml::from_str(PROFILE).unwrap();
        config.inherit(Some("member:owner".into()));
        config.validate().unwrap();
        assert!(!config.collab.send);
        assert_eq!(config.collab.per_hour, 30);
        assert_eq!(config.collab.per_workflow, 8);
        assert_eq!(config.collab.result_timeout_ms(), 1_800_000);
        assert!(config.instance.labels.is_empty());
        let route = &config.routes[0];
        assert!(route.labels.is_empty());
        assert!(route.launch == RouteLaunch::Off);
        assert!(!route.results);
        assert!(route.auto_report == AutoReport::Status);
    }

    fn collaboration_error(extra: &str) -> String {
        let mut config: Config = toml::from_str(&format!("{PROFILE}{extra}")).unwrap();
        config.inherit(Some("member:owner".into()));
        config.validate().err().unwrap().to_string()
    }

    #[test]
    fn labels_say_what_and_where() {
        assert_eq!(
            collaboration_error("labels = [\"tag:Auth\"]"),
            "route `backend`: label \"tag:Auth\": names are 1-32 of a-z, 0-9 and -"
        );
        assert!(
            collaboration_error("labels = [\"self:x\"]")
                .contains("owner labels are project: or tag:")
        );
        let labels = (0..65)
            .map(|i| format!("\"tag:t{i}\""))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            collaboration_error(&format!("labels = [{labels}]")),
            "route `backend`: at most 64 labels"
        );
        assert!(
            collaboration_error("\n[instance]\nlabels = [\"tag:Auth\"]")
                .starts_with("[instance]: label")
        );
        assert!(label_problem("self:reviewer", false).is_none());
        assert!(
            label_problem("tag:reviewer", false)
                .unwrap()
                .contains("agent labels are self:")
        );
    }

    /// Spec section 5: stage 1 launches only Claude Code sessions. Codex
    /// reports nothing before a first prompt is typed, so a launched one
    /// would never become ready; a route that asks for it is refused at
    /// load (and a Codex route that doesn't is fine).
    #[test]
    fn launch_on_message_supports_claude_profiles_only() {
        assert_eq!(
            collaboration_error("launch = \"on_message\""),
            "route `backend`: launch on message supports Claude Code profiles only for now"
        );
        let mut config: Config = toml::from_str(&format!(
            "{}launch = \"on_message\"",
            PROFILE.replace("provider = \"codex\"", "provider = \"claude\"")
        ))
        .unwrap();
        config.inherit(Some("member:owner".into()));
        config.validate().unwrap();
        assert!(config.routes[0].launch == RouteLaunch::OnMessage);
        let mut config: Config = toml::from_str(&format!("{PROFILE}launch = \"off\"")).unwrap();
        config.inherit(Some("member:owner".into()));
        config.validate().unwrap();
    }

    #[test]
    fn local_is_a_route_principal_only() {
        let mut config: Config =
            toml::from_str(&format!("{PROFILE}principals = [\"local\"]")).unwrap();
        config.inherit(Some("member:owner".into()));
        config.validate().unwrap();
        config.profiles[0].principals = vec!["local".into()];
        assert!(
            config
                .validate()
                .err()
                .unwrap()
                .to_string()
                .starts_with("profile `backend-codex`: `local` is not a principal")
        );
    }

    /// A route's principal error names `local` among the valid ones; a
    /// profile's (which never takes `local`) does not.
    #[test]
    fn the_route_principal_error_lists_route_only_principals() {
        let error = collaboration_error("principals = [\"anyone\"]");
        assert!(
            error.starts_with("route `backend`: `anyone` is not a principal"),
            "{error}"
        );
        for principal in ["`local`", "`project:<name>`", "`host:<host_id>`"] {
            assert!(error.contains(principal), "{error}");
        }
        let mut config: Config = toml::from_str(PROFILE).unwrap();
        config.inherit(Some("member:owner".into()));
        config.profiles[0].principals = vec!["anyone".into()];
        let error = config.validate().err().unwrap().to_string();
        for principal in ["`local`", "`project:<name>`", "`host:<host_id>`"] {
            assert!(!error.contains(principal), "{error}");
        }
    }

    /// `direct` is the implied route of a native member holding `control`
    /// (designs/task-results.md §2.5): no route or profile of
    /// `runtime.toml` may take the id, the error naming it as other route
    /// and profile errors do, at load too (hosting stays off until the
    /// owner renames it).
    #[test]
    fn the_direct_id_is_reserved() {
        let route = PROFILE.replace("id = \"backend\"\n", "id = \"direct\"\n");
        let profile = PROFILE.replace("\"backend-codex\"", "\"direct\"");
        for (text, error) in [
            (
                &route,
                "route `direct`: the id is reserved for native members' tasks; rename the route",
            ),
            (
                &profile,
                "profile `direct`: the id is reserved for native members' tasks; rename the \
                 profile",
            ),
        ] {
            let mut config: Config = toml::from_str(text).unwrap();
            config.inherit(Some("member:owner".into()));
            assert_eq!(config.validate().err().unwrap().to_string(), error);
            let dir = tempfile::tempdir().unwrap();
            crate::pairing::tests::write_bound(
                dir.path(),
                "astation-X1",
                2,
                "binding-1",
                ("s", "t"),
            );
            write_config(dir.path(), text);
            let loaded = Config::load(dir.path()).err().unwrap();
            assert!(format!("{loaded:#}").contains(error), "{loaded:#}");
        }
        // Another id is a route's or a profile's as before.
        for id in ["direct-1", "Direct", "directs"] {
            let text = PROFILE.replace("id = \"backend\"\n", &format!("id = {id:?}\n"));
            let mut config: Config = toml::from_str(&text).unwrap();
            config.inherit(Some("member:owner".into()));
            config.validate().unwrap();
        }
    }

    /// A task's route (designs/task-results.md §2.3): `direct`, whatever
    /// `runtime.toml` holds, with its fixed revision, profile id, profile
    /// revision and label; else a route of the file with its profile; else
    /// none (no such route, or its profile gone).
    #[test]
    fn a_task_route_is_direct_or_configured() {
        use atem_client::session::host_work::DIRECT_ROUTE;
        let config = route_principals(r#"["member:owner"]"#);
        let fields = |route: TaskRoute| {
            (
                route.id().to_string(),
                route.revision(),
                route.profile_id().to_string(),
                route.profile_revision(),
                route.label().to_string(),
            )
        };
        for config in [&config, &Config::default()] {
            let direct = config.task_route(DIRECT_ROUTE).unwrap();
            assert!(matches!(direct, TaskRoute::Direct));
            assert_eq!(
                fields(direct),
                ("direct".into(), 1, "direct".into(), 1, "Any session".into())
            );
        }
        let backend = config.task_route("backend").unwrap();
        assert!(matches!(
            backend,
            TaskRoute::Configured(route, profile)
                if route.id == "backend" && profile.id == "backend-codex"
        ));
        assert_eq!(
            fields(backend),
            (
                "backend".into(),
                1,
                "backend-codex".into(),
                1,
                "Backend Codex".into()
            )
        );
        assert!(config.task_route("other").is_none());
        let mut gone = config.clone();
        gone.profiles.clear();
        assert!(gone.task_route("backend").is_none());
        assert!(gone.task_route(DIRECT_ROUTE).is_some());
    }

    /// `route changed` for a `direct` task (designs/task-results.md §2.3):
    /// no edit of `runtime.toml` changes it while its consent principal is
    /// a native member's (`member:`); any other principal, revision or
    /// profile than `direct`'s own is a change (fail closed: `direct`
    /// admits no one else).
    #[test]
    fn a_direct_task_changes_with_no_edit_of_runtime_toml() {
        let config = route_principals(r#"["member:owner"]"#);
        let native = Accepted {
            principal: "member:dev-phone".into(),
            control_gen: 1,
            authorization_expires_at: None,
            route_id: "direct".into(),
            route_revision: 1,
            profile_id: "direct".into(),
            profile_revision: 1,
            project: "local:project".into(),
        };
        let mut edited = config.clone();
        edited.profiles[0].revision = 2;
        edited.routes.clear();
        for config in [&config, &edited, &Config::default()] {
            assert!(!config.route_changed(&native));
            assert!(!config.route_changed_as(&native, "member:dev-phone"));
        }
        for principal in [
            "service:svc",
            "browser:aaaaaaaa-1111-4111-8111-000000000001",
            "local",
            "host:host-b",
            "project:atem",
        ] {
            let other = Accepted {
                principal: principal.into(),
                ..native.clone()
            };
            assert!(config.route_changed(&other), "{principal}");
            assert!(config.route_changed_as(&native, principal), "{principal}");
        }
        for changed in [
            Accepted {
                route_revision: 2,
                ..native.clone()
            },
            Accepted {
                profile_id: "backend-codex".into(),
                ..native.clone()
            },
            Accepted {
                profile_revision: 2,
                ..native.clone()
            },
        ] {
            assert!(config.route_changed(&changed), "{changed:?}");
        }
        // A configured route's task as before.
        let backend = Accepted {
            principal: "member:owner".into(),
            route_id: "backend".into(),
            profile_id: "backend-codex".into(),
            ..native.clone()
        };
        assert!(!config.route_changed(&backend));
        assert!(edited.route_changed(&backend));
    }

    /// [`PROFILE`] whose route names `principals` (a TOML array).
    fn route_principals(principals: &str) -> Config {
        let mut config: Config =
            toml::from_str(&format!("{PROFILE}principals = {principals}")).unwrap();
        config.inherit(Some("member:owner".into()));
        config
    }

    /// Valid route consents remain loadable with the opt-in off.
    #[test]
    fn host_sender_route_principals_are_valid_when_disabled() {
        let ok = route_principals(r#"["local", "project:astation", "host:Host_B.1-b:2"]"#);
        assert!(!ok.host_senders.enabled);
        ok.validate().unwrap();
        let too_long = format!("[\"project:{}\"]", "a".repeat(33));
        for (principals, problem) in [
            (
                r#"["project:Astation"]"#,
                "`project:Astation`: a project name is 1-32 of a-z, 0-9 and -",
            ),
            (
                r#"["project:"]"#,
                "`project:`: a project name is 1-32 of a-z, 0-9 and -",
            ),
            (
                r#"["project:a_b"]"#,
                "`project:a_b`: a project name is 1-32 of a-z, 0-9 and -",
            ),
            (
                too_long.as_str(),
                "a project name is 1-32 of a-z, 0-9 and -",
            ),
            (
                r#"["host:"]"#,
                "`host:`: a host id is 1-128 letters, digits, `.`, `_`, `:` or `-`",
            ),
            (
                r#"["host:a b"]"#,
                "`host:a b`: a host id is 1-128 letters, digits, `.`, `_`, `:` or `-`",
            ),
            (
                r#"["host:a/b"]"#,
                "`host:a/b`: a host id is 1-128 letters, digits, `.`, `_`, `:` or `-`",
            ),
        ] {
            let error = route_principals(principals)
                .validate()
                .unwrap_err()
                .to_string();
            assert!(error.starts_with("route `backend`: "), "{error}");
            assert!(error.contains(problem), "{principals}: {error}");
        }
        // Not the forms at all: as on main, and the list names the new ones.
        for other in [r#"["Project:a"]"#, r#"["hosts:a"]"#, r#"["project"]"#] {
            let error = route_principals(other).validate().unwrap_err().to_string();
            assert!(error.contains("is not a principal"), "{error}");
            assert!(
                error.contains("`project:<name>` or `host:<host_id>` (host senders)"),
                "{error}"
            );
        }
        // A profile never takes them.
        let mut profile = route_principals(r#"["local"]"#);
        for principal in ["project:astation", "host:host-b"] {
            profile.profiles[0].principals = vec![principal.into()];
            let error = profile.validate().unwrap_err().to_string();
            assert!(
                error.starts_with(&format!(
                    "profile `backend-codex`: `{principal}` is not a principal"
                )),
                "{error}"
            );
        }
    }

    /// `atem runtime check` names what the running host would report:
    /// `enabled` opted in with hosting on, `paused` opted in with hosting
    /// off (#227 review), `disabled` not opted in.
    #[test]
    fn runtime_check_says_paused_while_hosting_is_off() {
        let dir = tempfile::tempdir().unwrap();
        let line = |text: &str| {
            write_config(dir.path(), text);
            after_restart(dir.path(), &Config::load(dir.path()).unwrap()).1
        };
        let base = PROFILE.replace(
            "provider = \"codex\"\n",
            "provider = \"codex\"\nprincipals = [\"member:owner\"]\n",
        );
        let base = format!("{base}principals = [\"member:owner\"]\n");
        let on = format!("{base}\n[host_senders]\nenabled = true\n");
        assert_eq!(line(&on), "enabled");
        let paused = line(&on.replacen("enabled = true", "enabled = false", 1));
        assert!(
            paused.starts_with("paused (opted in, but agent hosting is disabled"),
            "{paused}"
        );
        assert_eq!(
            line(&format!("{base}\n[host_senders]\nenabled = false\n")),
            "disabled"
        );
    }

    /// The owner's decision, 2026-12-13: `[delegated] enabled = true` opts
    /// in to delegated host work alone; `[host_senders] enabled = true`
    /// implies it (host senders need `host.delegated`), so an explicit
    /// `[delegated] enabled = false` beside it doesn't load, naming both
    /// fields. The table's unknown keys are refused, as every table's.
    #[test]
    fn the_delegated_opt_in_loads_alone_and_host_senders_imply_it() {
        let dir = tempfile::tempdir().unwrap();
        let load = |text: &str| {
            write_config(dir.path(), text);
            Config::load(dir.path()).unwrap()
        };
        let delegated = Some("runtime.toml [delegated] enabled = true");
        let senders = Some("runtime.toml [host_senders] enabled = true");
        let alone = load(DELEGATED_ON);
        assert_eq!(alone.delegated.enabled, Some(true));
        assert!(!alone.host_senders.enabled);
        assert_eq!(alone.opted_in_by(), delegated);
        let implied = load(SENDERS_ON);
        assert_eq!(implied.delegated.enabled, None);
        assert_eq!(implied.opted_in_by(), senders);
        let both = load(&format!("{SENDERS_ON}[delegated]\nenabled = true\n"));
        assert_eq!(both.opted_in_by(), senders);
        let off = load(&DELEGATED_ON.replace("true", "false"));
        assert_eq!(off.delegated.enabled, Some(false));
        assert_eq!(off.opted_in_by(), None);
        assert_eq!(Config::default().opted_in_by(), None);
        write_config(
            dir.path(),
            &format!("{SENDERS_ON}[delegated]\nenabled = false\n"),
        );
        assert_eq!(
            load_error(dir.path()),
            "[delegated] enabled = false contradicts [host_senders] enabled = true: host senders need delegated host work; set [delegated] enabled = true or remove it, or set [host_senders] enabled = false"
        );
        write_config(dir.path(), &format!("{DELEGATED_ON}tasks = true\n"));
        let error = load_error(dir.path());
        assert!(error.contains("unknown field `tasks`"), "{error}");
    }

    /// The start for each opt-in (the owner's decision, 2026-12-13):
    /// `[delegated]` alone runs delegated host work without host senders;
    /// `[host_senders]` runs both, and is the setting named when both are
    /// set (the wider one); `[delegated] enabled = false` alone is not
    /// opted in. The start's runtime.log line names the setting.
    #[test]
    fn the_start_names_the_opt_in_that_turned_delegated_host_work_on() {
        let dir = tempfile::tempdir().unwrap();
        let read = |text: &str| {
            write_config(dir.path(), text);
            startup_logged(dir.path())
        };
        // `host.native_mail` with either (designs/offline-tasks.md §3.1).
        let delegated = HostFeatures {
            delegated: true,
            native_mail: true,
            controls: true,
            ..HostFeatures::default()
        };
        let senders = HostFeatures {
            senders: true,
            ..delegated
        };
        let both = format!("{SENDERS_ON}[delegated]\nenabled = true\n");
        for (text, features, by) in [
            (
                DELEGATED_ON,
                delegated,
                "runtime.toml [delegated] enabled = true",
            ),
            (
                SENDERS_ON,
                senders,
                "runtime.toml [host_senders] enabled = true",
            ),
            (
                both.as_str(),
                senders,
                "runtime.toml [host_senders] enabled = true",
            ),
        ] {
            let (read, mode, line) = read(text);
            assert_eq!((read, &mode), (features, &HostMode::On { by }), "{text}");
            assert_eq!(line, format!("delegated host work: on (opted in: {by})"));
        }
        let (read, mode, line) = read(&DELEGATED_ON.replace("true", "false"));
        assert_eq!((read, &mode), (HostFeatures::default(), &HostMode::Off));
        assert_eq!(
            line,
            "delegated host work: off (not opted in; nothing kept from an earlier opt-in)"
        );
    }

    /// designs/offline-tasks.md §3.1: `host.native_mail` runs whenever
    /// `host.delegated` does, in the on mode, whichever opt-in turned it on
    /// (`[delegated]`, `[host_senders]`, the debug hook), and the hook's
    /// `-host.native_mail` turns it off (debug builds only: a release
    /// build's hook is always off). Never in controls-only mode or off,
    /// whatever the hook says. The host encryption key's machinery comes
    /// with it.
    #[test]
    fn native_mail_runs_with_delegated_in_the_on_mode_only() {
        let hook = |value: &str| HostFeatures::parse(value).unwrap();
        let by = HostMode::On {
            by: "runtime.toml [delegated] enabled = true",
        };
        let controls = HostMode::ControlsOnly(Ok(Kept::default()));
        for (mode, host_senders, hook_value, native_mail, senders) in [
            (&by, false, "", true, false),
            (&by, true, "", true, true),
            (&by, false, "host.delegated", true, false),
            (&by, false, "host.delegated,-host.native_mail", false, false),
            (&by, true, "host.delegated,-host.native_mail", false, true),
            // Ignored without `host.delegated`, as the hook's other names.
            (&by, false, "-host.native_mail", true, false),
            (&controls, false, "", false, false),
            (&controls, true, "host.delegated", false, false),
            (&HostMode::Off, false, "", false, false),
        ] {
            let features = mode.features(host_senders, hook(hook_value));
            assert_eq!(
                (features.native_mail, features.senders),
                (native_mail, senders),
                "{mode:?} {host_senders} {hook_value:?}"
            );
            assert_eq!(
                features.host_key(),
                native_mail || senders,
                "{mode:?} {host_senders} {hook_value:?}"
            );
        }
    }

    /// `[delegated] enabled = false` alone is not opted in, as a missing
    /// key isn't: with something kept in the store (a control state never
    /// read in full), the start runs controls only (review minor 6).
    #[test]
    fn delegated_false_alone_keeps_only_what_the_store_keeps() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), &DELEGATED_ON.replace("true", "false"));
        let store = Store::open(&crate::runtime::state_dir(dir.path())).unwrap();
        super::super::delegated::feeds::FeedStore::prepare(&store).unwrap();
        let unread = Kept {
            controls: true,
            unread: true,
            ..Kept::default()
        };
        let controls = HostFeatures {
            controls: true,
            ..HostFeatures::default()
        };
        assert_eq!(
            startup(dir.path()),
            (controls, HostMode::ControlsOnly(Ok(unread)))
        );
    }

    /// `atem runtime check`'s `Delegated tasks after runtime restart:` (the
    /// owner's decision, 2026-12-13): on and by what, `paused` opted in
    /// with agent hosting disabled, controls only as the start's line says
    /// it, or off. `Host senders after runtime restart:` stays about host
    /// senders: `disabled` with `[delegated]` alone, hosting on or off.
    /// Both from one read of the start's decision ([`after_restart`]).
    #[test]
    fn runtime_check_says_what_runs_of_delegated_tasks() {
        let dir = tempfile::tempdir().unwrap();
        let lines = |text: &str| {
            write_config(dir.path(), text);
            after_restart(dir.path(), &Config::load(dir.path()).unwrap())
        };
        let base = PROFILE.replace(
            "provider = \"codex\"\n",
            "provider = \"codex\"\nprincipals = [\"member:owner\"]\n",
        );
        let base = format!("{base}principals = [\"member:owner\"]\n");
        let on = format!("{base}\n[delegated]\nenabled = true\n");
        let disabled = String::from("disabled");
        assert_eq!(
            lines(&on),
            (
                "on (opted in: runtime.toml [delegated] enabled = true)".into(),
                disabled.clone()
            )
        );
        assert_eq!(
            lines(&on.replacen("enabled = true", "enabled = false", 1)),
            (
                "paused (opted in: runtime.toml [delegated] enabled = true, but agent hosting is disabled: set `enabled = true` for the host to run delegated tasks)".into(),
                disabled.clone()
            )
        );
        assert_eq!(
            lines(&format!("{base}\n[host_senders]\nenabled = true\n")),
            (
                "on (opted in: runtime.toml [host_senders] enabled = true)".into(),
                "enabled".into()
            )
        );
        assert_eq!(
            lines(&base),
            (
                "off (not opted in; nothing kept from an earlier opt-in)".into(),
                disabled.clone()
            )
        );
        // Controls only: a control state never read in full.
        let store = Store::open(&crate::runtime::state_dir(dir.path())).unwrap();
        super::super::delegated::feeds::FeedStore::prepare(&store).unwrap();
        assert_eq!(
            lines(&base).0,
            "controls only (not opted in; kept from an earlier opt-in: control-feed enforcement for 0 revoked/held services (its stored control state still to be read in full), 0 delegated tasks finishing)"
        );
    }

    /// A `runtime.toml` that doesn't load at the start leaves its opt-ins
    /// unread for the whole run: the start's runtime.log line says so and
    /// how to apply a fixed file (#227 review); a file that loads adds
    /// nothing.
    #[test]
    fn the_start_line_says_an_unloaded_file_leaves_its_opt_ins_off() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            "version = 2\nnot_a_key = 1\n[host_senders]\nenabled = true\n",
        );
        let (features, mode, line) = startup_logged(dir.path());
        assert_eq!((features, &mode), (HostFeatures::default(), &HostMode::Off));
        assert!(
            line.starts_with(&format!("{}; runtime.toml doesn't load (", mode.log_line())),
            "{line}"
        );
        assert!(
            line.ends_with(
                "so its [delegated] and [host_senders] opt-ins weren't read and count as off for this whole run, even once the file is fixed; fix it, run `atem runtime check`, then `atem runtime restart`"
            ),
            "{line}"
        );
        write_config(dir.path(), SENDERS_ON);
        let (features, mode, line) = startup_logged(dir.path());
        assert!(features.senders);
        assert_eq!(line, mode.log_line());
    }

    #[test]
    fn a_file_with_host_sender_routes_loads_after_opt_out() {
        let dir = tempfile::tempdir().unwrap();
        let text = PROFILE.replace(
            "provider = \"codex\"\n",
            "provider = \"codex\"\nprincipals = [\"member:owner\"]\n",
        );
        let text = format!(
            r#"{text}principals = ["project:astation", "host:host-b"]

[host_senders]
enabled = true
"#
        );
        write_config(dir.path(), &text);
        let (on, _) = startup(dir.path());
        assert!(on.senders && on.delegated);
        write_config(
            dir.path(),
            &text.replace(
                "[host_senders]\nenabled = true",
                "[host_senders]\nenabled = false",
            ),
        );
        assert!(!startup(dir.path()).0.senders);
        let config = Config::load(dir.path()).unwrap();
        assert_eq!(
            config.routes[0].principals,
            ["project:astation", "host:host-b"]
        );
        assert!(config.enabled);
    }

    /// A service's stored part as `ControlState::part` writes it, of the
    /// device list `acct`/`11…`: one counted record (`n`), revoked by it,
    /// held, or neither.
    fn service_part(n: u8, revoked: bool, held: bool) -> String {
        service_part_of("acct", &"11".repeat(32), n, revoked, held)
    }

    /// [`service_part`] of the device list `account`/`genesis` (hex).
    fn service_part_of(account: &str, genesis: &str, n: u8, revoked: bool, held: bool) -> String {
        let id = format!("0b9a8c7d-6e5f-4a3b-9c2d-{n:012x}");
        let mut part = serde_json::json!({
            "account_id": account,
            "genesis_hash": genesis,
            "held": held,
            "interrupted": false,
            "records": [[id, "22".repeat(32), 1000]],
        });
        if revoked {
            part["revoked_by"] = serde_json::json!(id);
        }
        if held {
            part["hold_issued_at"] = serde_json::json!(1000);
        }
        part.to_string()
    }

    /// #227 review I2 (the owner's decision, 2026-12-06): a host that isn't
    /// opted in runs the control feeds only while its store keeps something
    /// of an earlier opt-in, read at the start: a service revoked or held
    /// in the committed standings, a control state not settled (never read
    /// in full, a reset under way, a service's record pending, a part the
    /// load's strict reader refuses), or a delegated task open. A service
    /// with nothing in force, host principals' parts and pending records,
    /// and settled tasks keep nothing: then it is v1 entirely (`Off`).
    /// Never `host.delegated` without the opt-in. Read through a symlinked
    /// profile directory too. Review M2, M3, M4 (a revoke keeps the mode
    /// until its service is removed: the next test),
    /// and the status line says so.
    #[test]
    fn opting_out_keeps_the_control_feeds_only_while_the_store_keeps_something() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        std::fs::create_dir(&profile).unwrap();
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&profile, &alias).unwrap();
        let state = crate::runtime::state_dir(&alias);
        let controls = HostFeatures {
            controls: true,
            ..HostFeatures::default()
        };
        let only = |kept: Kept| (controls, HostMode::ControlsOnly(Ok(kept)));
        let off = (HostFeatures::default(), HostMode::Off);
        let kept = |f: fn(&mut Kept)| {
            let mut kept = Kept {
                controls: true,
                ..Kept::default()
            };
            f(&mut kept);
            kept
        };
        assert_eq!(startup(&alias), off);
        let store = Store::open(&state).unwrap();
        assert_eq!(startup(&alias), off, "no control state");
        super::super::delegated::feeds::FeedStore::prepare(&store).unwrap();
        let unread = kept(|k| k.unread = true);
        assert_eq!(startup(&alias), only(unread.clone()), "never read");
        let exec = |sql: &str| store.db.execute_batch(sql).unwrap();
        exec("DELETE FROM control_unread");
        assert_eq!(startup(&alias), off, "read in full, nothing in force");
        exec("INSERT INTO control_resets(origin, restarted) VALUES('https://s', 'x')");
        assert_eq!(startup(&alias), only(unread.clone()), "a reset under way");
        exec("DELETE FROM control_resets");
        // Pending: a service's record keeps the mode, a host principal's
        // (it waits for host senders' effects) doesn't.
        let pending = |principal: &str| {
            format!(
                "INSERT INTO control_pending(principal, record_id, record, source, reason, at_ms)
                VALUES('{principal}', 'r', '{{}}', 'feed', 'waiting', 1)"
            )
        };
        exec(&pending("host:host-b"));
        assert_eq!(startup(&alias), off, "a host principal's record pending");
        exec(&pending("service:svc-x"));
        let waiting = kept(|k| k.pending = true);
        assert_eq!(startup(&alias), only(waiting.clone()));
        assert!(
            HostMode::ControlsOnly(Ok(waiting))
                .log_line()
                .ends_with(": control-feed enforcement for 0 revoked/held services (records waiting to apply), 0 delegated tasks finishing)")
        );
        exec("DELETE FROM control_pending");
        let insert = |principal: &str, part: &str| {
            store
                .db
                .execute(
                    "INSERT OR REPLACE INTO control_principals(principal, part) VALUES(?1, ?2)",
                    [principal, part],
                )
                .unwrap();
        };
        insert("service:svc-revoked", &service_part(1, true, false));
        insert("service:svc-held", &service_part(2, false, true));
        insert("service:svc-nothing", &service_part(3, false, false));
        insert(
            "host:host-b",
            &serde_json::json!({"account_id": "acct", "genesis_hash": "11".repeat(32),
                "interrupted": [3],
                "records": [["0b9a8c7d-6e5f-4a3b-9c2d-000000000004", "22".repeat(32), 1000]]})
            .to_string(),
        );
        let two = kept(|k| {
            k.revoked = 1;
            k.held = 1;
        });
        let (features, mode) = startup(&alias);
        assert_eq!((features, &mode), (controls, &only(two.clone()).1));
        assert_eq!(
            mode.log_line(),
            "delegated host work: controls only (not opted in; kept from an earlier opt-in: control-feed enforcement for 2 revoked/held services, 0 delegated tasks finishing)"
        );
        let path = state.join(STORE_FILE);
        // Brief C (the removal: agreed with Astation, #120 7450924202; the
        // acknowledgments: Atem's own condition, stricter than that
        // answer): what ends each, never moving the store aside.
        assert_eq!(
            mode.senders_line(false, &path),
            "disabled; kept: control-feed enforcement for 2 revoked/held services, 0 delegated tasks finishing, until each revoked service removed from the device list by a manager (the removal: agreed with Astation, #120 7450924202); the acknowledgments for its records delivered: each result kept to go once per connection sent on a connection that ended, or lasted 10 minutes, with no refusal, every other result dropped by the book (a result that goes once, when spent, and a service's own revoke, when its window is over) (the acknowledgments: Atem's own condition, stricter than that answer); each hold released; host work v1 from the first start that keeps nothing"
        );
        // Against the pinned list: a part of another list is damage, as a
        // load reads it.
        let pinned = |account: &str| Pinned::without_list(account, &"11".repeat(32));
        assert_eq!(
            Store::kept_at_start(&state, Some(&pinned("acct"))).unwrap(),
            Some(two.clone())
        );
        let other = Store::kept_at_start(&state, Some(&pinned("acct-other")))
            .unwrap()
            .unwrap();
        assert!(other.damaged && other.revoked == 0, "{other:?}");
        exec("DELETE FROM control_principals WHERE principal = 'service:svc-revoked'");
        let held = kept(|k| k.held = 1);
        assert_eq!(
            only(held).1.senders_line(false, &path),
            "disabled; kept: control-feed enforcement for 1 revoked/held service, 0 delegated tasks finishing, until each hold released; host work v1 from the first start that keeps nothing",
            "a hold can be released"
        );
        exec("DELETE FROM control_principals WHERE principal = 'service:svc-held'");
        assert_eq!(startup(&alias), off, "nothing in force, a host's part");
        // A part the load's strict reader refuses keeps the mode, whatever
        // a lax reading would find in it.
        let damaged = kept(|k| k.damaged = true);
        for part in [
            "{damaged".to_string(),
            service_part(5, false, false).replace("\"held\":false", "\"held\":\"true\""),
            service_part(6, false, false)
                .replace("\"held\":false", "\"held\":false,\"held\":false"),
            service_part(7, false, false)
                .replace("\"interrupted\":false", "\"interrupted\":false,\"extra\":1"),
        ] {
            insert("service:svc-x", &part);
            assert_eq!(startup(&alias), only(damaged.clone()), "{part}");
        }
        exec("DELETE FROM control_principals");
        // A delegated task open, of unknown outcome included; a v1 task, a
        // settled one and a record that doesn't read keep nothing.
        exec(
            r#"INSERT INTO work(id, record, state) VALUES
                ('t-v1', '{"delegated":null}', 'queued'),
                ('t-done', '{"delegated":{"principal":"member:phone"}}', 'completed'),
                ('t-bad', '{damaged', 'queued')"#,
        );
        assert_eq!(startup(&alias), off);
        exec(
            r#"INSERT INTO work(id, record, state) VALUES
                ('t-open', '{"delegated":{"principal":"member:phone"}}', 'blocked'),
                ('t-unknown', '{"delegated":{"principal":"member:phone"}}', 'outcome_unknown')"#,
        );
        assert_eq!(startup(&alias), only(kept(|k| k.tasks = 2)));
        assert_eq!(store.open_delegated().unwrap(), 2);
        exec("UPDATE work SET state='expired' WHERE id IN ('t-open', 't-unknown')");
        assert_eq!(startup(&alias), off);
        // A store with no control state and a delegated task open (an
        // earlier build's) keeps it too.
        drop(store);
        std::fs::remove_file(&path).unwrap();
        let store = Store::open(&state).unwrap();
        store
            .db
            .execute_batch(
                r#"INSERT INTO work(id, record, state) VALUES
                ('t-open', '{"delegated":{"principal":"member:phone"}}', 'submitted')"#,
            )
            .unwrap();
        let tasks = Kept {
            tasks: 1,
            ..Kept::default()
        };
        assert_eq!(startup(&alias), only(tasks));
    }

    /// Brief C: a service revoke stops keeping the mode only once the pinned
    /// device list, as this host committed and durably applied it (the same
    /// account and genesis), has removed that exact service (the removal:
    /// agreed with Astation, #120 7450924202) and no acknowledgment is still
    /// owed for its records (the acknowledgments: Atem's own condition,
    /// stricter than that answer). Nothing is deleted: the part and the results stay as
    /// they are. A removal with a result still owed, a service whose grant
    /// expired but that was never removed, a part of another genesis, a pin
    /// that doesn't read, a list whose fences aren't durable: the revoke
    /// keeps counting. A hold keeps counting, removed or not.
    #[test]
    fn a_revoke_keeps_the_mode_until_its_service_is_removed_and_its_acks_delivered() {
        use crate::session_protocol::membership::r9log::{TestLog, host_now, secret};
        use crate::session_protocol::membership::{HostPin, MembershipHost};
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path();
        let pairing = crate::paths::ProfilePaths::in_dir(profile).pairing;
        let state = crate::runtime::state_dir(profile);
        let journal = state.join("journal");
        super::super::worker::private_dir(&journal).unwrap();
        let mut log = TestLog::genesis("acct-c", &secret("brief c astation"));
        log.add_host("host-c", 1, &secret("brief c host"));
        let hour = host_now().wall_ms + 3_600_000;
        for id in ["svc-removed", "svc-held"] {
            log.add_service(id, &["host-c"], None, &["view"], hour);
        }
        // Its grant ends in a moment, and nothing removes it.
        log.add_service(
            "svc-expired",
            &["host-c"],
            None,
            &["view"],
            host_now().wall_ms + 200,
        );
        log.remove("svc-removed");
        log.remove("svc-held");
        let pin = HostPin {
            host_id: "host-c".into(),
            host_trust_gen: 1,
        };
        MembershipHost::pin(&pairing, &journal, &pin, &log.log, &secret("brief c host")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let genesis = log.genesis_hash().to_hex();
        let store = Store::open(&state).unwrap();
        super::super::delegated::feeds::FeedStore::prepare(&store).unwrap();
        super::super::delegated::acks::AckBook::load(&store.db).unwrap();
        let exec = |sql: &str| store.db.execute_batch(sql).unwrap();
        exec("DELETE FROM control_unread");
        let insert = |principal: &str, part: &str| {
            store
                .db
                .execute(
                    "INSERT OR REPLACE INTO control_principals(principal, part) VALUES(?1, ?2)",
                    [principal, part],
                )
                .unwrap();
        };
        let kept = |f: fn(&mut Kept)| {
            let mut kept = Kept {
                controls: true,
                ..Kept::default()
            };
            f(&mut kept);
            kept
        };
        let controls_only = |k: Kept| {
            (
                HostFeatures {
                    controls: true,
                    ..HostFeatures::default()
                },
                HostMode::ControlsOnly(Ok(k)),
            )
        };
        let off = (HostFeatures::default(), HostMode::Off);
        let revoked = kept(|k| k.revoked = 1);

        // Removed, nothing owed: off, the revoke counted apart.
        let part = service_part_of("acct-c", &genesis, 1, true, false);
        insert("service:svc-removed", &part);
        assert_eq!(startup(profile), off);
        let pinned = Pinned::read(&pairing, &journal).unwrap();
        assert!(pinned.removed("service:svc-removed"));
        assert!(!pinned.removed("service:svc-expired"), "an expired grant");
        assert_eq!(
            Store::kept_at_start(&state, Some(&pinned)).unwrap(),
            Some(kept(|k| k.removed = 1))
        );
        // An acknowledgment still owed for its records keeps the mode,
        // counted apart (review M7). A row that doesn't read is owed.
        let owing = kept(|k| k.owing = 1);
        exec(
            "INSERT INTO control_acks(origin, feed_id, key, principal, digest, effects, resend_until_ms)
            VALUES('https://s', 'f', 'k', 'service:svc-removed', 'd', '[]', 0)",
        );
        let (_, mode) = startup(profile);
        assert_eq!(mode, controls_only(owing.clone()).1);
        assert_eq!(
            mode.log_line(),
            "delegated host work: controls only (not opted in; kept from an earlier opt-in: control-feed enforcement for 1 revoked/held service (1 removed, acknowledgments still owed), 0 delegated tasks finishing)"
        );
        exec("DELETE FROM control_acks");
        assert_eq!(startup(profile), off);
        // Through the book (the coordinator's ruling on brief C; Atem's own
        // condition): a result that goes once is owed until spent; one kept
        // only to go once per connection (a native's revoke) is delivered
        // once a connection it went on ended with no refusal; sent on a
        // refused connection, or when the run stopped before its connection
        // ended, it is owed. The rows stay.
        {
            use super::super::delegated::acks::{AckBook, Acked, Claim, Resend, Subject};
            use super::super::delegated::station::{LinkKind, StationLink};
            use atem_client::control::{ApplicationResult, EffectKind, EffectResult};
            let link = |n: u64| StationLink {
                link_gen: n,
                socket: n,
                kind: LinkKind::Relay,
                origin: Some("https://s".into()),
            };
            let claim = Claim {
                account_id: "acct-c".into(),
                genesis_hash: log.genesis_hash(),
                host_id: "host-c".into(),
                host_trust_gen: 1,
            };
            let mut book = AckBook::load(&store.db).unwrap();
            let commit = |book: &mut AckBook, n: u8, resend: Resend| {
                let tx = store.db.unchecked_transaction().unwrap();
                book.on_committed(
                    &tx,
                    &[Acked {
                        origin: "https://s".into(),
                        feed_id: "f".into(),
                        principal: "service:svc-removed".into(),
                        subject: Subject::Record {
                            record_id: format!("0b9a8c7d-6e5f-4a3b-9c2d-{n:012x}"),
                            digest: atem_client::encoding::Hash32([n; 32]),
                        },
                        effects: vec![EffectResult {
                            effect: EffectKind::Revocation,
                            result: ApplicationResult::Applied,
                            why: None,
                        }],
                        resend,
                        collision: false,
                        superseded: None,
                    }],
                )
                .unwrap();
                tx.commit().unwrap();
            };
            let send = |book: &mut AckBook, n: u64| {
                let due = book.due(&link(n), Some(("f", 1)), &claim, Some(1_000), true);
                let tx = store.db.unchecked_transaction().unwrap();
                book.sent(&tx, &link(n), Some(1_000), &due).unwrap();
                tx.commit().unwrap();
            };
            let rows = || -> i64 {
                store
                    .db
                    .query_row("SELECT count(*) FROM control_acks", [], |r| r.get(0))
                    .unwrap()
            };
            // One that goes once: owed while the book holds it.
            commit(&mut book, 9, Resend::Once);
            assert_eq!(
                startup(profile).1,
                controls_only(owing.clone()).1,
                "not sent"
            );
            send(&mut book, 1);
            assert_eq!(
                startup(profile).1,
                controls_only(owing.clone()).1,
                "not spent"
            );
            send(&mut book, 2);
            assert_eq!(rows(), 0, "spent: the book dropped it");
            assert_eq!(startup(profile), off);
            // One kept only to go once per connection.
            commit(&mut book, 10, Resend::PerConnection);
            assert_eq!(
                startup(profile).1,
                controls_only(owing.clone()).1,
                "never sent"
            );
            send(&mut book, 3);
            assert_eq!(
                startup(profile).1,
                controls_only(owing.clone()).1,
                "its connection still up: a run that stops now leaves it owed"
            );
            send(&mut book, 4);
            assert_eq!(startup(profile), off, "connection 3 ended with no refusal");
            // Another, its connection refused.
            commit(&mut book, 11, Resend::PerConnection);
            send(&mut book, 5);
            book.on_refused();
            send(&mut book, 6);
            assert_eq!(
                startup(profile).1,
                controls_only(owing.clone()).1,
                "refused on 5, 6 still up"
            );
            send(&mut book, 7);
            assert_eq!(startup(profile), off, "6 ended with no refusal");
            assert_eq!(rows(), 2, "the rows stay");
            exec("DELETE FROM control_acks");
        }
        // Held, then revoked, then removed (review M6): the revoke's removal
        // ends its hold too (nothing lifts a hold after a revoke).
        insert(
            "service:svc-removed",
            &service_part_of("acct-c", &genesis, 1, true, true),
        );
        assert_eq!(
            Store::kept_at_start(&state, Pinned::read(&pairing, &journal).as_ref()).unwrap(),
            Some(kept(|k| k.removed = 1))
        );
        assert_eq!(startup(profile), off);
        insert("service:svc-removed", &part);
        // A freeze, a fault (or its mirror), an intent or a carriage record
        // beside the list: no removal is taken (review M8 b).
        for path in [
            pairing.freeze.clone(),
            pairing.fault.clone(),
            pairing.intent.clone(),
            pairing.carriage.clone(),
            journal.join("membership_fault"),
        ] {
            crate::paths::write_test_file(&path, b"{}");
            assert_eq!(
                startup(profile),
                controls_only(revoked.clone()),
                "{}",
                path.display()
            );
            std::fs::remove_file(&path).unwrap();
            assert_eq!(startup(profile), off, "{}", path.display());
        }
        // Fences not durable (the applied head gone), or a pin that doesn't
        // read: no removal is taken.
        let applied = journal.join("membership_applied");
        let applied_bytes = std::fs::read(&applied).unwrap();
        std::fs::remove_file(&applied).unwrap();
        assert_eq!(startup(profile), controls_only(revoked.clone()));
        crate::paths::write_test_file(&applied, &applied_bytes);
        assert_eq!(startup(profile), off);
        let list_bytes = std::fs::read(&pairing.membership).unwrap();
        crate::paths::write_test_file(&pairing.membership, b"{damaged");
        assert_eq!(startup(profile), controls_only(revoked.clone()));
        crate::paths::write_test_file(&pairing.membership, &list_bytes);
        assert_eq!(startup(profile), off);
        // A part of another genesis: damage, never a removal.
        insert(
            "service:svc-removed",
            &service_part_of("acct-c", &"33".repeat(32), 1, true, false),
        );
        assert_eq!(startup(profile), controls_only(kept(|k| k.damaged = true)));
        insert("service:svc-removed", &part);
        // Revoked, its grant expired, never removed: it counts.
        insert(
            "service:svc-expired",
            &service_part_of("acct-c", &genesis, 2, true, false),
        );
        let (_, mode) = startup(profile);
        assert_eq!(
            mode,
            controls_only(kept(|k| {
                k.revoked = 1;
                k.removed = 1;
            }))
            .1
        );
        assert_eq!(
            mode.log_line(),
            "delegated host work: controls only (not opted in; kept from an earlier opt-in: control-feed enforcement for 1 revoked/held service (1 more revoked, removed from the device list, no longer keeps it), 0 delegated tasks finishing)"
        );
        exec("DELETE FROM control_principals WHERE principal = 'service:svc-expired'");
        // Held and removed: a hold keeps counting.
        insert(
            "service:svc-held",
            &service_part_of("acct-c", &genesis, 3, false, true),
        );
        assert_eq!(
            startup(profile).1,
            controls_only(kept(|k| {
                k.held = 1;
                k.removed = 1;
            }))
            .1
        );
        // Nothing was deleted or rewritten.
        let stored: String = store
            .db
            .query_row(
                "SELECT part FROM control_principals WHERE principal = 'service:svc-removed'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored, part);
    }

    /// #227 review I1: at a start, a store with a hot rollback journal (a
    /// run killed mid-write) is rolled back and read, never taken as a
    /// store that can't be read: a profile that never opted in and keeps no
    /// control state turns nothing of delegated work on, and gets no
    /// control table. (A read-only open, as before, couldn't read it.)
    #[test]
    fn a_hot_journal_at_the_start_is_rolled_back_and_turns_nothing_on() {
        let dir = tempfile::tempdir().unwrap();
        let state = crate::runtime::state_dir(dir.path());
        hot_journal_store(&state);
        let journal = state.join("host-work.sqlite-journal");
        assert!(journal.exists());
        // Resolved first, as the start read does: on macOS the temporary
        // directory traverses the `/var` alias, which `NOFOLLOW` refuses.
        let read_only = Connection::open_with_flags(
            state.canonicalize().unwrap().join(STORE_FILE),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        assert!(
            super::super::delegated::feeds::FeedStore::kept_in_db(&read_only).is_err(),
            "a read-only open can't read a store with a hot journal"
        );
        drop(read_only);
        let (features, mode) = startup(dir.path());
        assert_eq!((features, &mode), (HostFeatures::default(), &HostMode::Off));
        assert_eq!(
            mode.log_line(),
            "delegated host work: off (not opted in; nothing kept from an earlier opt-in)"
        );
        assert!(!journal.exists(), "rolled back");
        let db = Connection::open(state.join(STORE_FILE)).unwrap();
        let (filler, control): (i64, i64) = db
            .query_row(
                "SELECT (SELECT count(*) FROM filler),
                    (SELECT count(*) FROM sqlite_master WHERE name LIKE 'control%')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((filler, control), (0, 0));
    }

    /// #227 review I1: a store that exists and can't be read at the start
    /// (not a database, or not private) turns on only the control feeds
    /// (fail closed for services: a revoked service is never revived by
    /// damage), never `host.delegated`, and the store is left as it was. No store, or a store with no control state, turns nothing
    /// on. An opt-in turns everything on whatever the store.
    #[test]
    fn a_store_that_cant_be_read_at_the_start_refuses_services_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let state = crate::runtime::state_dir(dir.path());
        assert_eq!(startup(dir.path()).0, HostFeatures::default());
        super::super::worker::private_dir(&state).unwrap();
        assert_eq!(startup(dir.path()).0, HostFeatures::default());
        let file = state.join(STORE_FILE);
        let garbage = vec![0xA5u8; 8192];
        std::fs::write(&file, &garbage).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let controls = HostFeatures {
            controls: true,
            ..HostFeatures::default()
        };
        let (features, mode) = startup(dir.path());
        assert_eq!(features, controls);
        assert!(matches!(mode, HostMode::ControlsOnly(Err(_))), "{mode:?}");
        let why = mode.log_line();
        assert!(
            why.starts_with(
                "delegated host work: controls only (not opted in; the host-work store can't be read at the start ("
            ),
            "{why}"
        );
        assert!(
            why.ends_with(
                "): for this run the Station link (its messages and device-list fetch), the relay link's route proof and the delegated clock run; services are refused (busy) while the runtime's own open can't read the store, and follow what it finds once it can; nothing delegated is admitted or advertised)"
            ),
            "{why}"
        );
        assert_eq!(std::fs::read(&file).unwrap(), garbage, "left as it was");
        // A store that isn't private can't be read either.
        std::fs::remove_file(&file).unwrap();
        drop(Store::open(&state).unwrap());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(startup(dir.path()).0, controls);
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(startup(dir.path()).0, HostFeatures::default());
        // An opt-in, whatever the store.
        write_config(dir.path(), SENDERS_ON);
        let (features, mode) = startup(dir.path());
        assert!(features.delegated && features.senders && features.controls);
        assert_eq!(
            mode.log_line(),
            "delegated host work: on (opted in: runtime.toml [host_senders] enabled = true)"
        );
        assert_eq!(mode.senders_line(true, &file), "enabled");
    }

    /// A symlink in place of `<config>/runtime` is refused, as
    /// `worker::private_dir` refuses it (the runtime's own open fails
    /// there): a store that can't be read. One through a symlinked profile
    /// directory above it is read.
    #[test]
    fn the_start_read_refuses_a_symlinked_state_directory() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        drop(Store::open(&elsewhere).unwrap());
        let profile = dir.path().join("profile");
        std::fs::create_dir(&profile).unwrap();
        std::os::unix::fs::symlink(&elsewhere, crate::runtime::state_dir(&profile)).unwrap();
        assert!(Store::kept_at_start(&crate::runtime::state_dir(&profile), None).is_err());
        let real = dir.path().join("real");
        drop(Store::open(&crate::runtime::state_dir(&real)).unwrap());
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        assert_eq!(
            Store::kept_at_start(&crate::runtime::state_dir(&alias), None).unwrap(),
            Some(Kept::default())
        );
    }

    /// The dev-host artifact's two profiles (`scripts/dev-host/profiles`,
    /// packaged by `scripts/package-dev-host.sh`), installed under a ROOT as
    /// `env.sh setup` installs them: their routes consent to the signed
    /// project and reach their profile's sessions in `$ROOT/work/<name>`,
    /// the file loads with its root checked on disk, and each profile's
    /// environment passes the check `atem runtime check` runs (its env
    /// file).
    #[test]
    fn dev_host_profiles_load_with_host_senders() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let profiles = [
            (
                "p2-genie",
                include_str!("../../scripts/dev-host/profiles/p2-genie/runtime.toml"),
                include_str!("../../scripts/dev-host/profiles/p2-genie/p2-genie.env"),
            ),
            (
                "p2-truck",
                include_str!("../../scripts/dev-host/profiles/p2-truck/runtime.toml"),
                include_str!("../../scripts/dev-host/profiles/p2-truck/p2-truck.env"),
            ),
        ];
        for (name, runtime_toml, env) in profiles {
            let installed = |text: &str| text.replace("@ROOT@", root.to_str().unwrap());
            std::fs::create_dir_all(root.join("work").join(name)).unwrap();
            let env_file = root.join(format!("{name}.env"));
            std::fs::write(&env_file, installed(env)).unwrap();
            std::fs::set_permissions(&env_file, std::fs::Permissions::from_mode(0o600)).unwrap();
            let mut config: Config = toml::from_str(&installed(runtime_toml)).unwrap();
            config.inherit(Some("member:owner".into()));
            config.validate().unwrap();
            assert!(config.enabled);
            let roots = config.roots().unwrap();
            assert_eq!(roots.configured(), [root.join("work").to_str().unwrap()]);
            let profile = config.profile(name).unwrap();
            assert_eq!(profile.provider, "claude");
            assert_eq!(profile.principals, ["member:owner"]);
            let launch_env = profile.env().unwrap();
            let fake_dir = root.join("fake").join(name);
            assert!(launch_env.0.contains(&(
                "FAKE_DIR".to_string(),
                fake_dir.to_str().unwrap().to_string()
            )));
            let route = config.route(name).unwrap();
            assert_eq!(route.profile_id, name);
            // The workspace `env.sh agent launch` runs it in, and no other.
            assert!(route.covers_path(name) && !route.covers_path("elsewhere"));
            if name == "p2-genie" {
                assert_eq!(route.principals, ["project:atem-p2-dev"]);
                assert!(!config.collab.send && !route.results);
            } else {
                assert_eq!(route.principals, ["local", "project:atem-p2-dev"]);
                assert!(config.collab.send && route.results);
            }
        }
    }

    /// `atem runtime check` (design II.2.3): a route's principals (who may
    /// send: consent) and its labels (how agents address it) on lines of
    /// their own, as before; a host-sender principal says what it accepts,
    /// and a route that has one says that a `project:` label addresses
    /// agents while a `project:` principal grants consent. Without one the
    /// lines are main's. The workspaces it reaches on a line of their own:
    /// any, or those under its `paths`.
    #[test]
    fn check_prints_route_labels_and_principals_apart() {
        let plain = |list: &[String]| list.join(", ");
        let mut config = route_principals(r#"["local", "project:astation", "host:host-b"]"#);
        config.routes[0].labels = vec!["project:astation".into(), "tag:auth".into()];
        assert_eq!(
            route_lines(&config.routes[0], &plain),
            [
                "  backend -> backend-codex; may send: local, project:astation (the hosts of \
                 that signed project), host:host-b (that host)",
                "    workspaces: any",
                "    labels: project:astation, tag:auth; launch: off; results: false; \
                 auto_report: status",
                "    a `project:` label addresses agents; a `project:` principal grants consent \
                 to the hosts of that signed project (both may name the same project)",
            ]
        );
        let mut config = route_principals(r#"["local"]"#);
        config.routes[0].paths = vec!["proj-a".into(), "team/b".into()];
        assert_eq!(
            route_lines(&config.routes[0], &plain),
            [
                "  backend -> backend-codex; may send: local",
                "    workspaces: under proj-a, team/b",
                "    labels: ; launch: off; results: false; auto_report: status",
            ]
        );
    }

    /// `atem runtime check` prints a profile's sign-in modes (the first the
    /// default; `none` without `auth`) and its models on a line of its own.
    #[test]
    fn check_prints_profile_modes_and_models() {
        let plain = |list: &[String]| list.join(", ");
        let mut config: Config = toml::from_str(PROFILE).unwrap();
        config.inherit(Some("member:owner".into()));
        let profile = &mut config.profiles[0];
        assert_eq!(
            profile_lines(profile, &plain),
            [
                "  backend-codex: codex (revision 1); may launch: member:owner",
                "    sign-in: none",
            ]
        );
        profile.auth = Some(vec!["oauth".into(), "env".into()]);
        profile.model = Some("sonnet".into());
        profile.models = Some(vec!["sonnet".into(), "opus".into()]);
        assert_eq!(
            profile_lines(profile, &plain)[1],
            "    sign-in: oauth, env; model: sonnet of sonnet, opus"
        );
        profile.models = None;
        assert_eq!(
            profile_lines(profile, &plain)[1],
            "    sign-in: oauth, env; model: sonnet"
        );
        profile.auth = Some(vec!["env".into()]);
        profile.model = None;
        profile.models = Some(vec!["o3".into(), "o4-mini".into()]);
        assert_eq!(
            profile_lines(profile, &plain)[1],
            "    sign-in: env; models: o3, o4-mini (no default)"
        );
    }

    #[test]
    fn result_timeout_parses() {
        for (value, expected) in [("30m", 1_800_000), ("90s", 90_000), ("2h", 7_200_000)] {
            let mut config: Config =
                toml::from_str(&format!("{PROFILE}\n[collab]\nresult_timeout = {value:?}"))
                    .unwrap();
            config.inherit(Some("member:owner".into()));
            config.validate().unwrap();
            assert_eq!(config.collab.result_timeout_ms(), expected);
        }
        for value in ["0s", "25h", "999999999999999999999999h", "1", "-1s"] {
            assert!(
                collaboration_error(&format!("\n[collab]\nresult_timeout = {value:?}"))
                    .starts_with("[collab]: result_timeout")
            );
        }
        for key in ["per_hour", "per_workflow"] {
            assert!(
                collaboration_error(&format!("\n[collab]\n{key} = 0")).starts_with("[collab]:")
            );
        }
    }

    /// `atem runtime check` lists the device list's members and services
    /// with their principal IDs and whether each may launch: natives with
    /// `control`; services with `launch` and an unexpired grant (a signed
    /// scope never pairs `launch` with a session restriction).
    #[test]
    fn check_lists_who_may_launch() {
        use crate::session_protocol::membership::r9log::{MAC, TestLog, secret};
        use crate::session_protocol::membership::{HostPin, MembershipHost, passive_principals};
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::paths::ProfilePaths::in_dir(dir.path());
        assert_eq!(passive_principals(&paths.pairing), None);
        let mut log = TestLog::genesis("acct-w", &secret("w astation"));
        log.add_host("host-w", 1, &secret("w host"));
        log.add_native("dev-view", &["view"]);
        let later = crate::session_protocol::membership::r9log::host_now().wall_ms + 3_600_000;
        log.add_service("svc-launch", &["host-w"], None, &["launch", "view"], later);
        log.add_service("svc-prompt", &["host-w"], None, &["prompt", "view"], later);
        let journal = crate::runtime::state_dir(dir.path()).join("journal");
        crate::session_protocol::membership::store::private_dir(&journal).unwrap();
        let pin = HostPin {
            host_id: "host-w".into(),
            host_trust_gen: 1,
        };
        MembershipHost::pin(&paths.pairing, &journal, &pin, &log.log, &secret("w host")).unwrap();
        let mut got = passive_principals(&paths.pairing).unwrap();
        got.sort();
        let may: Vec<(String, bool)> = got.iter().map(|(p, _, m)| (p.clone(), *m)).collect();
        assert_eq!(
            may,
            vec![
                (format!("member:{MAC}"), true),
                ("member:dev-view".to_string(), false),
                ("service:svc-launch".to_string(), true),
                ("service:svc-prompt".to_string(), false),
            ]
        );
        assert!(
            got[0].1.starts_with("device (") && got[0].1.contains("control"),
            "{got:?}"
        );
    }
}
