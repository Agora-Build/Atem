//! Agent workspaces on the wire (designs/agent-workspaces.md §4, feature
//! `host.workspaces`): where a launched agent works, kept apart from the
//! profile (how it is launched) and the route (who may give it work).
//!
//! - a workspace a request names ([`WorkspaceSpec`]): a recorded one by its
//!   id, an existing directory as `{root, path}` (the root exactly as the
//!   host's `runtime.toml` configures it, the path relative to it), or one
//!   to create (`{create: {…}}`: an empty directory, or a fresh worktree of
//!   an allowed repo at a branch or tag);
//! - what `workspace_list` and `workspace_browse` answer ([`WorkspaceInfo`],
//!   [`RepoBound`], [`BrowseEntry`]);
//! - the strict validators every reader and builder shares.
//!
//! The requests and results themselves are host work's
//! ([`super::host_work::Request`], [`super::host_work::ResultBody`]). The
//! host still checks every path against its roots (an existing directory
//! owned by this user, under that root, with no symlinked component) and
//! every repo and ref against its `[[repos]]`: a valid request says nothing
//! of what the host allows.
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::wire::is_session_id;
use crate::canonical::MAX_SAFE_INTEGER;

/// `workspace_list`, `workspace_browse`, `workspace_delete` and
/// `host_launch`'s required `workspace` (designs/agent-workspaces.md §4). A
/// host lists it whenever hosting is on; a client asks only when it is
/// listed.
pub const WORKSPACES_FEATURE: &str = "host.workspaces";
/// The most subdirectories one `browse` result lists.
pub const MAX_BROWSE: usize = 256;
/// The most workspaces one `workspaces` result lists.
pub const MAX_LIST: usize = 256;
/// The longest root, and the longest path relative to one, in bytes.
pub const MAX_ROOT_PATH_BYTES: usize = 1024;
/// The most roots a `workspaces` result names (**Atem's reading**: a bound
/// for the reader; `runtime.toml` keeps within it).
pub const MAX_ROOTS: usize = 64;
/// The most repos a `workspaces` result names (**Atem's reading**, as
/// [`MAX_ROOTS`]).
pub const MAX_REPOS: usize = 64;
/// The most ref patterns of one repo (**Atem's reading**, as [`MAX_ROOTS`]).
pub const MAX_REF_PATTERNS: usize = 64;
/// The most live sessions one workspace lists (**Atem's reading**: a bound
/// for the reader; a host runs at most 16 live sessions).
pub const MAX_SESSIONS: usize = 64;
/// The longest ref name, in bytes.
pub const MAX_REF_BYTES: usize = 255;
/// The longest `create.name`, in bytes.
pub const MAX_NAME_BYTES: usize = 64;
/// The longest subdirectory name a `browse` result lists, in bytes (a
/// file name's bound on the host's filesystems).
pub const MAX_ENTRY_NAME_BYTES: usize = 255;
/// The longest `reason` of a workspace, in bytes.
pub const MAX_REASON_BYTES: usize = 1024;

/// An existing directory under one of the host's roots: `root` exactly as
/// configured, `path` relative to it ([`request_path_ok`] in a request).
/// `""` names the root itself, which a request takes only in
/// `workspace_browse`: a root is never a workspace (**Atem's reading**), so
/// neither a launch nor a recorded workspace (`WorkspaceInfo.path`) names
/// it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootPath {
    pub root: String,
    pub path: String,
}

/// A branch or a tag, by name: `{"branch": "main"}` or `{"tag": "v1.0"}`.
/// Never a commit (to pin one, name a tag).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum RefName {
    Branch(String),
    Tag(String),
}

impl RefName {
    /// The branch's or tag's name.
    pub fn name(&self) -> &str {
        match self {
            Self::Branch(name) | Self::Tag(name) => name,
        }
    }

    pub fn valid(&self) -> bool {
        ref_name_ok(self.name())
    }
}

/// A workspace for `host_launch` to create (`{"create": {…}}`): where
/// (`root` and `path`, a new directory whose parent exists; else the host's
/// default spot, named `name` if given) and what (with `repo` and `ref`, a
/// fresh worktree of that repo, detached at the ref or on a new `branch`;
/// without them, an empty directory).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSpec {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub root: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub path: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub name: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub repo: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present",
        rename = "ref"
    )]
    pub git_ref: Option<RefName>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub branch: Option<String>,
}

/// `host_launch`'s required `workspace`, in one of three forms (exactly
/// their keys, nothing beside them): `{"id": "ws-…"}`, a recorded
/// workspace; `{"root": …, "path": …}`, an existing directory;
/// `{"create": {…}}`, one to create ([`CreateSpec`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum WorkspaceSpec {
    Id { id: String },
    Path(RootPath),
    Create { create: CreateSpec },
}

/// Read by its keys, never by trying each form in turn: a form's keys and
/// nothing else, so `{"id", "root"}` or an unknown key is no workspace.
impl<'de> Deserialize<'de> for WorkspaceSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let value = Value::deserialize(deserializer)?;
        let Some(object) = value.as_object() else {
            return Err(D::Error::custom("a workspace is an object"));
        };
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        match keys.as_slice() {
            ["id"] => Ok(Self::Id {
                id: String::deserialize(&object["id"]).map_err(D::Error::custom)?,
            }),
            ["path", "root"] => Ok(Self::Path(
                RootPath::deserialize(&value).map_err(D::Error::custom)?,
            )),
            ["create"] => Ok(Self::Create {
                create: CreateSpec::deserialize(&object["create"]).map_err(D::Error::custom)?,
            }),
            _ => Err(D::Error::custom(
                "a workspace is {id}, {root, path} or {create}",
            )),
        }
    }
}

/// An optional field that is omitted when absent: `null` is no value
/// (strict I-JSON, "absent fields are omitted").
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// A workspace id: `ws-` and exactly 12 characters of `[a-z2-7]`, the
/// session ids' alphabet.
pub fn is_workspace_id(s: &str) -> bool {
    s.strip_prefix("ws-").is_some_and(|rest| {
        rest.len() == 12
            && rest
                .bytes()
                .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
    })
}

/// A root as the host's `runtime.toml` configures it (`~/Dev`,
/// `/srv/work`): 1 to [`MAX_ROOT_PATH_BYTES`] bytes, no control character.
/// Which roots exist is the host's (`workspace_list` names them).
pub fn root_ok(root: &str) -> bool {
    (1..=MAX_ROOT_PATH_BYTES).contains(&root.len()) && !root.chars().any(char::is_control)
}

/// A path relative to a root, in its one canonical form: at most
/// [`MAX_ROOT_PATH_BYTES`] bytes, components separated by `/`, none empty
/// (no leading or trailing `/`, no `//`), none `.` or `..` (one directory
/// has one name), and no control character (C0, NUL included, DEL, C1).
/// `""` (the root itself) only with `allow_empty`. A recorded workspace's
/// path ([`WorkspaceInfo`]) is read so; a request's is also
/// [`request_path_ok`].
pub fn rel_path_ok(path: &str, allow_empty: bool) -> bool {
    if path.is_empty() {
        return allow_empty;
    }
    path.len() <= MAX_ROOT_PATH_BYTES
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

/// A path a request names (`host_launch`'s `{root, path}` and `create`,
/// `workspace_browse`, and the `browse` result that echoes it): a
/// [`rel_path_ok`] path with no hidden component (none beginning with `.`),
/// as a `browse` result never lists a hidden directory and `create.name`
/// never makes one (**Atem's reading**). A workspace the owner's own agent
/// ran in a hidden directory is still read in `workspace_list`, and named
/// by its id.
pub fn request_path_ok(path: &str, allow_empty: bool) -> bool {
    rel_path_ok(path, allow_empty) && path.split('/').all(|c| !c.starts_with('.'))
}

/// A branch or tag name as `git check-ref-format --allow-onelevel` takes
/// it, and no leading `-`: 1 to [`MAX_REF_BYTES`] bytes; no `..`, `@{`,
/// ASCII control character, space, `~`, `^`, `:`, `?`, `*`, `[` or `\`;
/// not `@`, not ending in `.`; components separated by `/`, none empty,
/// none beginning with `.` or ending in `.lock`.
pub fn ref_name_ok(name: &str) -> bool {
    (1..=MAX_REF_BYTES).contains(&name.len())
        && !name.starts_with('-')
        && name != "@"
        && !name.contains("..")
        && !name.contains("@{")
        && !name.ends_with('.')
        && !name
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b" ~^:?*[\\".contains(&b))
        && name
            .split('/')
            .all(|c| !c.is_empty() && !c.starts_with('.') && !c.ends_with(".lock"))
}

/// A repo's ref pattern (`[[repos]].refs`): `*` (every name), an exact
/// name ([`ref_name_ok`]), or `<prefix>/*` (any name under the prefix, at
/// any depth; the prefix a valid name).
pub fn ref_pattern_ok(pattern: &str) -> bool {
    pattern == "*"
        || match pattern.strip_suffix("/*") {
            Some(prefix) => ref_name_ok(prefix),
            None => ref_name_ok(pattern),
        }
}

/// A repo as `runtime.toml`'s `[[repos]].repo` and `create.repo` name it: the
/// repo key of its `origin` (`github.com/agora-build/atem`), by the one rule
/// for a repo key
/// ([`crate::repo::is_repo_key`]: exactly what
/// [`crate::repo::repo_key_of_remote`] makes of some remote), of at most
/// [`MAX_ROOT_PATH_BYTES`] bytes, this wire's own bound.
pub fn is_repo_key(repo: &str) -> bool {
    repo.len() <= MAX_ROOT_PATH_BYTES && crate::repo::is_repo_key(repo)
}

/// A repo's name as the host reports it (a remote's label, or
/// `local:<folder name>`), and as a filter names one: 1 to [`MAX_ROOT_PATH_BYTES`] bytes, no control
/// character.
pub fn is_workspace_repo(repo: &str) -> bool {
    (1..=MAX_ROOT_PATH_BYTES).contains(&repo.len()) && !repo.chars().any(char::is_control)
}

/// `create.name`: 1 to [`MAX_NAME_BYTES`] bytes of `[A-Za-z0-9._-]`, not
/// beginning with `.` (so never `.` or `..`, nor a hidden directory).
pub fn create_name_ok(name: &str) -> bool {
    (1..=MAX_NAME_BYTES).contains(&name.len())
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// A [`CreateSpec`] as a reader takes it: `root` and `path` together (a
/// valid root, a non-empty [`request_path_ok`] path) or neither; `name`
/// ([`create_name_ok`]) only without them, since it names the directory
/// only at the host's default spot (**Atem's reading**, as `branch` only
/// with a repo); `repo` and `ref` together (a valid repo and ref) or
/// neither; `branch` (a valid name) only with a repo.
pub fn create_valid(c: &CreateSpec) -> bool {
    let place = match (&c.root, &c.path) {
        (None, None) => c.name.as_deref().is_none_or(create_name_ok),
        (Some(root), Some(path)) => {
            c.name.is_none() && root_ok(root) && request_path_ok(path, false)
        }
        _ => false,
    };
    let source = match (&c.repo, &c.git_ref) {
        (None, None) => c.branch.is_none(),
        (Some(repo), Some(git_ref)) => {
            is_repo_key(repo) && git_ref.valid() && c.branch.as_deref().is_none_or(ref_name_ok)
        }
        _ => false,
    };
    place && source
}

/// A [`WorkspaceSpec`] as a reader takes it: an id of its form; a root and
/// a non-empty [`request_path_ok`] path (a launch names a directory under a
/// root, not the root itself); or a valid [`CreateSpec`].
pub fn spec_valid(w: &WorkspaceSpec) -> bool {
    match w {
        WorkspaceSpec::Id { id } => is_workspace_id(id),
        WorkspaceSpec::Path(RootPath { root, path }) => {
            root_ok(root) && request_path_ok(path, false)
        }
        WorkspaceSpec::Create { create } => create_valid(create),
    }
}

/// How a workspace came to be: the owner's `existing` directory, or one
/// Atem `created`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceKind {
    Existing,
    Created,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceState {
    Preparing,
    Ready,
    Failed,
    Deleted,
}

/// A workspace the host knows, as `workspace_list` lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceInfo {
    pub id: String,
    pub root: String,
    /// Relative to `root`, never `""`: a root is never a workspace.
    pub path: String,
    pub kind: WorkspaceKind,
    /// Its repo's name: its remote's label, as Git spells it
    /// (`github.com/Agora-Build/Atem`), else `local:<folder name>`. What is
    /// compared is its key ([`crate::repo::key_of_repo_name`]).
    pub repo: String,
    pub state: WorkspaceState,
    /// The ref a created Git workspace started from.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present",
        rename = "ref"
    )]
    pub git_ref: Option<RefName>,
    /// The branch it was created on, if the request named one.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub branch: Option<String>,
    /// Its live sessions' ids, sorted, each once.
    pub sessions: Vec<String>,
    /// When a session last ran in it, Unix ms on the host's wall clock.
    pub last_used: u64,
    /// Uncommitted work (false outside Git).
    pub dirty: bool,
    /// Commits on no remote branch (false outside Git).
    pub unpushed: bool,
    /// Why it failed, or why it isn't safe to remove.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub reason: Option<String>,
}

/// A reason shown to people: 1 to [`MAX_REASON_BYTES`] bytes, something
/// besides White_Space, no control character.
pub fn reason_ok(reason: &str) -> bool {
    (1..=MAX_REASON_BYTES).contains(&reason.len())
        && !reason.trim().is_empty()
        && !reason.chars().any(char::is_control)
}

impl WorkspaceInfo {
    /// Each field of its form: a path under its root, never the root
    /// itself, a ref only on a created workspace and a branch only with a
    /// ref (**Atem's reading**), at most [`MAX_SESSIONS`] sessions sorted
    /// by id and each once, a safe `last_used`, and a reason whenever it
    /// `failed`.
    pub fn valid(&self) -> bool {
        is_workspace_id(&self.id)
            && root_ok(&self.root)
            && rel_path_ok(&self.path, false)
            && is_workspace_repo(&self.repo)
            && self
                .git_ref
                .as_ref()
                .is_none_or(|r| r.valid() && self.kind == WorkspaceKind::Created)
            && self
                .branch
                .as_deref()
                .is_none_or(|b| ref_name_ok(b) && self.git_ref.is_some())
            && self.sessions.len() <= MAX_SESSIONS
            && self.sessions.iter().all(|s| is_session_id(s))
            && self.sessions.windows(2).all(|pair| pair[0] < pair[1])
            && self.last_used <= MAX_SAFE_INTEGER
            && self.reason.as_deref().is_none_or(reason_ok)
            && (self.state != WorkspaceState::Failed || self.reason.is_some())
    }
}

/// A repo the host may clone, with its ref patterns (`[[repos]]`; never
/// its `url`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoBound {
    /// The repo's label, as Git spells it
    /// ([`crate::repo::is_repo_label`]).
    pub repo: String,
    pub refs: Vec<String>,
}

impl RepoBound {
    /// Its repo key, which it is compared and sorted by.
    pub fn key(&self) -> String {
        self.repo.to_ascii_lowercase()
    }

    /// A repo's label and 1 to [`MAX_REF_PATTERNS`] patterns, each once.
    pub fn valid(&self) -> bool {
        is_repo_key(&self.key())
            && (1..=MAX_REF_PATTERNS).contains(&self.refs.len())
            && self.refs.iter().all(|p| ref_pattern_ok(p))
            && self
                .refs
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == self.refs.len()
    }
}

/// A `workspaces` result as a reader takes it: at most [`MAX_ROOTS`] roots,
/// each once (in the host's order: its first is the default spot); at most
/// [`MAX_REPOS`] repos sorted by their keys (by bytes), each once; at most
/// [`MAX_LIST`] workspaces sorted by `id`, each once; each valid. `more`
/// says the host left workspaces out at the bound: the host lists the
/// [`MAX_LIST`] it used most recently (sorted by `id` in the reply), so
/// `more` comes only with a full list (**Atem's reading**).
pub fn workspaces_valid(
    roots: &[String],
    repos: &[RepoBound],
    workspaces: &[WorkspaceInfo],
    more: bool,
) -> bool {
    roots.len() <= MAX_ROOTS
        && roots.iter().all(|r| root_ok(r))
        && roots
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == roots.len()
        && repos.len() <= MAX_REPOS
        && repos.iter().all(RepoBound::valid)
        && repos.windows(2).all(|pair| pair[0].key() < pair[1].key())
        && workspaces.len() <= MAX_LIST
        && (!more || workspaces.len() == MAX_LIST)
        && workspaces.iter().all(WorkspaceInfo::valid)
        && workspaces.windows(2).all(|pair| pair[0].id < pair[1].id)
}

/// One subdirectory of a `browse` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowseEntry {
    pub name: String,
    /// A Git checkout.
    pub git: bool,
    /// Its repo's name, as [`WorkspaceInfo::repo`], exactly when it is a Git
    /// checkout.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub repo: Option<String>,
    /// The workspace it is, if the host knows it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub workspace_id: Option<String>,
    /// An agent runs there.
    pub in_use: bool,
}

/// A subdirectory's name in a `browse` result: 1 to
/// [`MAX_ENTRY_NAME_BYTES`] bytes, no `/` and no control character (C0, NUL
/// included, DEL, C1), not beginning with `.` (hidden directories are left
/// out, and so are `.` and `..`). One component of a [`request_path_ok`]
/// path: a host leaves out a directory whose name isn't one.
pub fn browse_name_ok(name: &str) -> bool {
    (1..=MAX_ENTRY_NAME_BYTES).contains(&name.len())
        && !name.starts_with('.')
        && !name.contains('/')
        && !name.chars().any(char::is_control)
}

impl BrowseEntry {
    /// Its name ([`browse_name_ok`]), a repo's name exactly when it is a
    /// Git checkout, and a workspace id of its form.
    pub fn valid(&self) -> bool {
        browse_name_ok(&self.name)
            && self.repo.is_some() == self.git
            && self.repo.as_deref().is_none_or(is_workspace_repo)
            && self.workspace_id.as_deref().is_none_or(is_workspace_id)
    }
}

/// A `browse` result's entries as a reader takes them: at most
/// [`MAX_BROWSE`], sorted by name (by bytes), each once, each valid. `more`
/// says the host left subdirectories out at the bound: the host lists the
/// first [`MAX_BROWSE`] by name, so `more` comes only with a full list
/// (**Atem's reading**).
pub fn browse_valid(entries: &[BrowseEntry], more: bool) -> bool {
    entries.len() <= MAX_BROWSE
        && (!more || entries.len() == MAX_BROWSE)
        && entries.iter().all(BrowseEntry::valid)
        && entries.windows(2).all(|pair| pair[0].name < pair[1].name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const WS: &str = "ws-abcdefgh2345";

    #[test]
    fn rel_path_ok_takes_relative_paths_only() {
        for path in [
            "a",
            "a/b",
            "a.b/c-d",
            "a..b",
            ".hidden/x",
            "\u{fc}ber/projekt",
        ] {
            assert!(rel_path_ok(path, false), "{path}");
            assert!(rel_path_ok(path, true), "{path}");
        }
        assert!(rel_path_ok("", true));
        assert!(!rel_path_ok("", false));
        for path in [
            "../a",
            "a/../b",
            "..",
            "a/..",
            "/a",
            "a//b",
            "a/",
            "a\0b",
            "/",
            // One directory, one name: no `.` component.
            ".",
            "./a",
            "a/./b",
            "a/.",
            // No control character: C0, DEL, C1.
            "a\nb",
            "a\tb",
            "a\x1b[2Jb",
            "a\x7fb",
            "a\u{85}b",
            "a\u{9b}b",
        ] {
            assert!(!rel_path_ok(path, true), "{path:?}");
        }
        assert!(rel_path_ok(&"a".repeat(MAX_ROOT_PATH_BYTES), false));
        assert!(!rel_path_ok(&"a".repeat(MAX_ROOT_PATH_BYTES + 1), true));
    }

    /// A request's path also has no hidden component; a recorded
    /// workspace's may.
    #[test]
    fn request_paths_have_no_hidden_component() {
        for path in ["a", "a/b", "a..b/c.d", "a.b."] {
            assert!(request_path_ok(path, false), "{path}");
        }
        assert!(request_path_ok("", true));
        assert!(!request_path_ok("", false));
        for path in [
            ".ssh",
            ".config/atem",
            "a/.git",
            "a/b/.hidden",
            ".",
            "./a",
            "a/.",
            "..",
        ] {
            assert!(!request_path_ok(path, true), "{path:?}");
        }
        for path in [".ssh", ".config/atem", "a/.git"] {
            assert!(rel_path_ok(path, false), "{path}");
        }
        for path in ["a\nb", "a/../b", "a//b"] {
            assert!(!request_path_ok(path, true), "{path:?}");
        }
    }

    #[test]
    fn ref_name_ok_is_check_ref_format_without_a_leading_dash() {
        for name in [
            "main",
            "release/1.2",
            "v2/x",
            "feature/a-b_c",
            "v1.0",
            "a@b",
        ] {
            assert!(ref_name_ok(name), "{name}");
        }
        for name in [
            "-x",
            "a..b",
            "a b",
            "a~1",
            "a^",
            "a:b",
            "a?",
            "a*",
            "a[b",
            "a\\b",
            "a/",
            "a.lock",
            "a@{b",
            "",
            "/a",
            "a//b",
            ".a",
            "a/.b",
            "a.",
            "@",
            "a/b.lock/c",
            "a\tb",
            "a\x7fb",
        ] {
            assert!(!ref_name_ok(name), "{name:?}");
        }
        assert!(ref_name_ok(&"a".repeat(MAX_REF_BYTES)));
        assert!(!ref_name_ok(&"a".repeat(MAX_REF_BYTES + 1)));
    }

    #[test]
    fn ref_patterns_are_a_name_a_prefix_or_everything() {
        for pattern in ["*", "main", "release/*", "v2/*", "a/b/*"] {
            assert!(ref_pattern_ok(pattern), "{pattern}");
        }
        for pattern in [
            "", "/*", "*/a", "a*", "a/*/*", "re*/x", "-a/*", "a/**", "a..b/*",
        ] {
            assert!(!ref_pattern_ok(pattern), "{pattern:?}");
        }
    }

    #[test]
    fn workspace_ids_are_ws_and_twelve_base32() {
        assert!(is_workspace_id(WS));
        assert!(is_workspace_id("ws-aaaaaaaaaaaa"));
        for id in [
            "ses-abcdefgh2345",
            "ws-ABCDEFGH2345",
            "ws-abcdefgh234",
            "ws-abcdefgh23456",
            "ws-abcdefgh2341",
            "ws-abcdefgh234 ",
            "wsabcdefgh2345",
            "",
        ] {
            assert!(!is_workspace_id(id), "{id:?}");
        }
    }

    #[test]
    fn repo_keys_are_the_one_rules_within_the_wires_bound() {
        let longest = format!("h/{}", "a".repeat(MAX_ROOT_PATH_BYTES - 2));
        for repo in [
            "github.com/agora-build/atem",
            "gitlab.example.org/a/b/c",
            "h/p",
            // What a remote's key may hold, the wire's `repo` may.
            "gitea.example/\u{e9}quipe/d\u{e9}p\u{f4}t",
            "github.com/a~b%c",
            longest.as_str(),
        ] {
            assert!(is_repo_key(repo), "{repo}");
            assert!(crate::repo::is_repo_key(repo), "{repo}");
        }
        for repo in [
            "",
            "github.com/Agora-Build/Atem",
            "github.com",
            "/a",
            "github.com/",
            "github.com/a/",
            "git@github.com/a",
            "github.com:22/a",
            "github.com/a b",
            "local:atem",
            "local:atem/a",
            // What no remote's key holds: one of `@`, `:`, `?` and `#`
            // after the host too, a `.git` ending, an outer `/`, white
            // space or an invisible character.
            "github.com/agora-build/atem@v1",
            "github.com/agora-build/atem:v1",
            "github.com/agora-build/atem?x=1",
            "github.com/agora-build/atem#frag",
            "github.com/agora-build/atem.git",
            "github.com/agora-build/atem.GIT",
            "github.com//agora-build/atem",
            "github.com/a\u{a0}b",
            "github.com/a\u{200b}b",
            "github.com/a\u{7f}b",
        ] {
            assert!(!is_repo_key(repo), "{repo:?}");
            assert!(!crate::repo::is_repo_key(repo), "{repo:?}");
        }
        // The bound is the wire's, not the rule's.
        let over = format!("h/{}", "a".repeat(MAX_ROOT_PATH_BYTES - 1));
        assert_eq!(over.len(), MAX_ROOT_PATH_BYTES + 1);
        assert!(crate::repo::is_repo_key(&over) && !is_repo_key(&over));
    }

    fn create(edit: impl FnOnce(&mut CreateSpec)) -> CreateSpec {
        let mut c = CreateSpec::default();
        edit(&mut c);
        c
    }

    #[test]
    fn create_takes_its_fields_in_their_pairs() {
        let repo = |c: &mut CreateSpec| {
            c.repo = Some("github.com/agora-build/atem".into());
            c.git_ref = Some(RefName::Branch("main".into()));
        };
        for (what, c) in [
            ("{}", create(|_| {})),
            ("{name}", create(|c| c.name = Some("scratch".into()))),
            (
                "{root,path}",
                create(|c| {
                    c.root = Some("~/Dev".into());
                    c.path = Some("new/dir".into());
                }),
            ),
            ("{repo,ref}", create(repo)),
            (
                "{repo,tag}",
                create(|c| {
                    repo(c);
                    c.git_ref = Some(RefName::Tag("v1.0".into()));
                }),
            ),
            (
                "{repo,ref,branch}",
                create(|c| {
                    repo(c);
                    c.branch = Some("fix/login".into());
                }),
            ),
            (
                "{root,path,repo,ref,branch}",
                create(|c| {
                    repo(c);
                    c.root = Some("~/Dev".into());
                    c.path = Some("atem-fix".into());
                    c.branch = Some("fix/login".into());
                }),
            ),
            (
                "{name,repo,ref}",
                create(|c| {
                    repo(c);
                    c.name = Some("atem-fix".into());
                }),
            ),
        ] {
            assert!(create_valid(&c), "{what}");
        }
        for (what, c) in [
            ("{root} alone", create(|c| c.root = Some("~/Dev".into()))),
            ("{path} alone", create(|c| c.path = Some("a".into()))),
            (
                "{repo} alone",
                create(|c| c.repo = Some("github.com/agora-build/atem".into())),
            ),
            (
                "{ref} alone",
                create(|c| c.git_ref = Some(RefName::Branch("main".into()))),
            ),
            (
                "{branch} without a repo",
                create(|c| c.branch = Some("fix".into())),
            ),
            (
                "a bad branch name",
                create(|c| {
                    repo(c);
                    c.branch = Some("-fix".into());
                }),
            ),
            (
                "a bad ref name",
                create(|c| {
                    repo(c);
                    c.git_ref = Some(RefName::Tag("v1..0".into()));
                }),
            ),
            (
                "a bad repo",
                create(|c| {
                    repo(c);
                    c.repo = Some("Github.com/x".into());
                }),
            ),
            (
                "an empty path",
                create(|c| {
                    c.root = Some("~/Dev".into());
                    c.path = Some(String::new());
                }),
            ),
            (
                "a path out of the root",
                create(|c| {
                    c.root = Some("~/Dev".into());
                    c.path = Some("../x".into());
                }),
            ),
            (
                "{name} with {root,path}",
                create(|c| {
                    c.root = Some("~/Dev".into());
                    c.path = Some("scratch".into());
                    c.name = Some("scratch".into());
                }),
            ),
            (
                "{name} with {root,path,repo,ref}",
                create(|c| {
                    repo(c);
                    c.root = Some("~/Dev".into());
                    c.path = Some("atem-fix".into());
                    c.name = Some("atem-fix".into());
                }),
            ),
            (
                "a hidden path",
                create(|c| {
                    c.root = Some("~/Dev".into());
                    c.path = Some("a/.scratch".into());
                }),
            ),
            (
                "a . path",
                create(|c| {
                    c.root = Some("~/Dev".into());
                    c.path = Some(".".into());
                }),
            ),
            ("an empty name", create(|c| c.name = Some(String::new()))),
            ("a name ..", create(|c| c.name = Some("..".into()))),
            ("a hidden name", create(|c| c.name = Some(".x".into()))),
            ("a name with /", create(|c| c.name = Some("a/b".into()))),
            ("a long name", create(|c| c.name = Some("a".repeat(65)))),
        ] {
            assert!(!create_valid(&c), "{what}");
        }
        assert!(create_valid(&create(|c| c.name = Some("a".repeat(64)))));
    }

    #[test]
    fn a_workspace_reads_in_exactly_one_of_its_forms() {
        let read = |v: Value| serde_json::from_value::<WorkspaceSpec>(v);
        assert_eq!(
            read(json!({"id": WS})).unwrap(),
            WorkspaceSpec::Id { id: WS.into() }
        );
        assert_eq!(
            read(json!({"root": "~/Dev", "path": "atem"})).unwrap(),
            WorkspaceSpec::Path(RootPath {
                root: "~/Dev".into(),
                path: "atem".into()
            })
        );
        let created = read(json!({"create": {
            "repo": "github.com/agora-build/atem", "ref": {"tag": "v1.0"}, "branch": "fix"
        }}))
        .unwrap();
        assert_eq!(
            created,
            WorkspaceSpec::Create {
                create: CreateSpec {
                    repo: Some("github.com/agora-build/atem".into()),
                    git_ref: Some(RefName::Tag("v1.0".into())),
                    branch: Some("fix".into()),
                    ..CreateSpec::default()
                }
            }
        );
        assert_eq!(
            read(json!({"create": {}})).unwrap(),
            WorkspaceSpec::Create {
                create: CreateSpec::default()
            }
        );
        // Each form writes back as it was read.
        for v in [
            json!({"id": WS}),
            json!({"root": "~/Dev", "path": "atem"}),
            json!({"create": {"root": "~/Dev", "path": "n", "name": "n",
                "repo": "h/p", "ref": {"branch": "main"}, "branch": "b"}}),
            json!({"create": {}}),
        ] {
            assert_eq!(serde_json::to_value(read(v.clone()).unwrap()).unwrap(), v);
        }
        for v in [
            json!({"id": WS, "root": "~/Dev"}),
            json!({"id": WS, "path": "a"}),
            json!({"root": "~/Dev"}),
            json!({"path": "a"}),
            json!({"root": "~/Dev", "path": "a", "create": {}}),
            json!({"id": WS, "create": {}}),
            json!({"id": WS, "extra": 1}),
            json!({"create": {}, "extra": 1}),
            json!({"create": {"extra": 1}}),
            json!({"create": {"root": null}}),
            json!({"create": {"ref": "main"}}),
            json!({"create": {"ref": {"commit": "abc"}}}),
            json!({"create": {"ref": {"branch": "a", "tag": "b"}}}),
            json!({"create": null}),
            json!({"id": 1}),
            json!({"id": null}),
            json!({}),
            json!(WS),
            json!(null),
            json!([{"id": WS}]),
        ] {
            assert!(read(v.clone()).is_err(), "{v}");
        }
    }

    #[test]
    fn spec_valid_checks_the_form_read() {
        assert!(spec_valid(&WorkspaceSpec::Id { id: WS.into() }));
        assert!(!spec_valid(&WorkspaceSpec::Id {
            id: "ses-abcdefgh2345".into()
        }));
        let path = |root: &str, path: &str| {
            WorkspaceSpec::Path(RootPath {
                root: root.into(),
                path: path.into(),
            })
        };
        assert!(spec_valid(&path("~/Dev", "atem")));
        assert!(!spec_valid(&path("~/Dev", "")), "the root itself");
        assert!(!spec_valid(&path("", "atem")));
        assert!(!spec_valid(&path("~/Dev\n", "atem")));
        assert!(!spec_valid(&path("~/Dev", "../atem")));
        assert!(
            !spec_valid(&path("~/Dev", ".")),
            "the root itself, by another name"
        );
        assert!(!spec_valid(&path("~/Dev", "atem/.")));
        assert!(!spec_valid(&path("~", ".ssh")), "a hidden directory");
        assert!(!spec_valid(&path("~/Dev", "atem\nx")));
        assert!(spec_valid(&WorkspaceSpec::Create {
            create: CreateSpec::default()
        }));
        assert!(!spec_valid(&WorkspaceSpec::Create {
            create: create(|c| c.branch = Some("b".into()))
        }));
    }

    fn info() -> WorkspaceInfo {
        WorkspaceInfo {
            id: WS.into(),
            root: "~/Dev".into(),
            path: "atem".into(),
            kind: WorkspaceKind::Created,
            repo: "github.com/agora-build/atem".into(),
            state: WorkspaceState::Ready,
            git_ref: Some(RefName::Branch("main".into())),
            branch: Some("fix/login".into()),
            sessions: vec!["ses-aaaaaaaaaaaa".into(), "ses-bbbbbbbbbbbb".into()],
            last_used: 1_793_620_800_000,
            dirty: false,
            unpushed: true,
            reason: Some("2 commits not on any remote branch".into()),
        }
    }

    #[test]
    fn a_workspace_info_is_strict() {
        assert!(info().valid());
        let wire = serde_json::to_value(info()).unwrap();
        assert_eq!(wire["ref"], json!({"branch": "main"}));
        assert_eq!(wire["kind"], "created");
        assert_eq!(wire["state"], "ready");
        let existing = WorkspaceInfo {
            kind: WorkspaceKind::Existing,
            repo: "local:notes".into(),
            git_ref: None,
            branch: None,
            sessions: vec![],
            reason: None,
            path: "notes".into(),
            ..info()
        };
        assert!(existing.valid());
        // A root is never a workspace: none is listed at its root itself.
        assert!(
            !WorkspaceInfo {
                path: String::new(),
                ..existing.clone()
            }
            .valid()
        );
        // A hidden directory the owner's agent ran in is still listed.
        assert!(
            WorkspaceInfo {
                path: ".config/atem".into(),
                ..existing.clone()
            }
            .valid()
        );
        assert!(
            !serde_json::to_value(&existing)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("ref")
        );
        type Edit = fn(&mut WorkspaceInfo);
        let cases: [(&str, Edit); 16] = [
            ("an id", |w| w.id = "ws-1".into()),
            ("a root", |w| w.root = String::new()),
            ("a path", |w| w.path = "../x".into()),
            ("a . component", |w| w.path = "a/.".into()),
            ("a control character", |w| w.path = "a\nb".into()),
            ("a repo", |w| w.repo = String::new()),
            ("a ref on an existing one", |w| {
                w.kind = WorkspaceKind::Existing
            }),
            ("a bad ref", |w| {
                w.git_ref = Some(RefName::Tag("a b".into()))
            }),
            ("a branch without a ref", |w| w.git_ref = None),
            ("a bad branch", |w| w.branch = Some("a..b".into())),
            ("sessions out of order", |w| w.sessions.reverse()),
            ("a session twice", |w| w.sessions[1] = w.sessions[0].clone()),
            ("a session id", |w| w.sessions[0] = "ses-A".into()),
            ("an unsafe last_used", |w| {
                w.last_used = MAX_SAFE_INTEGER + 1
            }),
            ("a blank reason", |w| w.reason = Some(" ".into())),
            ("failed without a reason", |w| {
                w.state = WorkspaceState::Failed;
                w.reason = None;
            }),
        ];
        for (what, edit) in cases {
            let mut w = info();
            edit(&mut w);
            assert!(!w.valid(), "{what}");
        }
        let many = |n: usize| -> Vec<String> {
            (0..n)
                .map(|i| {
                    let (high, low) = (
                        (b'a' + (i / 26) as u8) as char,
                        (b'a' + (i % 26) as u8) as char,
                    );
                    format!("ses-aaaaaaaaaa{high}{low}")
                })
                .collect()
        };
        assert!(
            WorkspaceInfo {
                sessions: many(MAX_SESSIONS),
                ..info()
            }
            .valid()
        );
        assert!(
            !WorkspaceInfo {
                sessions: many(MAX_SESSIONS + 1),
                ..info()
            }
            .valid()
        );
        // Exact fields, never `null`.
        for (what, edit) in [
            (
                "a null ref",
                (|v: &mut Value| v["ref"] = Value::Null) as fn(&mut Value),
            ),
            ("a null branch", |v| v["branch"] = Value::Null),
            ("a null reason", |v| v["reason"] = Value::Null),
            ("an unknown field", |v| v["url"] = json!("git@h:p")),
            ("no sessions", |v| {
                v.as_object_mut().unwrap().remove("sessions");
            }),
            ("no dirty", |v| {
                v.as_object_mut().unwrap().remove("dirty");
            }),
            ("an unknown kind", |v| v["kind"] = json!("cloned")),
            ("an unknown state", |v| v["state"] = json!("expired")),
        ] {
            let mut v = wire.clone();
            edit(&mut v);
            assert!(
                serde_json::from_value::<WorkspaceInfo>(v).is_err(),
                "{what}"
            );
        }
    }

    #[test]
    fn workspaces_are_bounded_sorted_and_each_once() {
        let repo = |repo: &str| RepoBound {
            repo: repo.into(),
            refs: vec!["main".into(), "release/*".into()],
        };
        let roots = vec!["~/Dev".to_string(), "~/atem-workspaces".to_string()];
        // By their keys: `B` sorts after `a`, whatever their case.
        let repos = vec![repo("github.com/a/x"), repo("github.com/B/c")];
        let ws = |id: &str| WorkspaceInfo {
            id: id.into(),
            ..info()
        };
        let list = vec![ws("ws-aaaaaaaaaaaa"), ws("ws-bbbbbbbbbbbb")];
        assert!(workspaces_valid(&roots, &repos, &list, false));
        assert!(workspaces_valid(&[], &[], &[], false));
        let bad = [
            (
                vec![roots[0].clone(), roots[0].clone()],
                repos.clone(),
                list.clone(),
            ),
            (vec![String::new()], repos.clone(), list.clone()),
            (
                roots.clone(),
                vec![repos[1].clone(), repos[0].clone()],
                list.clone(),
            ),
            (
                roots.clone(),
                vec![repos[0].clone(), repos[0].clone()],
                list.clone(),
            ),
            (
                roots.clone(),
                vec![repo("github.com/A/x"), repo("github.com/a/x")],
                list.clone(),
            ),
            (
                roots.clone(),
                repos.clone(),
                vec![list[1].clone(), list[0].clone()],
            ),
            (
                roots.clone(),
                repos.clone(),
                vec![list[0].clone(), list[0].clone()],
            ),
        ];
        for (roots, repos, list) in bad {
            assert!(!workspaces_valid(&roots, &repos, &list, false));
        }
        // `more` only with a full list.
        let full: Vec<WorkspaceInfo> = (0..MAX_LIST)
            .map(|i| {
                ws(&format!(
                    "ws-aaaaaaaaaa{}{}",
                    (b'a' + (i / 26) as u8) as char,
                    (b'a' + (i % 26) as u8) as char
                ))
            })
            .collect();
        assert!(workspaces_valid(&roots, &repos, &full, true));
        assert!(workspaces_valid(&roots, &repos, &full, false));
        assert!(!workspaces_valid(&roots, &repos, &full[1..], true));
        assert!(!workspaces_valid(&roots, &repos, &[], true));
        for refs in [
            vec![],
            vec!["main".to_string(), "main".to_string()],
            vec!["a b".to_string()],
        ] {
            let bad = RepoBound {
                refs,
                ..repo("github.com/a/b")
            };
            assert!(!bad.valid());
        }
        assert!(
            !RepoBound {
                repo: "local:x".into(),
                refs: vec!["*".into()]
            }
            .valid()
        );
    }

    fn entry(name: &str) -> BrowseEntry {
        BrowseEntry {
            name: name.into(),
            git: false,
            repo: None,
            workspace_id: None,
            in_use: false,
        }
    }

    #[test]
    fn browse_entries_are_bounded_sorted_and_visible() {
        let git = BrowseEntry {
            git: true,
            repo: Some("github.com/agora-build/atem".into()),
            workspace_id: Some(WS.into()),
            in_use: true,
            ..entry("atem")
        };
        assert!(git.valid());
        assert!(browse_valid(
            &[
                entry("Notes"),
                git.clone(),
                entry("b..c"),
                entry("\u{fc}ber")
            ],
            false
        ));
        assert!(browse_valid(&[], false));
        assert!(
            !browse_valid(&[entry("b"), entry("a")], false),
            "out of order"
        );
        assert!(!browse_valid(&[entry("a"), entry("a")], false), "twice");
        for name in [
            "", ".", "..", ".git", "a/b", "a\0b", "a\nb", "a\x1bb", "a\x7fb", "a\u{85}b",
        ] {
            assert!(!entry(name).valid(), "{name:?}");
        }
        assert!(entry(&"a".repeat(255)).valid());
        assert!(!entry(&"a".repeat(256)).valid());
        assert!(
            !BrowseEntry {
                repo: None,
                ..git.clone()
            }
            .valid(),
            "a Git checkout names its repo"
        );
        assert!(
            !BrowseEntry {
                git: false,
                ..git.clone()
            }
            .valid(),
            "only a Git checkout names a repo"
        );
        assert!(
            !BrowseEntry {
                workspace_id: Some("ses-abcdefgh2345".into()),
                ..git.clone()
            }
            .valid()
        );
        let names =
            |n: usize| -> Vec<BrowseEntry> { (0..n).map(|i| entry(&format!("d{i:03}"))).collect() };
        assert!(browse_valid(&names(MAX_BROWSE), false));
        assert!(!browse_valid(&names(MAX_BROWSE + 1), false));
        // `more` only with a full list.
        assert!(browse_valid(&names(MAX_BROWSE), true));
        assert!(!browse_valid(&names(MAX_BROWSE - 1), true));
        assert!(!browse_valid(&[], true));
        // Never `null`.
        let mut v = serde_json::to_value(&git).unwrap();
        v["repo"] = Value::Null;
        assert!(serde_json::from_value::<BrowseEntry>(v).is_err());
    }
}
