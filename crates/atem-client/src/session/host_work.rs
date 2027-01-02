//! Opt-in host launch and directed work inside an admitted atem-ch1 channel.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::agent_options::{
    self, AgentOption, AuthMode, LaunchReport, SignInAction, SignInCode, SignInKind,
};
use super::items;
use super::wire::{Target, is_digest, is_opaque_id, is_session_id, is_uuid_v4, is_uuid_v5};
use super::workspace::{
    self, BrowseEntry, RepoBound, WORKSPACES_FEATURE, WorkspaceInfo, WorkspaceSpec,
};
use crate::canonical::MAX_SAFE_INTEGER;
use crate::repo::key_of_repo_name;

pub const LAUNCH_FEATURE: &str = "host.launch";
pub const WORK_FEATURE: &str = "host.work";
/// `reply_query`: the reply the agent working on a task submitted.
pub const REPLY_FEATURE: &str = "host.reply";
/// Agent sign-in modes and models (designs/agent-auth.md §3):
/// `host_agent_options`, `host_launch_report`, `host_launch_sign_in`, and
/// `host_launch`'s optional `auth` and `model`. A host lists it whenever
/// hosting is on; a client asks only when it is listed.
pub const AGENT_OPTIONS_FEATURE: &str = "host.agent_options";
/// Whether a client may send a `work_interrupt` carrying `rollback`: only
/// when the host's welcome lists both `host.work` (the op's own feature)
/// and `host.interrupt_rollback`.
pub fn interrupt_rollback_allowed<S: AsRef<str>>(features: &[S]) -> bool {
    let listed = |name: &str| features.iter().any(|f| f.as_ref() == name);
    listed(WORK_FEATURE) && listed(INTERRUPT_ROLLBACK_FEATURE)
}
/// Whether a client may send a `host_launch` carrying `auth` or `model`:
/// only when the host's welcome lists both `host.workspaces` (the launch's
/// own feature) and `host.agent_options`.
pub fn launch_options_allowed<S: AsRef<str>>(features: &[S]) -> bool {
    let listed = |name: &str| features.iter().any(|f| f.as_ref() == name);
    listed(WORKSPACES_FEATURE) && listed(AGENT_OPTIONS_FEATURE)
}
/// `work_interrupt`'s optional `rollback` ([`Rollback`]; owner decision
/// 2026-12-15, for Astation's agreement): the interrupted task's session
/// gets a rollback task, queued behind the stopped turn, whose prompt asks
/// the agent to undo what it did for the task. A client sends `rollback`
/// only to a host listing it ([`interrupt_rollback_allowed`]).
/// The agent does any rollback: the host touches no file.
pub const INTERRUPT_ROLLBACK_FEATURE: &str = "host.interrupt_rollback";
/// What starts the `detail` of every refusal of a `work_interrupt` with
/// `rollback` that is its rollback part's (contract texts, agreed with
/// Astation, #120 7808168877): the stop's own checks passed, so the same
/// stop without `rollback` would be served ([`rollback_refused`]). Then
/// why: [`ROLLBACK_OF_A_ROLLBACK`], [`ALREADY_ROLLED_BACK`], or the rollback
/// task's own check's detail (else its code), as a `work_enqueue` of it
/// would be refused.
pub const ROLLBACK_REFUSED_PREFIX: &str = "rollback task refused: ";
/// Why, after [`ROLLBACK_REFUSED_PREFIX`] (`forbidden`): the task is itself
/// a rollback task, which would stay ahead of its session's queue.
pub const ROLLBACK_OF_A_ROLLBACK: &str = "a rollback task can't be rolled back";
/// Why, after [`ROLLBACK_REFUSED_PREFIX`] (`forbidden`): the task already
/// has a rollback task of another id (one per task).
pub const ALREADY_ROLLED_BACK: &str = "the task already has a rollback task";

/// Whether `detail`, a `work_interrupt` refusal's, refuses only its
/// `rollback` ([`ROLLBACK_REFUSED_PREFIX`]): the same stop alone would be
/// served, so a client offers it. False for a refusal of the stop itself
/// (no such prefix, or no detail at all: pass `""`).
pub fn rollback_refused(detail: &str) -> bool {
    detail.starts_with(ROLLBACK_REFUSED_PREFIX)
}

/// The `detail` of a refusal of a `work_interrupt`'s rollback part for
/// `why` ([`ROLLBACK_REFUSED_PREFIX`], then `why`).
pub fn rollback_refusal(why: &str) -> String {
    format!("{ROLLBACK_REFUSED_PREFIX}{why}")
}
/// The `detail` of a `host_launch` refused `forbidden` (contract text,
/// designs/groups.md §4): several groups match the workspace and the
/// launch names none.
pub const NAME_A_GROUP: &str = "the workspace is in several groups; name one";
/// The `detail` of a `host_launch` refused `forbidden` (contract text,
/// designs/groups.md §4): the group it names doesn't match the
/// workspace.
pub const NOT_IN_THAT_GROUP: &str = "the workspace isn't in that group";

/// Host senders (with `host_enc_key_get` and `host_enc_key_new`, which
/// [`NATIVE_MAIL_FEATURE`] serves too). A client sends neither key op to a
/// host that lists neither feature, and such a host refuses them.
pub const SENDERS_FEATURE: &str = "host.senders";
/// The host reads natives' sealed objects from its native mailbox
/// (designs/offline-tasks.md §3.1, §7.1): a phone may seal to it while it
/// is offline. It
/// brings the host encryption key: `host_enc_key_get` and
/// `host_enc_key_new` go to a host listing it
/// ([`crate::session::r9::host_enc_key_allowed`]).
pub const NATIVE_MAIL_FEATURE: &str = crate::host_features::HOST_NATIVE_MAIL;
/// The host signs `task_status` push hints (session-v1 R9.9;
/// designs/offline-tasks.md §4.4, §7.1) to a native task's sender device.
pub const TASK_HINTS_FEATURE: &str = "host.task_hints";
pub const MAX_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;
pub const MAX_CONTEXT_BYTES: usize = 128 * 1024;
pub const MAX_REQUEST_BYTES: usize = 256 * 1024;
/// The longest reply text an agent can submit.
pub const MAX_REPLY_TEXT_BYTES: usize = 16 * 1024;
/// The longest request of a task (designs/messages-and-tasks.md §1).
pub const MAX_TASK_TEXT_BYTES: usize = 17 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostTarget {
    pub account_id: String,
    pub atem_device_id: String,
    pub host_trust_gen: u64,
}

impl HostTarget {
    pub fn valid(&self) -> bool {
        is_opaque_id(&self.account_id)
            && is_opaque_id(&self.atem_device_id)
            && self.host_trust_gen <= MAX_SAFE_INTEGER
    }

    pub fn contains(&self, target: &Target) -> bool {
        self.account_id == target.account_id
            && self.atem_device_id == target.atem_device_id
            && self.host_trust_gen == target.host_trust_gen
    }
}

/// A committed context version, resolved by the authorized publisher. The
/// receiver checks its content digest; the publisher vouches for publication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextSnapshot {
    pub kind: ContextKind,
    pub id: String,
    pub version: u64,
    pub digest: String,
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextKind {
    Memory,
    Vault,
    /// A locally stored explicit reply. Never admitted as remote context.
    Result,
}

pub fn digest(bytes: &[u8]) -> String {
    crate::encoding::hex(&Sha256::digest(bytes))
}

impl ContextSnapshot {
    pub fn valid(&self) -> bool {
        self.kind != ContextKind::Result
            && is_opaque_id(&self.id)
            && self.version > 0
            && self.version <= MAX_SAFE_INTEGER
            && is_digest(&self.digest)
            && self.digest == digest(self.text.as_bytes())
            && self.text.len() <= MAX_CONTEXT_BYTES
            && !self.text.contains('\0')
    }
}

/// A task (host-work-v1 §4 "Task"; designs/messages-and-tasks.md §4.2): what
/// `work_enqueue` and the native envelope's `task` carry, and what a host
/// keeps of every task, a host sender's envelope included.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkTask {
    pub task_id: String,
    pub workflow_id: String,
    /// One session named directly, or an address the host resolves.
    pub target: items::Target,
    pub expires_at: u64,
    pub prompt: String,
    pub context: Vec<ContextSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<super::attachments::Attachment>,
    /// The Chisel mark it asks changes for (§6 "Mark"), its screenshot
    /// among the task's ([`WorkTask::screenshots`]). The prompt may then be
    /// blank.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub mark: Option<super::mark::MarkTask>,
}

impl WorkTask {
    /// A task a host may take: its request isn't blank (a mark's may be),
    /// its target is on `host`, and it renders within
    /// [`WorkTask::prompt_bound`].
    pub fn valid(&self, host: &HostTarget) -> bool {
        let clean = |text: &str| {
            !text
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
        };
        (!self.prompt.trim().is_empty() || self.mark.is_some())
            && is_uuid_v4(&self.task_id)
            && is_uuid_v4(&self.workflow_id)
            && self.target.host() == host
            && self.expires_at <= MAX_SAFE_INTEGER
            && self.prompt.len() <= MAX_TASK_TEXT_BYTES
            && clean(&self.prompt)
            && self.context.len() <= 8
            && self.context.iter().all(|c| c.valid() && clean(&c.text))
            && self.mark.as_ref().is_none_or(super::mark::MarkTask::valid)
            && self.screenshots().len() <= 4
            && self.screenshots().iter().all(|a| a.valid())
            && self
                .screenshots()
                .iter()
                .map(|a| &a.attachment_id)
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == self.screenshots().len()
            && self.checked_len() <= self.prompt_bound()
    }

    /// The screenshots it names, at most 4, each once: its attachments, then
    /// its mark's.
    pub fn screenshots(&self) -> Vec<&super::attachments::Attachment> {
        let marked = self.mark.as_ref().map(|m| &m.screenshot);
        self.attachments.iter().chain(marked).collect()
    }

    /// The size its prompt is checked at (`framing::checked_len`): the
    /// exact size of its framed text, mark and context, with the longest
    /// first and last lines any sender gets.
    pub fn checked_len(&self) -> usize {
        super::framing::checked_len(&self.prompt, self.mark.as_ref(), &self.context)
    }

    /// The bound on its rendered prompt: 32,768 bytes, 28,672 with a
    /// screenshot (room for the screenshot lines added at dispatch).
    pub fn prompt_bound(&self) -> usize {
        if self.screenshots().is_empty() {
            super::wire::MAX_PROMPT_BYTES
        } else {
            super::wire::MAX_PROMPT_BYTES - super::framing::ATTACHMENT_RESERVE
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
pub enum Request {
    #[serde(rename = "attachment_put")]
    AttachmentPut {
        v: u8,
        id: String,
        host: HostTarget,
        attachment: super::attachments::Attachment,
        offset: u64,
        data: String,
    },
    #[serde(rename = "host_profiles")]
    Profiles { v: u8, id: String, host: HostTarget },
    /// Launches an approved profile in a workspace (`host.workspaces`,
    /// designs/agent-workspaces.md §4): a recorded one, an existing
    /// directory under a root, or one to create. `workspace` is required.
    /// `auth` and `model` (designs/agent-auth.md §3) are omitted when
    /// absent; a launch carrying either also needs `host.agent_options`
    /// ([`launch_options_allowed`]). `group_id` names the session's
    /// group (designs/groups.md §4), omitted when absent.
    #[serde(rename = "host_launch")]
    Launch {
        v: u8,
        id: String,
        host: HostTarget,
        request_id: String,
        profile_id: String,
        profile_revision: u64,
        expires_at: u64,
        workspace: WorkspaceSpec,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<AuthMode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_id: Option<String>,
    },
    /// Each launchable profile's modes and models (`host.agent_options`). A
    /// read under the `launch` op.
    #[serde(rename = "host_agent_options")]
    AgentOptions { v: u8, id: String, host: HostTarget },
    /// A launch's sign-in and model report (`host.agent_options`), to
    /// whoever may query the launch.
    #[serde(rename = "host_launch_report")]
    LaunchReport {
        v: u8,
        id: String,
        host: HostTarget,
        request_id: String,
    },
    /// Drives a launch's sign-in (`host.agent_options`, designs/agent-auth.md
    /// §4): `start` with `kind`, `code` with `code`, `cancel` with neither.
    /// Answered with the launch's report.
    #[serde(rename = "host_launch_sign_in")]
    LaunchSignIn {
        v: u8,
        id: String,
        host: HostTarget,
        request_id: String,
        action: SignInAction,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<SignInKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<SignInCode>,
    },
    /// The host's bounds (its roots, the repos it may clone with their ref
    /// patterns) and the workspaces it knows that the caller may use
    /// (`host.workspaces`). A read under the `launch` op. Each filter named
    /// applies, both together when both are named (AND): `root` matches the
    /// workspace's as an exact string, `repo` by its key
    /// ([`crate::repo::key_of_repo_name`]), so in any capitals (**Atem's
    /// reading**; [`Response::answers`] holds a result to it).
    #[serde(rename = "workspace_list")]
    WorkspaceList {
        v: u8,
        id: String,
        host: HostTarget,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        root: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo: Option<String>,
    },
    /// The subdirectories of one directory under a root, `path` `""` for
    /// the root itself (`host.workspaces`). A read under the `launch` op.
    #[serde(rename = "workspace_browse")]
    WorkspaceBrowse {
        v: u8,
        id: String,
        host: HostTarget,
        root: String,
        path: String,
    },
    /// Removes a workspace Atem created (`host.workspaces`), under the
    /// `view` op; idempotent by `request_id`. `discard` is `true` or
    /// absent (absent is false: `false` is refused, so a request says it
    /// only to discard work).
    #[serde(rename = "workspace_delete")]
    WorkspaceDelete {
        v: u8,
        id: String,
        host: HostTarget,
        request_id: String,
        workspace_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        discard: Option<bool>,
    },
    #[serde(rename = "host_launch_query")]
    LaunchQuery {
        v: u8,
        id: String,
        host: HostTarget,
        request_id: String,
    },
    #[serde(rename = "work_enqueue")]
    Enqueue {
        v: u8,
        id: String,
        host: HostTarget,
        task: WorkTask,
    },
    #[serde(rename = "reply_query")]
    ReplyQuery {
        v: u8,
        id: String,
        host: HostTarget,
        task_id: String,
    },
    /// `work_query`, `work_cancel`, `work_interrupt` and the other requests
    /// answered with an item's status, the activity list or a schedule: each of
    /// them is
    /// [`items::Request`]'s, read and written by it.
    #[serde(untagged, skip_deserializing)]
    Item(items::Request),
}

/// `work_interrupt`'s `rollback` (owner decision 2026-12-15, for Astation's
/// agreement): exactly `{task_id}`, the rollback task's id, a fresh
/// lowercase UUID v4 the client chose, never the interrupted task's own. The
/// host queues the task under it, the requester its sender; the client
/// follows it with `work_query`. The same request again (the same
/// interrupted task, rollback id and requester) is answered as the first
/// was, with nothing written or queued again; another request naming that
/// id is `request_id_reused`, as for `work_enqueue`. The offline `interrupt`
/// envelope's `rollback` has the same shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rollback {
    pub task_id: String,
}

impl Rollback {
    /// Whether it may roll back `interrupted`: its id a UUID v4 that isn't
    /// the interrupted task's. The channel's reader and the native
    /// envelope's both ask this.
    pub fn valid_for(&self, interrupted: &str) -> bool {
        is_uuid_v4(&self.task_id) && self.task_id != interrupted
    }
}

/// The longest `detail` of a failed launch.
pub const MAX_DETAIL_BYTES: usize = 1024;

/// A failed launch's detail: shown to people as it is (a client never
/// compares it), but never blank, at most
/// [`MAX_DETAIL_BYTES`], and no control or Cf character.
pub fn failure_detail_ok(detail: &str) -> bool {
    !detail.trim().is_empty()
        && detail.len() <= MAX_DETAIL_BYTES
        && !detail
            .chars()
            .any(|c| c.is_control() || super::framing::is_format(c))
}

impl Request {
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        let value = crate::canonical::StrictValue::parse(bytes, MAX_REQUEST_BYTES)
            .map_err(|_| "invalid_request")?;
        let root = value.value();
        if root["type"] != "session" || root.as_object().is_none_or(|o| o.len() != 2) {
            return Err("invalid_request");
        }
        Self::from_data(&root["data"])
    }
    pub fn id(&self) -> &str {
        match self {
            Self::Profiles { id, .. }
            | Self::AttachmentPut { id, .. }
            | Self::Launch { id, .. }
            | Self::AgentOptions { id, .. }
            | Self::LaunchReport { id, .. }
            | Self::LaunchSignIn { id, .. }
            | Self::WorkspaceList { id, .. }
            | Self::WorkspaceBrowse { id, .. }
            | Self::WorkspaceDelete { id, .. }
            | Self::LaunchQuery { id, .. }
            | Self::Enqueue { id, .. }
            | Self::ReplyQuery { id, .. } => id,
            Self::Item(request) => request.id(),
        }
    }

    pub fn host(&self) -> &HostTarget {
        match self {
            Self::Profiles { host, .. }
            | Self::AttachmentPut { host, .. }
            | Self::Launch { host, .. }
            | Self::AgentOptions { host, .. }
            | Self::LaunchReport { host, .. }
            | Self::LaunchSignIn { host, .. }
            | Self::WorkspaceList { host, .. }
            | Self::WorkspaceBrowse { host, .. }
            | Self::WorkspaceDelete { host, .. }
            | Self::LaunchQuery { host, .. }
            | Self::Enqueue { host, .. }
            | Self::ReplyQuery { host, .. } => host,
            Self::Item(request) => request.host(),
        }
    }

    /// Whether it is a `host_launch` carrying `auth` or `model`.
    pub fn asks_launch_options(&self) -> bool {
        matches!(self, Self::Launch { auth, model, .. } if auth.is_some() || model.is_some())
    }

    /// Whether a host listing `features` takes it: its [`Request::feature`]
    /// listed, for a `host_launch` with `auth` or `model`
    /// [`launch_options_allowed`] too, and an item's request as it says
    /// ([`items::Request::available_in`]). The one check a client makes
    /// before it seals a request.
    pub fn available_in<S: AsRef<str>>(&self, features: &[S]) -> bool {
        if let Self::Item(request) = self {
            return request.available_in(features);
        }
        let feature = self.feature();
        features.iter().any(|f| f.as_ref() == feature)
            && (!self.asks_launch_options() || launch_options_allowed(features))
    }

    /// What a `host_launch` asks for, whatever message carries it: the hex
    /// SHA-256 of `jcs` of its data without `v`, `op`, `id` and
    /// `request_id`. A host answers a `request_id` it knows only for the
    /// same digest. `None` for another request.
    pub fn launch_digest(&self) -> Option<String> {
        if !matches!(self, Self::Launch { .. }) {
            return None;
        }
        let mut data = serde_json::to_value(self).ok()?;
        let fields = data.as_object_mut()?;
        for field in ["v", "op", "id", "request_id"] {
            fields.remove(field);
        }
        crate::canonical::payload_digest(&data).ok()
    }

    pub fn is_launch(&self) -> bool {
        matches!(
            self,
            Self::Profiles { .. } | Self::Launch { .. } | Self::LaunchQuery { .. }
        )
    }

    /// The feature a host lists for the request. `host_launch` is
    /// `host.workspaces`' (its `workspace` is required), with
    /// `workspace_list`, `workspace_browse` and `workspace_delete`; with
    /// `auth` or `model` it needs `host.agent_options` too
    /// ([`Request::available_in`]).
    pub fn feature(&self) -> &'static str {
        if matches!(self, Self::AttachmentPut { .. }) {
            super::attachments::FEATURE
        } else if matches!(
            self,
            Self::AgentOptions { .. } | Self::LaunchReport { .. } | Self::LaunchSignIn { .. }
        ) {
            AGENT_OPTIONS_FEATURE
        } else if matches!(
            self,
            Self::Launch { .. }
                | Self::WorkspaceList { .. }
                | Self::WorkspaceBrowse { .. }
                | Self::WorkspaceDelete { .. }
        ) {
            WORKSPACES_FEATURE
        } else if self.is_launch() {
            LAUNCH_FEATURE
        } else if matches!(self, Self::ReplyQuery { .. }) {
            REPLY_FEATURE
        } else if let Self::Item(request) = self {
            request.feature()
        } else {
            WORK_FEATURE
        }
    }

    pub fn from_data(value: &Value) -> Result<Self, &'static str> {
        if value.get("v").and_then(Value::as_u64) != Some(1)
            || serde_json::to_vec(value).map_or(true, |b| b.len() > MAX_REQUEST_BYTES)
        {
            return Err("invalid_request");
        }
        if let Some(request) = items::Request::read(value) {
            return request.map(Self::Item).map_err(|_| "invalid_request");
        }
        let request: Self = serde_json::from_value(value.clone()).map_err(|_| "invalid_request")?;
        if serde_json::to_value(&request).map_err(|_| "invalid_request")? != *value {
            return Err("invalid_request");
        }
        let valid = request.host().valid()
            && is_uuid_v4(request.id())
            && match &request {
                Self::AttachmentPut {
                    attachment,
                    offset,
                    data,
                    ..
                } => {
                    use base64::Engine;
                    attachment.valid()
                        && *offset < attachment.size
                        && data.len() <= super::attachments::CHUNK_BYTES.div_ceil(3) * 4
                        && base64::engine::general_purpose::STANDARD
                            .decode(data)
                            .is_ok_and(|bytes| {
                                !bytes.is_empty()
                                    && bytes.len() <= super::attachments::CHUNK_BYTES
                                    && offset
                                        .checked_add(bytes.len() as u64)
                                        .is_some_and(|end| end <= attachment.size)
                            })
                }
                Self::Launch {
                    request_id,
                    profile_id,
                    profile_revision,
                    expires_at,
                    workspace,
                    model,
                    group_id,
                    ..
                } => {
                    is_uuid_v4(request_id)
                        && group_id.as_deref().is_none_or(is_uuid_v4)
                        && is_opaque_id(profile_id)
                        && *profile_revision > 0
                        && *profile_revision <= MAX_SAFE_INTEGER
                        && *expires_at <= MAX_SAFE_INTEGER
                        && workspace::spec_valid(workspace)
                        && model.as_deref().is_none_or(agent_options::is_model_name)
                }
                Self::AgentOptions { .. } => true,
                Self::LaunchReport { request_id, .. } => is_uuid_v4(request_id),
                Self::LaunchSignIn {
                    request_id,
                    action,
                    kind,
                    code,
                    ..
                } => {
                    is_uuid_v4(request_id)
                        && agent_options::sign_in_action_valid(*action, *kind, code.as_ref())
                }
                Self::WorkspaceList { root, repo, .. } => {
                    root.as_deref().is_none_or(workspace::root_ok)
                        && repo.as_deref().is_none_or(workspace::is_workspace_repo)
                }
                Self::WorkspaceBrowse { root, path, .. } => {
                    workspace::root_ok(root) && workspace::request_path_ok(path, true)
                }
                Self::WorkspaceDelete {
                    request_id,
                    workspace_id,
                    discard,
                    ..
                } => {
                    is_uuid_v4(request_id)
                        && workspace::is_workspace_id(workspace_id)
                        && *discard != Some(false)
                }
                Self::LaunchQuery { request_id, .. } => is_uuid_v4(request_id),
                Self::Enqueue { task, host, .. } => task.valid(host),
                Self::ReplyQuery { task_id, .. } => is_uuid_v4(task_id),
                Self::Profiles { .. } => true,
                Self::Item(request) => request.valid(),
            };
        if valid {
            Ok(request)
        } else {
            Err("invalid_request")
        }
    }

    pub fn to_json(&self) -> Value {
        json!({"type": "session", "data": self})
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileInfo {
    pub id: String,
    pub revision: u64,
    pub label: String,
    pub provider: String,
}

/// A label shown to people, as `runtime.toml` approves a profile's: 1-128
/// bytes, no control character (Cc; a format character such as U+200B is
/// no control character). The one rule for a `profiles`
/// result's `label` and for the host's `runtime.toml`, so what a host
/// approves is what a reader takes.
pub fn is_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= 128 && !label.chars().any(char::is_control)
}

/// The host's `workspaces` result from its bounds and the workspaces it
/// chose: at most [`workspace::MAX_LIST`], the ones it used most recently,
/// with `more` when it left others out. The roots in its own order (its
/// first is the default spot), the repos sorted by their keys, the workspaces
/// by `id`, each workspace's sessions sorted. `Err` when a reader would
/// refuse it ([`workspace::workspaces_valid`]: `more` with fewer than
/// [`workspace::MAX_LIST`] included), so a host never sends one.
pub fn workspaces_result(
    roots: Vec<String>,
    mut repos: Vec<RepoBound>,
    mut workspaces: Vec<WorkspaceInfo>,
    more: bool,
) -> Result<ResultBody, &'static str> {
    repos.sort_by_key(RepoBound::key);
    workspaces.sort_by(|a, b| a.id.cmp(&b.id));
    for w in &mut workspaces {
        w.sessions.sort();
    }
    if workspace::workspaces_valid(&roots, &repos, &workspaces, more) {
        Ok(ResultBody::Workspaces {
            roots,
            repos,
            workspaces,
            more,
        })
    } else {
        Err("invalid host work result")
    }
}

/// The host's `browse` result for `root` and `path` from the
/// subdirectories it chose: the first [`workspace::MAX_BROWSE`] by name,
/// with `more` when it left others out; sorted by name. `Err` when a reader
/// would refuse it (more than [`workspace::MAX_BROWSE`], `more` with fewer,
/// a name twice or out of its form): a host leaves out what
/// [`workspace::browse_name_ok`] refuses (hidden names, control
/// characters) before it builds one.
pub fn browse_result(
    root: String,
    path: String,
    mut entries: Vec<BrowseEntry>,
    more: bool,
) -> Result<ResultBody, &'static str> {
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    if workspace::root_ok(&root)
        && workspace::request_path_ok(&path, true)
        && workspace::browse_valid(&entries, more)
    {
        Ok(ResultBody::Browse {
            root,
            path,
            entries,
            more,
        })
    } else {
        Err("invalid host work result")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchState {
    Starting,
    Started,
    Failed,
    OutcomeUnknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchStatus {
    pub request_id: String,
    pub session_id: String,
    pub process_gen: String,
    pub state: LaunchState,
    /// Why a `failed` launch failed, when the host says (agent workspaces,
    /// Stage 2: a workspace it couldn't create, a refusal at its spawn):
    /// a text for people ([`failure_detail_ok`]), only on a `failed` launch,
    /// omitted otherwise, never `null` (**Atem's reading**, for Astation).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub detail: Option<String>,
}

impl LaunchStatus {
    /// Each field of its form: its request a UUID v4, its session id and
    /// process generation, and a detail only on a `failed` launch, of
    /// [`failure_detail_ok`]'s form.
    pub fn valid(&self) -> bool {
        is_uuid_v4(&self.request_id)
            && is_session_id(&self.session_id)
            && is_uuid_v4(&self.process_gen)
            && self
                .detail
                .as_deref()
                .is_none_or(|detail| self.state == LaunchState::Failed && failure_detail_ok(detail))
    }
}

/// An optional field that is omitted when absent: `null` is no value
/// (strict I-JSON, "absent fields are omitted").
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Where a task's reply stands. `publishing`: the agent's reply is recorded
/// and its context is being published (the context is empty meanwhile);
/// `submitted`: the reply is final, context included; `refused`: the host
/// refused it, and a corrected reply replaces it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplyState {
    Publishing,
    Submitted,
    Refused,
}

impl ReplyState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Publishing => "publishing",
            Self::Submitted => "submitted",
            Self::Refused => "refused",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "publishing" => Self::Publishing,
            "submitted" => Self::Submitted,
            "refused" => Self::Refused,
            _ => return None,
        })
    }
}

/// A task's one `result_id`, the same for every reply to it, a corrected
/// one included: `UUIDv5(NAMESPACE_OID, "result:" + task_id)`, the UTF-8
/// bytes of `result:` and the task id as written (lowercase, with
/// hyphens), with RFC 9562's `NAMESPACE_OID`, written lowercase with hyphens (host-work-v1 §11.5,
/// "`result_id`"). The host derives every reply's with it, and a client
/// checks a reply against the task it asked about with it
/// ([`Response::answers`]): the one definition.
pub fn result_id(task_id: &str) -> String {
    uuid::Uuid::new_v5(
        &uuid::Uuid::NAMESPACE_OID,
        format!("result:{task_id}").as_bytes(),
    )
    .to_string()
}

/// The one reply of a task. `result_id` never changes for the task, a
/// corrected reply included ([`result_id`]); `digest` identifies the
/// reply's content (the same for an identical retry, another for a
/// corrected one).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultReply {
    pub result_id: String,
    pub state: ReplyState,
    pub digest: String,
    pub text: String,
    /// The published context snapshots; empty unless `submitted`.
    pub context: Vec<ContextSnapshot>,
    /// Unix ms on the host's wall clock; exactly when `submitted`.
    pub submitted_at: Option<u64>,
    /// The host no longer keeps the reply's text and context (a day after
    /// its task settled past its deadline): `text` is empty, `context` too,
    /// and `digest` still identifies the reply.
    pub dropped: bool,
}

impl ResultReply {
    pub fn valid(&self) -> bool {
        is_uuid_v5(&self.result_id)
            && is_digest(&self.digest)
            && (!self.dropped || self.text.is_empty() && self.context.is_empty())
            && self.text.len() <= MAX_REPLY_TEXT_BYTES
            && !self
                .text
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
            && self.context.len() <= 8
            && self.context.iter().all(ContextSnapshot::valid)
            && (self.state == ReplyState::Submitted || self.context.is_empty())
            && (self.state == ReplyState::Submitted) == self.submitted_at.is_some()
            && self.submitted_at.is_none_or(|at| at <= MAX_SAFE_INTEGER)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResultBody {
    Attachment {
        upload: super::attachments::AttachmentStatus,
    },
    Profiles {
        profiles: Vec<ProfileInfo>,
    },
    /// `workspace_list`: the host's bounds and the workspaces it knows
    /// that the caller may use ([`workspaces_result`]): at most
    /// [`workspace::MAX_LIST`], the ones it used most recently, sorted by
    /// `id`; `more` when it left others out (then the list is full).
    Workspaces {
        roots: Vec<String>,
        repos: Vec<RepoBound>,
        workspaces: Vec<WorkspaceInfo>,
        more: bool,
    },
    /// `workspace_browse`: one directory's subdirectories
    /// ([`browse_result`]): the first [`workspace::MAX_BROWSE`] by name;
    /// `more` when it left others out (then the list is full).
    Browse {
        root: String,
        path: String,
        entries: Vec<BrowseEntry>,
        more: bool,
    },
    /// `workspace_delete`: the workspace is deleted (now, or by an earlier
    /// request with this `request_id`).
    WorkspaceDeleted {
        request_id: String,
        workspace_id: String,
    },
    Launch {
        launch: LaunchStatus,
    },
    /// `host_agent_options`: each launchable profile's modes and models, in
    /// `host_profiles`' order ([`agent_options_result`]).
    AgentOptions {
        options: Vec<AgentOption>,
    },
    /// `host_launch_report` and `host_launch_sign_in`: the launch's report
    /// ([`launch_report_result`]).
    LaunchReport {
        report: LaunchReport,
    },
    /// `work_enqueue`, and every request of [`items::Request`] about one
    /// item: that item's status (designs/messages-and-tasks.md §4.2).
    Item {
        item: items::Item,
    },
    /// `activity_list`: a page of the host's activity list (§12).
    Activity(items::Activity),
    /// `schedule_list`: every schedule of the host (§16.5).
    Schedules {
        schedules: Vec<items::Schedule>,
    },
    /// `schedule_get`, `schedule_put` and `schedule_act`: one schedule.
    Schedule(Box<items::ScheduleAnswer>),
    /// The task's reply, or none yet.
    Reply {
        reply: Option<ResultReply>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub v: u8,
    pub op: String,
    pub id: String,
    pub re: String,
    pub host: HostTarget,
    pub attachment_gen: String,
    pub channel_id: String,
    pub result: ResultBody,
}

impl Response {
    pub fn from_data(value: &Value) -> Result<Self, &'static str> {
        let r: Self =
            serde_json::from_value(value.clone()).map_err(|_| "invalid host work result")?;
        if r.v != 1
            || r.op != "host_work_result"
            || !is_uuid_v4(&r.id)
            || !is_uuid_v4(&r.re)
            || !r.host.valid()
            || !is_uuid_v4(&r.attachment_gen)
            || r.channel_id.is_empty()
        {
            return Err("invalid host work result");
        }
        let valid = match &r.result {
            ResultBody::Attachment { upload } => upload.valid(),
            ResultBody::Profiles { profiles } => {
                profiles.len() <= 64
                    && profiles.iter().all(|p| {
                        is_opaque_id(&p.id)
                            && p.revision > 0
                            && p.revision <= MAX_SAFE_INTEGER
                            && is_label(&p.label)
                            && matches!(p.provider.as_str(), "claude" | "codex")
                    })
            }
            ResultBody::Workspaces {
                roots,
                repos,
                workspaces,
                more,
            } => workspace::workspaces_valid(roots, repos, workspaces, *more),
            ResultBody::Browse {
                root,
                path,
                entries,
                more,
            } => {
                workspace::root_ok(root)
                    && workspace::request_path_ok(path, true)
                    && workspace::browse_valid(entries, *more)
            }
            ResultBody::WorkspaceDeleted {
                request_id,
                workspace_id,
            } => is_uuid_v4(request_id) && workspace::is_workspace_id(workspace_id),
            ResultBody::Launch { launch } => launch.valid(),
            ResultBody::AgentOptions { options } => agent_options::options_valid(options),
            ResultBody::LaunchReport { report } => report.valid(),
            // Read by its own reader, every field within its rule.
            ResultBody::Item { .. } | ResultBody::Activity(_) | ResultBody::Schedule(_) => true,
            ResultBody::Schedules { schedules } => items::list_ok(schedules),
            ResultBody::Reply { reply } => reply.as_ref().is_none_or(ResultReply::valid),
        };
        if !valid {
            return Err("invalid host work result");
        }
        Ok(r)
    }

    pub fn answers(&self, request: &Request) -> bool {
        if self.re != request.id() || &self.host != request.host() {
            return false;
        }
        match (&self.result, request) {
            (
                ResultBody::Attachment { upload },
                Request::AttachmentPut {
                    attachment,
                    offset,
                    data,
                    ..
                },
            ) => {
                use base64::Engine;
                &upload.attachment == attachment
                    && base64::engine::general_purpose::STANDARD
                        .decode(data)
                        .is_ok_and(|b| upload.received >= offset + b.len() as u64)
            }
            (ResultBody::Profiles { .. }, Request::Profiles { .. }) => true,
            (
                ResultBody::Launch { launch },
                Request::Launch { request_id, .. } | Request::LaunchQuery { request_id, .. },
            ) => &launch.request_id == request_id,
            (ResultBody::AgentOptions { .. }, Request::AgentOptions { .. }) => true,
            // A sign-in action is answered with the launch's report, as
            // `host_launch_report` is.
            (
                ResultBody::LaunchReport { report },
                Request::LaunchReport { request_id, .. } | Request::LaunchSignIn { request_id, .. },
            ) => &report.request_id == request_id,
            // `workspace_list`: asked for one root or repo, every
            // workspace listed is under that root or of that repo
            // (**Atem's reading**).
            (
                ResultBody::Workspaces { workspaces, .. },
                Request::WorkspaceList { root, repo, .. },
            ) => {
                let key = repo.as_deref().map(key_of_repo_name);
                workspaces.iter().all(|w| {
                    root.as_ref().is_none_or(|root| &w.root == root)
                        && key
                            .as_ref()
                            .is_none_or(|key| &key_of_repo_name(&w.repo) == key)
                })
            }
            // `workspace_browse`: the directory asked about.
            (
                ResultBody::Browse { root, path, .. },
                Request::WorkspaceBrowse {
                    root: asked_root,
                    path: asked_path,
                    ..
                },
            ) => root == asked_root && path == asked_path,
            // `workspace_delete`: the workspace asked about, by its request.
            (
                ResultBody::WorkspaceDeleted {
                    request_id,
                    workspace_id,
                },
                Request::WorkspaceDelete {
                    request_id: asked_request,
                    workspace_id: asked_workspace,
                    ..
                },
            ) => request_id == asked_request && workspace_id == asked_workspace,
            // No reply yet answers; a reply only when its `result_id` is the
            // asked task's (host-work-v1 §11.5, "`result_id`").
            (ResultBody::Reply { reply }, Request::ReplyQuery { task_id, .. }) => reply
                .as_ref()
                .is_none_or(|reply| reply.result_id == result_id(task_id)),
            (ResultBody::Item { item }, Request::Enqueue { task, .. }) => {
                item.id() == task.task_id && item.kind() == items::Kind::Task
            }
            (ResultBody::Item { item }, Request::Item(request)) => item.answers(request),
            (ResultBody::Schedules { .. }, Request::Item(items::Request::ScheduleList { .. })) => {
                true
            }
            (ResultBody::Schedule(answer), Request::Item(request)) => answer.answers(request),
            _ => false,
        }
    }
}

/// The host's `agent_options` result, in `host_profiles`' order. `Err`
/// when a reader would refuse it ([`agent_options::options_valid`]), so a
/// host never sends one.
pub fn agent_options_result(options: Vec<AgentOption>) -> Result<ResultBody, &'static str> {
    if agent_options::options_valid(&options) {
        Ok(ResultBody::AgentOptions { options })
    } else {
        Err("invalid host work result")
    }
}

/// The host's `launch_report` result. `Err` when a reader would refuse it
/// ([`LaunchReport::valid`]), so a host never sends one.
pub fn launch_report_result(report: LaunchReport) -> Result<ResultBody, &'static str> {
    if report.valid() {
        Ok(ResultBody::LaunchReport { report })
    } else {
        Err("invalid host work result")
    }
}

pub fn result(
    id: &str,
    re: &str,
    host: &HostTarget,
    attachment: &str,
    channel: &str,
    body: ResultBody,
) -> Value {
    json!({"type":"session", "data": {
        "v":1, "op":"host_work_result", "id":id, "re":re,
        "host":host, "attachment_gen":attachment, "channel_id":channel, "result":body
    }})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_host_work_fixture_requests() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../../../designs/protocol/fixtures/host-work/requests-v1.json"
        ))
        .unwrap();
        let cases = fixtures["cases"].as_array().unwrap();
        // The task ops name a task by its id, a UUID v4 only.
        for (name, valid) in [
            ("work_query_task_id_version_5", false),
            ("work_query_task_id_upper_case", false),
            ("work_query_task_id_version_3", false),
            ("work_query_task_id_variant", false),
            ("reply_query_task_id_version_5", false),
            ("reply_query_task_id_upper_case", false),
            ("reply_query_task_id_version_3", false),
            ("reply_query_task_id_variant", false),
            ("work_interrupt_task_id_version_5", false),
            ("work_interrupt_task_id_upper_case", false),
            ("work_interrupt_task_id_version_1", false),
            ("work_interrupt_task_id_variant", false),
            ("work_cancel_task_id_must_be_uuid_v4", false),
        ] {
            assert!(
                cases
                    .iter()
                    .any(|c| c["name"] == name && c["valid"] == valid),
                "{name}"
            );
        }
        // A task's target (designs/messages-and-tasks.md §4.2): one session,
        // or a group with an optional repo and session; and its mark.
        for (name, valid) in [
            ("enqueue_to_a_group", true),
            ("enqueue_to_a_group_repo_and_session", true),
            ("enqueue_to_a_session_and_a_group", false),
            ("enqueue_to_neither", false),
            ("enqueue_to_a_repo_without_its_group", false),
            ("enqueue_with_a_blank_prompt", false),
            ("enqueue_with_a_mark", true),
            ("enqueue_with_a_mark_null", false),
            ("enqueue_with_a_mark_and_three_more_screenshots", true),
            ("enqueue_with_a_mark_and_four_more_screenshots", false),
        ] {
            assert!(
                cases
                    .iter()
                    .any(|c| c["name"] == name && c["valid"] == valid),
                "{name}"
            );
        }
        // `work_interrupt`'s optional `rollback` (`host.interrupt_rollback`;
        // owner decision 2026-12-15, for Astation's agreement): exactly
        // `{task_id}`, a lowercase UUID v4 other than the interrupted task's.
        for (name, valid) in [
            ("work_interrupt_with_rollback", true),
            ("work_interrupt_rollback_of_itself", false),
            ("work_interrupt_rollback_task_id_must_be_uuid_v4", false),
            ("work_interrupt_rollback_task_id_upper_case", false),
            ("work_interrupt_rollback_task_id_variant", false),
            ("work_interrupt_rollback_needs_its_task_id", false),
            ("work_interrupt_rollback_unknown_field", false),
            ("work_interrupt_rollback_a_bare_id", false),
            ("work_interrupt_rollback_true", false),
            ("work_interrupt_rollback_null", false),
            ("work_interrupt_rollback_task_id_twice", false),
        ] {
            assert!(
                cases
                    .iter()
                    .any(|c| c["name"] == name && c["valid"] == valid),
                "{name}"
            );
        }
        // Agent workspaces (`host.workspaces`): `host_launch` needs its
        // `workspace` (the launches without one refused), in one of its three
        // forms; `workspace_list`, `workspace_browse` and `workspace_delete`.
        for (name, valid) in [
            ("approved_profile_launch_without_workspace", false),
            ("no_unbound_cwd_without_workspace", false),
            ("launch_without_workspace_is_refused", false),
            ("approved_profile_launch_workspace_id", true),
            ("approved_profile_launch_workspace_path", true),
            ("approved_profile_launch_workspace_create", true),
            ("no_unbound_cwd", false),
            ("launch_creating_a_worktree_at_a_tag_on_a_new_branch", true),
            ("launch_workspace_id_and_path", false),
            ("launch_workspace_unknown_field", false),
            ("launch_workspace_id_twice", false),
            ("launch_workspace_path_dot_dot", false),
            ("launch_workspace_path_the_root_itself", false),
            ("launch_create_branch_without_repo", false),
            ("launch_create_ref_a_commit", false),
            ("launch_create_ref_name_leading_dash", false),
            ("launch_create_url", false),
            ("workspace_list", true),
            ("workspace_list_of_a_root_and_a_repo", true),
            ("workspace_list_root_null", false),
            ("workspace_browse_root", true),
            ("workspace_browse_subdirectory", true),
            ("workspace_browse_path_dot_dot", false),
            ("workspace_browse_needs_a_path", false),
            ("workspace_delete", true),
            ("workspace_delete_discarding", true),
            ("workspace_delete_discard_false", false),
            ("workspace_delete_discard_null", false),
            // One directory, one name: no `.` component; no hidden
            // component in a request; no control character.
            ("launch_workspace_path_dot", false),
            ("launch_workspace_path_dot_first", false),
            ("launch_workspace_path_dot_inside", false),
            ("launch_workspace_path_dot_last", false),
            ("launch_create_path_dot", false),
            ("workspace_browse_path_dot", false),
            ("launch_workspace_path_hidden", false),
            ("launch_create_path_hidden", false),
            ("workspace_browse_path_hidden_inside", false),
            ("launch_path_with_dots_in_a_name", true),
            ("launch_path_non_ascii", true),
            ("launch_workspace_path_escape", false),
            ("launch_workspace_path_c1", false),
            ("workspace_browse_path_control_character", false),
            // `create.name` only at the default spot.
            ("launch_creating_a_worktree_at_a_path", true),
            ("launch_creating_a_worktree_named", true),
            ("launch_create_name_with_a_path", false),
            ("launch_create_name_with_a_path_and_a_repo", false),
        ] {
            assert!(
                cases
                    .iter()
                    .any(|c| c["name"] == name && c["valid"] == valid),
                "{name}"
            );
        }
        // Agent sign-in modes and models (`host.agent_options`,
        // designs/agent-auth.md §3): the three ops, and `host_launch`'s
        // optional `auth` and `model`, never null or empty.
        for (name, valid) in [
            ("agent_options", true),
            ("launch_report", true),
            ("launch_sign_in_start_claudeai", true),
            ("launch_sign_in_code", true),
            ("launch_sign_in_cancel", true),
            ("launch_with_auth_env", true),
            ("launch_with_auth_oauth", true),
            ("launch_with_auth_none", true),
            ("launch_with_auth_and_model", true),
            ("launch_with_auth_credentials", true),
            ("launch_auth_null", false),
            ("launch_auth_native", false),
            ("launch_auth_default", false),
            ("launch_naming_a_group", true),
            ("launch_naming_a_group_with_auth_and_model", true),
            ("launch_group_id_null", false),
            ("launch_group_id_version_5", false),
            ("launch_model_null", false),
            ("launch_model_empty", false),
            ("launch_model_bad_character", false),
            ("launch_sign_in_start_needs_a_kind", false),
            ("launch_sign_in_start_with_a_code", false),
            ("launch_sign_in_code_needs_a_code", false),
            ("launch_sign_in_code_with_a_space", false),
            ("launch_sign_in_code_with_a_control_character", false),
            ("launch_sign_in_code_4097_bytes", false),
            ("launch_sign_in_cancel_with_a_kind", false),
        ] {
            assert!(
                cases
                    .iter()
                    .any(|c| c["name"] == name && c["valid"] == valid),
                "{name}"
            );
        }
        for case in cases {
            let raw = case
                .get("raw")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| case["message"].to_string());
            assert_eq!(
                Request::decode(raw.as_bytes()).is_ok(),
                case["valid"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
            if let Some(expected) = case["digest"].as_str() {
                let request = Request::decode(raw.as_bytes()).unwrap();
                let digest = request.launch_digest().expect("a digest fixture");
                assert_eq!(digest, expected, "{}", case["name"]);
            }
        }
    }

    /// The shared result vectors: `reply` results, a dropped reply among them.
    #[test]
    fn shared_host_work_fixture_results() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../../../designs/protocol/fixtures/host-work/requests-v1.json"
        ))
        .unwrap();
        let cases = fixtures["results"].as_array().unwrap();
        assert!(
            cases
                .iter()
                .any(|c| c["result"]["result"]["reply"]["dropped"] == true)
        );
        // A reply in each state it has, and what a reply may not carry.
        for (name, valid) in [
            ("reply_publishing", true),
            ("reply_submitted", true),
            ("reply_refused", true),
            ("reply_dropped", true),
            ("reply_publishing_has_no_submitted_at", false),
            ("reply_publishing_keeps_no_context", false),
            ("reply_refused_keeps_no_context", false),
            ("reply_submitted_needs_its_time", false),
            ("reply_result_id_upper_case", false),
            ("reply_result_id_must_be_uuid_v5", false),
        ] {
            assert!(
                cases
                    .iter()
                    .any(|c| c["name"] == name && c["valid"] == valid),
                "{name}"
            );
        }
        // An item's status: its shape's own vectors are `items-v1.json`.
        for (name, valid) in [
            ("item_delivered", true),
            ("item_with_a_reason_the_reader_does_not_know", true),
            ("item_id_version_5", false),
            ("item_status_unknown", false),
            ("item_cancelled_without_a_reason", false),
            ("item_reason_null", false),
            ("item_unknown_field", false),
        ] {
            assert!(
                cases
                    .iter()
                    .any(|c| c["name"] == name && c["valid"] == valid),
                "{name}"
            );
        }
        // Workspaces, browse and workspace_deleted results (`host.workspaces`):
        // bounded, sorted, each once, never `null`, exact fields.
        for (name, valid) in [
            ("workspaces_listed", true),
            ("workspaces_256", true),
            ("workspaces_at_most_256", false),
            ("workspaces_out_of_order", false),
            ("workspaces_each_once", false),
            ("workspace_sessions_64", true),
            ("workspace_sessions_at_most_64", false),
            ("workspace_sessions_in_order", false),
            ("workspace_ref_null", false),
            ("workspace_ref_only_on_a_created_one", false),
            ("workspace_failed_needs_a_reason", false),
            ("workspace_repo_never_names_its_url", false),
            ("workspaces_repos_out_of_order", false),
            ("browse_listed", true),
            ("browse_256", true),
            ("browse_at_most_256", false),
            ("browse_out_of_order", false),
            ("browse_by_bytes_not_by_case", false),
            ("browse_each_once", false),
            ("browse_hidden_entry", false),
            ("browse_repo_null", false),
            ("browse_git_needs_its_repo", false),
            ("workspace_deleted", true),
            ("workspace_deleted_workspace_null", false),
            // `more`, required, only with a full list.
            ("workspaces_256_and_more", true),
            ("workspaces_more_needs_a_full_list", false),
            ("workspaces_need_more", false),
            ("workspaces_more_null", false),
            ("browse_256_and_more", true),
            ("browse_more_needs_a_full_list", false),
            ("browse_needs_more", false),
            ("browse_more_null", false),
            // Paths and names: no `.` component, no control character; a
            // recorded workspace may be hidden, a browsed directory not.
            ("workspace_path_dot", false),
            ("workspace_path_control_character", false),
            ("workspace_path_hidden", true),
            // A root is never a workspace (Atem's reading): none is listed
            // at a root itself; a browse of the root itself still reads.
            ("workspace_at_the_root_itself", false),
            ("browse_path_dot", false),
            ("browse_path_hidden", false),
            ("browse_entry_escape", false),
            ("browse_entry_c1", false),
        ] {
            assert!(
                cases
                    .iter()
                    .any(|c| c["name"] == name && c["valid"] == valid),
                "{name}"
            );
        }
        // `agent_options` and `launch_report` (designs/agent-auth.md §3, §4).
        for (name, valid) in [
            ("agent_options_listed", true),
            ("agent_options_every_mode", true),
            ("agent_options_auth_empty", false),
            ("agent_options_with_credentials", true),
            // A Codex profile approving `credentials` (its OpenAI key
            // through the key proxy, a custom model provider).
            ("agent_options_codex_credentials", true),
            ("agent_options_model_not_in_models", false),
            ("launch_report_none_not_checked", true),
            ("launch_report_refused_no_key", true),
            // A key found in settings, and the agent's arguments passing
            // `--settings` in any mode (designs/agent-auth.md §1, §2): two
            // refusals.
            ("launch_report_refused_settings_key", true),
            ("launch_report_refused_settings_args", true),
            ("launch_report_credentials_refused_settings_args", true),
            ("launch_report_none_refused_settings_args", true),
            ("launch_report_env_refused_settings_args", true),
            // The `credentials` mode (e2e-encryption.md "The `credentials`
            // launch mode"): its check `key` and its refusals; no
            // `unlocking` (a locked cred agent is refused at once).
            ("launch_report_mode_credentials", true),
            ("launch_report_credentials_refused_no_key", true),
            ("launch_report_credentials_refused_cred_locked", true),
            ("launch_report_credentials_refused_cred_no_grant", true),
            ("launch_report_credentials_refused_cred_integrity", true),
            ("launch_report_credentials_refused_cred_unavailable", true),
            // Codex's arguments that would take it past the key proxy.
            ("launch_report_credentials_refused_codex_args", true),
            ("launch_report_credentials_unlocking", false),
            ("launch_report_refusal_unknown", false),
            ("launch_report_signing_in_choose", true),
            ("launch_report_signing_in_open", true),
            ("launch_report_signing_in_open_codex", true),
            ("launch_report_mode_default", false),
            ("launch_report_refusal_without_refused", false),
            ("launch_report_signing_in_needs_a_sign_in", false),
            ("sign_in_url_host_mismatch", false),
            ("sign_in_url_not_https", false),
            ("sign_in_url_with_userinfo", false),
            ("sign_in_domain_on_no_list", false),
            ("sign_in_kinds_only_in_choose", false),
            ("sign_in_codex_has_no_choose", false),
            ("sign_in_user_code_with_code_required", false),
        ] {
            assert!(
                cases
                    .iter()
                    .any(|c| c["name"] == name && c["valid"] == valid),
                "{name}"
            );
        }
        for case in cases {
            assert_eq!(
                Response::from_data(&case["result"]).is_ok(),
                case["valid"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
        }
    }

    /// The shared correlation vectors: `result_ids` are the derivation's
    /// known answers (host-work-v1 §11.5, "`result_id`"), and each `answers`
    /// case is a request and a result that decodes, with whether the result
    /// answers it: a reply answers its `reply_query` only with the asked
    /// task's `result_id`, and no reply yet always does.
    #[test]
    fn shared_host_work_fixture_answers() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../../../designs/protocol/fixtures/host-work/requests-v1.json"
        ))
        .unwrap();
        let known = fixtures["result_ids"].as_array().unwrap();
        assert!(known.len() >= 2);
        for case in known {
            let task = case["task_id"].as_str().unwrap();
            assert!(is_uuid_v4(task), "{}", case["name"]);
            assert_eq!(
                result_id(task),
                case["result_id"].as_str().unwrap(),
                "{}",
                case["name"]
            );
        }
        let cases = fixtures["answers"].as_array().unwrap();
        for (name, answers) in [
            ("reply_answers_its_task", true),
            ("reply_for_another_task_does_not_answer", false),
            ("null_reply_answers", true),
            ("item_answers_its_task", true),
            ("another_tasks_item_does_not_answer", false),
            // A reply in each state with its task's `result_id`; a reply to
            // a `work_query` and an item to a `reply_query` answer nothing.
            ("reply_publishing_answers_its_task", true),
            ("reply_submitted_answers_its_task", true),
            ("reply_refused_answers_its_task", true),
            ("reply_dropped_answers_its_task", true),
            ("a_reply_does_not_answer_a_work_query", false),
            ("an_item_does_not_answer_a_reply_query", false),
            // Agent workspaces: a list asked for a root or a repo lists
            // only those; a browse result its directory; a deletion its
            // request and workspace; a launch into a workspace by its
            // `request_id`.
            ("workspaces_answer_workspace_list", true),
            ("a_cut_list_answers_workspace_list", true),
            ("a_cut_browse_answers_its_directory", true),
            ("workspaces_of_a_root_answer_it", true),
            ("a_workspace_under_another_root_does_not_answer", false),
            ("workspaces_of_a_repo_answer_it", true),
            ("a_workspace_of_another_repo_does_not_answer", false),
            ("browse_answers_its_directory", true),
            ("browse_answers_the_root_itself", true),
            ("browse_of_another_path_does_not_answer", false),
            ("workspace_deleted_answers_its_request", true),
            (
                "workspace_deleted_of_another_workspace_does_not_answer",
                false,
            ),
            ("a_launch_answers_a_launch_into_a_workspace", true),
            ("workspaces_do_not_answer_workspace_browse", false),
            // Agent options answer their request; a launch's report answers
            // its report request and its sign-in actions, by `request_id`.
            ("agent_options_answer_host_agent_options", true),
            ("agent_options_do_not_answer_host_profiles", false),
            ("profiles_do_not_answer_host_agent_options", false),
            ("a_launch_report_answers_its_report_request", true),
            ("a_launch_report_answers_its_sign_in", true),
            ("a_launch_report_answers_its_sign_in_cancel", true),
            ("a_report_of_another_launch_does_not_answer", false),
            (
                "a_report_of_another_launch_does_not_answer_a_sign_in",
                false,
            ),
            ("a_launch_report_does_not_answer_host_launch", false),
            ("a_launch_answers_a_launch_with_auth_and_model", true),
            // A failed launch's status, its detail with it (Stage 2).
            ("a_failed_launch_with_its_detail_answers_its_query", true),
            ("another_launchs_failure_does_not_answer", false),
            // A `work_interrupt` with `rollback` is answered by the
            // interrupted task's status, as without it (a finished task's
            // included); the rollback task's own answers nothing (its
            // client asks `work_query` for it).
            (
                "the_interrupted_tasks_item_answers_an_interrupt_with_rollback",
                true,
            ),
            (
                "a_finished_tasks_item_answers_an_interrupt_with_rollback",
                true,
            ),
            (
                "the_rollback_tasks_item_does_not_answer_its_interrupt",
                false,
            ),
        ] {
            assert!(
                cases
                    .iter()
                    .any(|c| c["name"] == name && c["answers"] == answers),
                "{name}"
            );
        }
        for case in cases {
            let request = Request::decode(case["request"].to_string().as_bytes())
                .unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
            let response = Response::from_data(&case["result"])
                .unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
            assert_eq!(
                response.answers(&request),
                case["answers"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
        }
    }

    /// The shared `gates` vectors: whether a host whose welcome lists
    /// `features` takes a request (`Request::available_in`, `Attached::send`'s
    /// check before it seals one): its op's feature, and each gated form's
    /// own (`work_interrupt` with `rollback` needs `host.interrupt_rollback`
    /// beside `host.work`; a launch with `auth` or `model`, its own).
    #[test]
    fn shared_host_work_fixture_gates() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../../../designs/protocol/fixtures/host-work/requests-v1.json"
        ))
        .unwrap();
        let cases = fixtures["cases"].as_array().unwrap();
        let gates = fixtures["gates"].as_array().unwrap();
        for (name, available) in [
            ("an_interrupt_needs_host_work", false),
            ("an_interrupt_with_host_work", true),
            ("a_rollback_needs_host_interrupt_rollback", false),
            ("a_rollback_needs_host_work_too", false),
            ("a_rollback_with_both", true),
        ] {
            assert!(
                gates
                    .iter()
                    .any(|g| g["name"] == name && g["available"] == available),
                "{name}"
            );
        }
        for gate in gates {
            let named = cases
                .iter()
                .find(|c| c["name"] == gate["request"])
                .unwrap_or_else(|| panic!("{}: no case {}", gate["name"], gate["request"]));
            let request = Request::decode(named["message"].to_string().as_bytes())
                .unwrap_or_else(|e| panic!("{}: {e}", gate["name"]));
            let features: Vec<String> = serde_json::from_value(gate["features"].clone()).unwrap();
            assert_eq!(
                request.available_in(&features),
                gate["available"].as_bool().unwrap(),
                "{}",
                gate["name"]
            );
        }
    }

    /// `host.agent_options` (designs/agent-auth.md §3): its ops need the
    /// feature, a launch with `auth` or `model` needs it beside
    /// `host.workspaces`, and its results build only when valid.
    #[test]
    fn agent_options_need_their_feature() {
        use super::super::agent_options::{AuthCheck, Refusal, ReportAuth};
        let decode = |fields: &str| {
            Request::decode(
                format!(
                    r#"{{"type":"session","data":{{"v":1,"id":"11111111-1111-4111-8111-111111111111","host":{{"account_id":"account","atem_device_id":"host","host_trust_gen":1}},{fields}}}}}"#
                )
                .as_bytes(),
            )
            .unwrap()
        };
        let launch = r#""op":"host_launch","request_id":"22222222-2222-4222-8222-222222222222","profile_id":"backend","profile_revision":1,"expires_at":1793620800000,"workspace":{"id":"ws-aaaaaaaaaaaa"}"#;
        let workspaces = [WORKSPACES_FEATURE];
        let both = [WORKSPACES_FEATURE, AGENT_OPTIONS_FEATURE];
        let plain = decode(launch);
        assert!(!plain.asks_launch_options() && plain.available_in(&workspaces));
        for extra in [r#","auth":"none""#, r#","model":"opus[1m]""#] {
            let asked = decode(&format!("{launch}{extra}"));
            assert!(asked.asks_launch_options());
            assert!(!asked.available_in(&workspaces));
            assert!(!asked.available_in(&[AGENT_OPTIONS_FEATURE]));
            assert!(asked.available_in(&both));
        }
        let sign_in = decode(
            r#""op":"host_launch_sign_in","request_id":"22222222-2222-4222-8222-222222222222","action":"cancel""#,
        );
        for request in [
            decode(r#""op":"host_agent_options""#),
            decode(
                r#""op":"host_launch_report","request_id":"22222222-2222-4222-8222-222222222222""#,
            ),
            sign_in.clone(),
        ] {
            assert_eq!(request.feature(), AGENT_OPTIONS_FEATURE);
            assert!(request.available_in(&[AGENT_OPTIONS_FEATURE]));
            assert!(!request.available_in(&workspaces));
        }

        let option = AgentOption {
            profile_id: "claude-default".into(),
            profile_revision: 4,
            auth: vec![AuthMode::Oauth, AuthMode::Env],
            model: Some("sonnet".into()),
            models: vec!["sonnet".into(), "opus".into()],
        };
        assert!(agent_options_result(vec![option.clone()]).is_ok());
        for bad in [
            AgentOption {
                auth: vec![],
                ..option.clone()
            },
            AgentOption {
                model: Some("haiku".into()),
                ..option.clone()
            },
        ] {
            assert!(agent_options_result(vec![bad]).is_err());
        }
        let report = LaunchReport {
            request_id: "22222222-2222-4222-8222-222222222222".into(),
            auth: ReportAuth {
                mode: AuthMode::None,
                check: AuthCheck::NotChecked,
            },
            model: None,
            refusal: None,
            sign_in: None,
        };
        assert!(
            launch_report_result(LaunchReport {
                refusal: Some(Refusal::NoKey),
                ..report.clone()
            })
            .is_err()
        );
        let json = result(
            &super::super::new_id(),
            sign_in.id(),
            sign_in.host(),
            &super::super::new_id(),
            "channel",
            launch_report_result(report).unwrap(),
        );
        assert!(
            Response::from_data(&json["data"])
                .unwrap()
                .answers(&sign_in)
        );
    }

    /// A launch's status (agent workspaces, Stage 2): a `detail` only on a
    /// `failed` launch, of a failed resolution's form (never blank, at
    /// most 1024 bytes, no control or Cf character), omitted otherwise,
    /// never `null`; each `launch` result of the vectors reads as it says.
    #[test]
    fn shared_launch_results_carry_a_detail_only_when_failed() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../../../designs/protocol/fixtures/host-work/requests-v1.json"
        ))
        .unwrap();
        let cases: Vec<&Value> = fixtures["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["result"]["result"]["kind"] == "launch")
            .collect();
        for (name, valid) in [
            ("launch_failed", true),
            ("launch_failed_with_its_detail", true),
            ("launch_failed_detail_1024_bytes", true),
            ("launch_failed_detail_1025_bytes", false),
            // Counted in bytes: a two-byte character at the bound.
            ("launch_failed_detail_multibyte_at_1024_bytes", true),
            ("launch_failed_detail_multibyte_over_1024_bytes", false),
            ("launch_failed_detail_control_character", false),
            ("launch_failed_detail_format_character", false),
            ("launch_failed_detail_blank", false),
            ("launch_failed_detail_null", false),
            ("launch_detail_on_a_started_launch", false),
            ("launch_detail_on_a_starting_launch", false),
        ] {
            assert!(
                cases
                    .iter()
                    .any(|c| c["name"] == name && c["valid"] == valid),
                "{name}"
            );
        }
        for case in cases {
            assert_eq!(
                Response::from_data(&case["result"]).is_ok(),
                case["valid"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
        }
        // Built by the host: omitted when absent, kept when failed.
        let mut status = LaunchStatus {
            request_id: super::super::new_id(),
            session_id: "ses-aaaaaaaaaaaa".into(),
            process_gen: super::super::new_id(),
            state: LaunchState::Failed,
            detail: None,
        };
        assert!(status.valid());
        assert!(
            serde_json::to_value(&status)
                .unwrap()
                .get("detail")
                .is_none()
        );
        status.detail = Some("its workspace couldn't be created".into());
        assert!(status.valid());
        status.state = LaunchState::Started;
        assert!(!status.valid());
    }

    #[test]
    fn a_result_answers_only_its_own_request() {
        let request = Request::LaunchQuery {
            v: 1,
            id: super::super::new_id(),
            host: HostTarget {
                account_id: "account".into(),
                atem_device_id: "host".into(),
                host_trust_gen: 1,
            },
            request_id: super::super::new_id(),
        };
        let Request::LaunchQuery { request_id, .. } = &request else {
            unreachable!()
        };
        let body = ResultBody::Launch {
            launch: LaunchStatus {
                request_id: request_id.clone(),
                session_id: "ses-aaaaaaaaaaaa".into(),
                process_gen: super::super::new_id(),
                state: LaunchState::Starting,
                detail: None,
            },
        };
        let json = result(
            &super::super::new_id(),
            request.id(),
            request.host(),
            &super::super::new_id(),
            "channel",
            body,
        );
        let mut response = Response::from_data(&json["data"]).unwrap();
        assert!(response.answers(&request));
        response.re = super::super::new_id();
        assert!(!response.answers(&request));
        response.re = request.id().into();
        response.host.host_trust_gen += 1;
        assert!(!response.answers(&request));
    }

    fn reply_host() -> HostTarget {
        HostTarget {
            account_id: "account".into(),
            atem_device_id: "host".into(),
            host_trust_gen: 1,
        }
    }

    fn reply_query() -> Request {
        Request::ReplyQuery {
            v: 1,
            id: super::super::new_id(),
            host: reply_host(),
            task_id: super::super::new_id(),
        }
    }

    fn reply_answer(request: &Request, reply: Option<ResultReply>) -> Response {
        let json = result(
            &super::super::new_id(),
            request.id(),
            request.host(),
            &super::super::new_id(),
            "channel",
            ResultBody::Reply { reply },
        );
        Response::from_data(&json["data"]).unwrap()
    }

    fn submitted_reply() -> ResultReply {
        let context = ContextSnapshot {
            kind: ContextKind::Vault,
            id: "v-notes:entry".into(),
            version: 2,
            digest: digest(b"the notes"),
            text: "the notes".into(),
        };
        ResultReply {
            result_id: "6ba7b810-9dad-51d1-80b4-00c04fd430c8".into(),
            state: ReplyState::Submitted,
            digest: digest(b"reply"),
            text: "Done: /v2/orders is live".into(),
            context: vec![context],
            submitted_at: Some(1_793_620_800_000),
            dropped: false,
        }
    }

    /// A submitted reply to the task `request` asks about.
    fn reply_for(request: &Request) -> ResultReply {
        ResultReply {
            result_id: result_id(reply_task(request)),
            ..submitted_reply()
        }
    }

    /// `reply_query` names one task, is a `host.reply` request, and has
    /// exactly the fields of `work_query`.
    #[test]
    fn reply_query_names_one_task_under_its_own_feature() {
        let request = reply_query();
        assert_eq!(request.feature(), REPLY_FEATURE);
        assert_eq!(REPLY_FEATURE, "host.reply");
        assert!(!request.is_launch());
        let data = request.to_json()["data"].clone();
        assert_eq!(data["op"], "reply_query");
        assert_eq!(Request::from_data(&data), Ok(request.clone()));
        assert_eq!(
            Request::decode(request.to_json().to_string().as_bytes()),
            Ok(request)
        );
        // A task id: a UUID v4, no more.
        for (field, value) in [
            ("task_id", json!("6ba7b810-9dad-51d1-80b4-00c04fd430c8")),
            ("task_id", json!("6BA7B810-9DAD-41D1-80B4-00C04FD430C8")),
            ("task_id", json!("not a uuid")),
            ("extra", json!(1)),
            ("result_id", json!("6ba7b810-9dad-51d1-80b4-00c04fd430c8")),
        ] {
            let mut bad = data.clone();
            bad[field] = value;
            assert!(Request::from_data(&bad).is_err(), "{bad}");
        }
        let mut missing = data;
        missing.as_object_mut().unwrap().remove("task_id");
        assert!(Request::from_data(&missing).is_err());
    }

    #[test]
    fn a_reply_result_round_trips_in_every_state_and_answers_only_its_query() {
        let request = reply_query();
        let none = reply_answer(&request, None);
        assert!(none.answers(&request));
        assert_eq!(
            serde_json::to_value(&none.result).unwrap(),
            json!({"kind":"reply","reply":null})
        );
        let mut reply = reply_for(&request);
        let submitted = reply_answer(&request, Some(reply.clone()));
        assert!(submitted.answers(&request));
        let wire = serde_json::to_value(&submitted.result).unwrap();
        assert_eq!(wire["kind"], "reply");
        assert_eq!(wire["reply"]["state"], "submitted");
        assert_eq!(wire["reply"]["submitted_at"], 1_793_620_800_000u64);
        assert_eq!(wire["reply"]["context"][0]["kind"], "vault");
        assert_eq!(
            serde_json::from_value::<ResultBody>(wire).unwrap(),
            submitted.result
        );
        // Dropped once its task settled a day past its deadline: the same
        // reply, without its text and context.
        let mut dropped = reply_for(&request);
        dropped.text.clear();
        dropped.context.clear();
        dropped.dropped = true;
        let answer = reply_answer(&request, Some(dropped.clone()));
        assert!(answer.answers(&request));
        let wire = serde_json::to_value(&answer.result).unwrap();
        assert_eq!(wire["reply"]["dropped"], true);
        assert_eq!(wire["reply"]["text"], "");
        assert_eq!(wire["reply"]["context"], json!([]));
        assert_eq!(wire["reply"]["digest"], json!(reply.digest));
        assert_eq!(wire["reply"]["submitted_at"], 1_793_620_800_000u64);
        // Not yet submitted: no time and no context.
        for state in [ReplyState::Publishing, ReplyState::Refused] {
            reply.state = state;
            reply.submitted_at = None;
            reply.context = vec![];
            assert!(reply_answer(&request, Some(reply.clone())).answers(&request));
        }
        // Only a reply query is answered by a reply, and only its own.
        assert!(!submitted.answers(&work_query(&request, &super::super::new_id())));
        let other = reply_query();
        assert!(!submitted.answers(&other));
    }

    #[test]
    fn a_reply_result_that_breaks_a_bound_is_not_a_result() {
        let request = reply_query();
        let build = |edit: &dyn Fn(&mut ResultReply)| {
            let mut reply = submitted_reply();
            edit(&mut reply);
            let json = result(
                &super::super::new_id(),
                request.id(),
                request.host(),
                &super::super::new_id(),
                "channel",
                ResultBody::Reply { reply: Some(reply) },
            );
            Response::from_data(&json["data"])
        };
        assert!(build(&|_| {}).is_ok());
        let cases: [(&str, &dyn Fn(&mut ResultReply)); 12] = [
            ("result id is not a UUID", &|r| r.result_id = "x".into()),
            ("result id is a v4", &|r| {
                r.result_id = super::super::new_id()
            }),
            ("digest", &|r| r.digest = "abc".into()),
            ("text too long", &|r| {
                r.text = "x".repeat(MAX_REPLY_TEXT_BYTES + 1)
            }),
            ("control character", &|r| r.text = "bell \u{7}".into()),
            ("NUL", &|r| r.text = "a\0b".into()),
            ("nine context snapshots", &|r| {
                r.context = vec![r.context[0].clone(); 9]
            }),
            ("a result snapshot is never remote context", &|r| {
                r.context[0].kind = ContextKind::Result
            }),
            ("submitted without a time", &|r| r.submitted_at = None),
            ("a time on a reply that is not submitted", &|r| {
                r.state = ReplyState::Publishing;
                r.context = vec![];
            }),
            ("dropped, with its text", &|r| {
                r.dropped = true;
                r.context = vec![];
            }),
            ("dropped, with its context", &|r| {
                r.dropped = true;
                r.text.clear();
            }),
        ];
        for (name, edit) in cases {
            assert!(build(edit).is_err(), "{name}");
        }
        // Context only comes with a submitted reply.
        assert!(
            build(&|r| {
                r.state = ReplyState::Refused;
                r.submitted_at = None;
            })
            .is_err()
        );
        assert!(
            build(&|r| {
                r.dropped = true;
                r.text.clear();
                r.context = vec![];
            })
            .is_ok()
        );
        // The longest text the host accepts, and tabs and newlines.
        assert!(build(&|r| r.text = "a\tb\nc".repeat(2_000)).is_ok());
        assert!(build(&|r| r.text = "x".repeat(MAX_REPLY_TEXT_BYTES)).is_ok());
    }

    /// `work_query` of `task_id` under `request`'s id and host.
    fn work_query(request: &Request, task_id: &str) -> Request {
        Request::Item(items::Request::work_query(
            request.id(),
            request.host(),
            task_id,
        ))
    }

    fn reply_task(request: &Request) -> &str {
        match request {
            Request::ReplyQuery { task_id, .. } => task_id,
            _ => panic!("not a reply query"),
        }
    }

    /// A reply answers a `reply_query` only when its `result_id` is the
    /// one derivation from the task the query asked about (host-work-v1
    /// §11.5, "`result_id`"; Astation's SDK point 1 of 2026-11-07): a
    /// reply naming another task's, or no task's, doesn't answer it, in
    /// any state, dropped included.
    #[test]
    fn a_reply_for_another_task_does_not_answer() {
        let request = reply_query();
        let reply = reply_for(&request);
        assert!(reply_answer(&request, Some(reply.clone())).answers(&request));
        for (what, other) in [
            ("another task's", result_id(&super::super::new_id())),
            ("no task's", "6ba7b810-9dad-51d1-80b4-00c04fd430c8".into()),
        ] {
            let mut wrong = reply.clone();
            wrong.result_id = other;
            // A result by itself: it decodes, and then answers nothing.
            let answer = reply_answer(&request, Some(wrong.clone()));
            assert!(!answer.answers(&request), "{what}");
            wrong.text.clear();
            wrong.context.clear();
            wrong.dropped = true;
            assert!(
                !reply_answer(&request, Some(wrong.clone())).answers(&request),
                "{what}, dropped"
            );
            wrong.dropped = false;
            wrong.state = ReplyState::Publishing;
            wrong.submitted_at = None;
            assert!(
                !reply_answer(&request, Some(wrong)).answers(&request),
                "{what}, publishing"
            );
        }
    }

    /// No reply yet (`null`) answers its query as before: there is no
    /// `result_id` to check.
    #[test]
    fn a_null_reply_still_answers() {
        let request = reply_query();
        let none = reply_answer(&request, None);
        assert!(none.answers(&request));
        // Only its own query.
        assert!(!none.answers(&reply_query()));
        assert!(!none.answers(&work_query(&request, reply_task(&request))));
    }

    /// The derivation, `UUIDv5(NAMESPACE_OID, "result:" + task_id)`, with
    /// host-work-v1 §11.5's known answer.
    #[test]
    fn result_id_is_the_uuid_v5_of_the_task() {
        assert_eq!(
            result_id("22222222-2222-4222-8222-222222222222"),
            "005c9723-949b-57f6-bfb1-db9b896dcfed"
        );
        let task = super::super::new_id();
        assert!(is_uuid_v5(&result_id(&task)));
        assert_eq!(result_id(&task), result_id(&task));
        assert_ne!(result_id(&task), result_id(&super::super::new_id()));
    }

    #[test]
    fn launch_is_strict_and_never_accepts_remote_commands_or_environment() {
        let request = Request::Launch {
            v: 1,
            id: super::super::new_id(),
            host: HostTarget {
                account_id: "account".into(),
                atem_device_id: "host".into(),
                host_trust_gen: 1,
            },
            request_id: super::super::new_id(),
            profile_id: "backend".into(),
            profile_revision: 1,
            expires_at: 100,
            workspace: WorkspaceSpec::Id {
                id: "ws-abcdefgh2345".into(),
            },
            auth: None,
            model: None,
            group_id: None,
        };
        let mut data = request.to_json()["data"].clone();
        assert_eq!(Request::from_data(&data), Ok(request));
        data["env"] = json!({"API_KEY":"secret"});
        assert!(Request::from_data(&data).is_err());
        data.as_object_mut().unwrap().remove("env");
        data["command"] = json!("sh -c evil");
        assert!(Request::from_data(&data).is_err());
        data.as_object_mut().unwrap().remove("command");
        assert!(Request::from_data(&data).is_ok());
        // A workspace names no command either, and is required.
        data["workspace"] = json!({"create": {"repo": "h/p", "ref": {"branch": "main"},
            "command": "sh -c evil"}});
        assert!(Request::from_data(&data).is_err());
        data["workspace"] = json!({"create": {"url": "git@evil:x"}});
        assert!(Request::from_data(&data).is_err());
        data.as_object_mut().unwrap().remove("workspace");
        assert!(Request::from_data(&data).is_err());
    }

    #[test]
    fn context_versions_are_immutable_and_content_is_digest_bound() {
        let mut snapshot = ContextSnapshot {
            kind: ContextKind::Vault,
            id: "v-contract".into(),
            version: 1,
            text: "API contract".into(),
            digest: digest(b"API contract"),
        };
        assert!(snapshot.valid());
        snapshot.text.push('!');
        assert!(!snapshot.valid());
        snapshot.digest = digest(snapshot.text.as_bytes());
        snapshot.version = 0;
        assert!(!snapshot.valid());
    }

    /// A task's bounds, and that its target names the host asked.
    #[test]
    fn a_task_obeys_its_bounds() {
        let host = reply_host();
        let task = |prompt: &str| WorkTask {
            task_id: super::super::new_id(),
            workflow_id: super::super::new_id(),
            target: items::Target::new(
                host.clone(),
                items::Aim::Group {
                    group_id: super::super::new_id(),
                    repo: None,
                    session: None,
                },
            )
            .unwrap(),
            expires_at: 1,
            prompt: prompt.into(),
            context: vec![],
            attachments: vec![],
            mark: None,
        };
        assert!(task("work").valid(&host));
        let mut derived = task("work");
        derived.task_id = "6ba7b810-9dad-51d1-80b4-00c04fd430c8".into();
        assert!(!derived.valid(&host), "a task id is a UUID v4");
        let other = HostTarget {
            host_trust_gen: 2,
            ..host.clone()
        };
        assert!(!task("work").valid(&other), "another host's");
        assert!(!task("bell \u{7}").valid(&host));
        assert!(!task(&"x".repeat(33_000)).valid(&host));
        let mut context = task("work");
        let text = "y".repeat(40_000);
        context.context = vec![ContextSnapshot {
            kind: ContextKind::Vault,
            id: "v-big:1".into(),
            version: 1,
            digest: digest(text.as_bytes()),
            text,
        }];
        assert!(
            !context.valid(&host),
            "prompt and context share the 32 KiB bound"
        );
    }

    // ── an item's requests and its status (designs/messages-and-tasks.md §4.2) ──

    fn item_answer(request: &Request, id: &str, kind: items::Kind) -> Response {
        let item = items::Item::new(id, kind, items::Status::Delivered, None, 1, 1).unwrap();
        let json = result(
            &super::super::new_id(),
            request.id(),
            request.host(),
            &super::super::new_id(),
            "channel",
            ResultBody::Item { item },
        );
        Response::from_data(&json["data"]).unwrap()
    }

    /// `work_query`, `work_cancel` and `work_interrupt` are the items
    /// module's, read with the other host-work requests and sent as they
    /// are; `work_enqueue` and each of them is answered by the named task's
    /// status, and by nothing else.
    #[test]
    fn a_tasks_requests_are_answered_by_its_item() {
        let (host, id) = (reply_host(), super::super::new_id());
        let task = super::super::new_id();
        let rollback = super::super::new_id();
        for request in [
            items::Request::work_query(&id, &host, &task),
            items::Request::work_cancel(&id, &host, &task),
            items::Request::work_interrupt(&id, &host, &task, None),
            items::Request::work_interrupt(&id, &host, &task, Some(&rollback)),
        ] {
            let asked = Request::Item(request.clone());
            assert_eq!(asked.to_json(), request.to_json());
            assert_eq!(
                Request::from_data(&asked.to_json()["data"]),
                Ok(asked.clone())
            );
            assert_eq!(asked.feature(), WORK_FEATURE);
            let rolls_back = matches!(
                request,
                items::Request::WorkInterrupt {
                    rollback: Some(_),
                    ..
                }
            );
            assert_eq!(asked.available_in(&[WORK_FEATURE]), !rolls_back);
            assert!(asked.available_in(&[WORK_FEATURE, INTERRUPT_ROLLBACK_FEATURE]));
            assert!(!asked.available_in(&[INTERRUPT_ROLLBACK_FEATURE]));
            assert!(item_answer(&asked, &task, items::Kind::Task).answers(&asked));
            assert!(!item_answer(&asked, &rollback, items::Kind::Task).answers(&asked));
            assert!(!reply_answer(&asked, None).answers(&asked));
        }
        // An item op this reader takes is refused when a field isn't right.
        let mut data = items::Request::work_query(&id, &host, &task).to_json()["data"].clone();
        data["extra"] = json!(1);
        assert_eq!(Request::from_data(&data), Err("invalid_request"));
    }

    /// `work_interrupt`'s `rollback`: the rollback task's fresh UUID v4,
    /// never the interrupted task's; it is sent only to a host listing both
    /// `host.work` and `host.interrupt_rollback`.
    #[test]
    fn work_interrupt_with_rollback() {
        assert_eq!(INTERRUPT_ROLLBACK_FEATURE, "host.interrupt_rollback");
        assert!(interrupt_rollback_allowed(&[
            WORK_FEATURE,
            INTERRUPT_ROLLBACK_FEATURE
        ]));
        assert!(!interrupt_rollback_allowed(&[WORK_FEATURE]));
        assert!(!interrupt_rollback_allowed(&[INTERRUPT_ROLLBACK_FEATURE]));
        let (host, id) = (reply_host(), super::super::new_id());
        let task = super::super::new_id();
        let data = |rollback: &str| {
            json!({
                "v": 1, "id": id, "host": host, "op": "work_interrupt",
                "task_id": task, "rollback": {"task_id": rollback},
            })
        };
        assert!(Request::from_data(&data(&super::super::new_id())).is_ok());
        assert_eq!(Request::from_data(&data(&task)), Err("invalid_request"));
        assert_eq!(
            Request::from_data(&data(&result_id(&task))),
            Err("invalid_request"),
            "a UUID v5"
        );
    }

    const SES_A: &str = "ses-aaaaaaaaaaaa";
    const SES_B: &str = "ses-bbbbbbbbbbbb";
    const GEN_A: &str = "22222222-2222-4222-8222-222222222222";

    // ---------------------------------------------------- agent workspaces

    const WS_A: &str = "ws-aaaaaaaaaaaa";
    const WS_B: &str = "ws-bbbbbbbbbbbb";
    const REPO: &str = "github.com/agora-build/atem";

    fn launch_into(workspace: WorkspaceSpec) -> Request {
        Request::Launch {
            v: 1,
            id: super::super::new_id(),
            host: reply_host(),
            request_id: super::super::new_id(),
            profile_id: "backend".into(),
            profile_revision: 1,
            expires_at: 1_793_620_800_000,
            workspace,
            auth: None,
            model: None,
            group_id: None,
        }
    }

    fn workspace_list(root: Option<&str>, repo: Option<&str>) -> Request {
        Request::WorkspaceList {
            v: 1,
            id: super::super::new_id(),
            host: reply_host(),
            root: root.map(str::to_owned),
            repo: repo.map(str::to_owned),
        }
    }

    fn workspace_browse(root: &str, path: &str) -> Request {
        Request::WorkspaceBrowse {
            v: 1,
            id: super::super::new_id(),
            host: reply_host(),
            root: root.into(),
            path: path.into(),
        }
    }

    fn workspace_delete(workspace_id: &str, discard: Option<bool>) -> Request {
        Request::WorkspaceDelete {
            v: 1,
            id: super::super::new_id(),
            host: reply_host(),
            request_id: super::super::new_id(),
            workspace_id: workspace_id.into(),
            discard,
        }
    }

    fn answer(request: &Request, body: ResultBody) -> Result<Response, &'static str> {
        let json = result(
            &super::super::new_id(),
            request.id(),
            request.host(),
            &super::super::new_id(),
            "channel",
            body,
        );
        Response::from_data(&json["data"])
    }

    fn info(id: &str, root: &str, repo: &str) -> WorkspaceInfo {
        WorkspaceInfo {
            id: id.into(),
            root: root.into(),
            path: "atem".into(),
            kind: workspace::WorkspaceKind::Existing,
            repo: repo.into(),
            state: workspace::WorkspaceState::Ready,
            git_ref: None,
            branch: None,
            sessions: vec![],
            last_used: 1_793_620_800_000,
            dirty: false,
            unpushed: false,
            reason: None,
        }
    }

    fn browse_entry(name: &str) -> BrowseEntry {
        BrowseEntry {
            name: name.into(),
            git: false,
            repo: None,
            workspace_id: None,
            in_use: false,
        }
    }

    /// `host_launch` and the three workspace requests are `host.workspaces`
    /// requests (`host_launch` needs its `workspace`); each round-trips and
    /// is read strictly.
    #[test]
    fn workspace_requests_are_host_workspaces_and_strict() {
        assert_eq!(WORKSPACES_FEATURE, "host.workspaces");
        let requests = [
            launch_into(WorkspaceSpec::Id { id: WS_A.into() }),
            launch_into(WorkspaceSpec::Path(workspace::RootPath {
                root: "~/Dev".into(),
                path: "atem".into(),
            })),
            launch_into(WorkspaceSpec::Create {
                create: workspace::CreateSpec {
                    repo: Some(REPO.into()),
                    git_ref: Some(workspace::RefName::Branch("main".into())),
                    branch: Some("fix/login".into()),
                    ..workspace::CreateSpec::default()
                },
            }),
            workspace_list(None, None),
            workspace_list(Some("~/Dev"), Some(REPO)),
            workspace_browse("~/Dev", ""),
            workspace_browse("~/Dev", "repos/agora"),
            workspace_delete(WS_B, None),
            workspace_delete(WS_B, Some(true)),
        ];
        for request in requests {
            assert_eq!(request.feature(), WORKSPACES_FEATURE, "{request:?}");
            let data = request.to_json()["data"].clone();
            assert_eq!(Request::from_data(&data), Ok(request.clone()));
            assert_eq!(
                Request::decode(request.to_json().to_string().as_bytes()),
                Ok(request)
            );
        }
        // `host_launch_query` and `host_profiles` stay `host.launch`'s.
        let query = Request::LaunchQuery {
            v: 1,
            id: super::super::new_id(),
            host: reply_host(),
            request_id: super::super::new_id(),
        };
        assert_eq!(query.feature(), LAUNCH_FEATURE);
        let list = workspace_list(None, None);
        assert_eq!(
            list.to_json()["data"],
            json!({"v": 1, "id": list.id(), "host": reply_host(), "op": "workspace_list"})
        );
        let delete = workspace_delete(WS_B, None);
        assert!(
            !delete.to_json()["data"]
                .as_object()
                .unwrap()
                .contains_key("discard")
        );
        // Refused as read.
        let refused = |request: Request, edit: &dyn Fn(&mut Value)| {
            let mut data = request.to_json()["data"].clone();
            edit(&mut data);
            Request::from_data(&data).is_err()
        };
        let launch = || launch_into(WorkspaceSpec::Id { id: WS_A.into() });
        for (what, edit) in [
            (
                "no workspace",
                (|d: &mut Value| {
                    d.as_object_mut().unwrap().remove("workspace");
                }) as fn(&mut Value),
            ),
            ("a null workspace", |d| d["workspace"] = Value::Null),
            ("an id and a path", |d| {
                d["workspace"] = json!({"id": WS_A, "root": "~/Dev", "path": "a"})
            }),
            ("a session id", |d| {
                d["workspace"] = json!({"id": "ses-aaaaaaaaaaaa"})
            }),
            ("the root itself", |d| {
                d["workspace"] = json!({"root": "~/Dev", "path": ""})
            }),
            ("a path out of the root", |d| {
                d["workspace"] = json!({"root": "~/Dev", "path": "../etc"})
            }),
            ("an absolute path", |d| {
                d["workspace"] = json!({"root": "~/Dev", "path": "/etc"})
            }),
            ("the root itself, by another name", |d| {
                d["workspace"] = json!({"root": "~/Dev", "path": "."})
            }),
            ("a . component", |d| {
                d["workspace"] = json!({"root": "~/Dev", "path": "atem/."})
            }),
            ("a hidden directory", |d| {
                d["workspace"] = json!({"root": "~", "path": ".ssh"})
            }),
            ("a control character", |d| {
                d["workspace"] = json!({"root": "~/Dev", "path": "a\u{1b}[2J"})
            }),
            (
                "a name with a path",
                |d| d["workspace"] = json!({"create": {"root": "~/Dev", "path": "a", "name": "a"}}),
            ),
            ("a ref without a repo", |d| {
                d["workspace"] = json!({"create": {"ref": {"branch": "main"}}})
            }),
            (
                "a commit",
                |d| d["workspace"] = json!({"create": {"repo": REPO, "ref": {"commit": "abc"}}}),
            ),
            ("a clone url", |d| {
                d["workspace"] = json!({"create": {"repo": REPO, "ref": {"branch": "main"},
                    "url": "git@evil.example:x.git"}})
            }),
            ("a null in create", |d| {
                d["workspace"] = json!({"create": {"name": null}})
            }),
        ] {
            assert!(refused(launch(), &edit), "{what}");
        }
        for (what, request, edit) in [
            (
                "a null root",
                workspace_list(None, None),
                (|d: &mut Value| d["root"] = Value::Null) as fn(&mut Value),
            ),
            ("an empty repo", workspace_list(None, None), |d| {
                d["repo"] = json!("")
            }),
            ("a path to list", workspace_list(None, None), |d| {
                d["path"] = json!("a")
            }),
            ("no path", workspace_browse("~/Dev", ""), |d| {
                d.as_object_mut().unwrap().remove("path");
            }),
            (
                "a path out of the root",
                workspace_browse("~/Dev", ""),
                |d| d["path"] = json!(".."),
            ),
            ("an empty root", workspace_browse("~/Dev", ""), |d| {
                d["root"] = json!("")
            }),
            (
                "the root by another name",
                workspace_browse("~/Dev", ""),
                |d| d["path"] = json!("."),
            ),
            ("a hidden directory", workspace_browse("~/Dev", ""), |d| {
                d["path"] = json!("repos/.git")
            }),
            ("a control character", workspace_browse("~/Dev", ""), |d| {
                d["path"] = json!("a\nb")
            }),
            ("discard false", workspace_delete(WS_B, None), |d| {
                d["discard"] = json!(false)
            }),
            ("discard null", workspace_delete(WS_B, None), |d| {
                d["discard"] = Value::Null
            }),
            ("a session id", workspace_delete(WS_B, None), |d| {
                d["workspace_id"] = json!("ses-bbbbbbbbbbbb")
            }),
            (
                "a request id that is no UUID v4",
                workspace_delete(WS_B, None),
                |d| d["request_id"] = json!("delete-1"),
            ),
            ("v 2", workspace_delete(WS_B, None), |d| d["v"] = json!(2)),
        ] {
            assert!(refused(request, &edit), "{what}");
        }
    }

    /// The workspace results read only as their shapes, and answer only
    /// their own request: a list asked for a root or a repo lists only
    /// those (Atem's reading); a browse result names the directory asked; a
    /// deletion the request and workspace asked.
    #[test]
    fn workspace_results_answer_their_requests() {
        let roots = vec!["~/Dev".to_string(), "~/atem-workspaces".to_string()];
        let repos = vec![RepoBound {
            repo: REPO.into(),
            refs: vec!["main".into(), "release/*".into()],
        }];
        let a = info(WS_A, "~/Dev", REPO);
        let b = info(WS_B, "~/atem-workspaces", "local:notes");
        let body = |listed: Vec<WorkspaceInfo>| ResultBody::Workspaces {
            roots: roots.clone(),
            repos: repos.clone(),
            workspaces: listed,
            more: false,
        };
        let all = workspace_list(None, None);
        let wire = serde_json::to_value(body(vec![a.clone(), b.clone()])).unwrap();
        assert_eq!(wire["kind"], "workspaces");
        assert_eq!(
            wire["repos"][0],
            json!({"repo": REPO, "refs": ["main", "release/*"]})
        );
        assert!(
            answer(&all, body(vec![a.clone(), b.clone()]))
                .unwrap()
                .answers(&all)
        );
        let by_root = workspace_list(Some("~/Dev"), None);
        assert!(
            answer(&by_root, body(vec![a.clone()]))
                .unwrap()
                .answers(&by_root)
        );
        assert!(
            !answer(&by_root, body(vec![a.clone(), b.clone()]))
                .unwrap()
                .answers(&by_root)
        );
        let by_repo = workspace_list(None, Some("local:notes"));
        assert!(
            answer(&by_repo, body(vec![b.clone()]))
                .unwrap()
                .answers(&by_repo)
        );
        assert!(
            !answer(&by_repo, body(vec![a.clone()]))
                .unwrap()
                .answers(&by_repo)
        );
        assert!(answer(&by_repo, body(vec![])).unwrap().answers(&by_repo));
        // A repo is one repo in any capitals; a folder's name keeps its case.
        let spelled = info(WS_A, "~/Dev", "github.com/Agora-Build/Atem");
        for (asked, answered) in [
            (REPO, true),
            ("github.com/Agora-Build/Atem", true),
            ("github.com/agora-build/other", false),
        ] {
            let by = workspace_list(None, Some(asked));
            let listed = answer(&by, body(vec![spelled.clone()])).unwrap();
            assert_eq!(listed.answers(&by), answered, "{asked}");
        }
        let by_folder = workspace_list(None, Some("local:Notes"));
        assert!(
            !answer(&by_folder, body(vec![b.clone()]))
                .unwrap()
                .answers(&by_folder)
        );
        // Out of order or twice: no result.
        assert!(answer(&all, body(vec![b.clone(), a.clone()])).is_err());
        assert!(answer(&all, body(vec![a.clone(), a.clone()])).is_err());
        // `more` (required, never `null`) only with a full list.
        assert_eq!(wire["more"], false);
        let short_with_more = ResultBody::Workspaces {
            roots: roots.clone(),
            repos: repos.clone(),
            workspaces: vec![a.clone()],
            more: true,
        };
        assert!(answer(&all, short_with_more).is_err());
        for edit in [
            (|r: &mut Value| {
                r.as_object_mut().unwrap().remove("more");
            }) as fn(&mut Value),
            |r| r["more"] = Value::Null,
            |r| r["more"] = json!("false"),
        ] {
            let mut wire = result(
                &super::super::new_id(),
                all.id(),
                all.host(),
                &super::super::new_id(),
                "channel",
                body(vec![a.clone()]),
            );
            edit(&mut wire["data"]["result"]);
            assert!(Response::from_data(&wire["data"]).is_err());
        }

        let browse = workspace_browse("~/Dev", "repos");
        let entries = vec![browse_entry("Notes"), browse_entry("atem")];
        let listing = |root: &str, path: &str| ResultBody::Browse {
            root: root.into(),
            path: path.into(),
            entries: entries.clone(),
            more: false,
        };
        let wire = serde_json::to_value(listing("~/Dev", "repos")).unwrap();
        assert_eq!(
            wire,
            json!({"kind": "browse", "root": "~/Dev", "path": "repos", "entries": [
                {"name": "Notes", "git": false, "in_use": false},
                {"name": "atem", "git": false, "in_use": false}], "more": false})
        );
        assert!(
            answer(
                &browse,
                ResultBody::Browse {
                    root: "~/Dev".into(),
                    path: "repos".into(),
                    entries: entries.clone(),
                    more: true,
                }
            )
            .is_err(),
            "more without a full list"
        );
        // The browse result echoes a request's path: no hidden or `.`
        // component.
        assert!(answer(&browse, listing("~/Dev", "repos/.git")).is_err());
        assert!(answer(&browse, listing("~/Dev", ".")).is_err());
        assert!(
            answer(&browse, listing("~/Dev", "repos"))
                .unwrap()
                .answers(&browse)
        );
        assert!(
            !answer(&browse, listing("~/Dev", ""))
                .unwrap()
                .answers(&browse)
        );
        assert!(
            !answer(&browse, listing("/srv", "repos"))
                .unwrap()
                .answers(&browse)
        );
        assert!(answer(&browse, listing("~/Dev", "../x")).is_err());

        let delete = workspace_delete(WS_B, Some(true));
        let Request::WorkspaceDelete { request_id, .. } = &delete else {
            unreachable!()
        };
        let deleted = |request_id: &str, workspace_id: &str| ResultBody::WorkspaceDeleted {
            request_id: request_id.into(),
            workspace_id: workspace_id.into(),
        };
        assert_eq!(
            serde_json::to_value(deleted(request_id, WS_B)).unwrap(),
            json!({"kind": "workspace_deleted", "request_id": request_id, "workspace_id": WS_B})
        );
        assert!(
            answer(&delete, deleted(request_id, WS_B))
                .unwrap()
                .answers(&delete)
        );
        assert!(
            !answer(&delete, deleted(request_id, WS_A))
                .unwrap()
                .answers(&delete)
        );
        assert!(
            !answer(&delete, deleted(&super::super::new_id(), WS_B))
                .unwrap()
                .answers(&delete)
        );
        assert!(answer(&delete, deleted(request_id, "ses-bbbbbbbbbbbb")).is_err());

        // A launch into a workspace is answered by its launch status, as
        // before.
        let launch = launch_into(WorkspaceSpec::Create {
            create: workspace::CreateSpec::default(),
        });
        let Request::Launch { request_id, .. } = &launch else {
            unreachable!()
        };
        let status = ResultBody::Launch {
            launch: LaunchStatus {
                request_id: request_id.clone(),
                session_id: SES_A.into(),
                process_gen: GEN_A.into(),
                state: LaunchState::Starting,
                detail: None,
            },
        };
        assert!(answer(&launch, status).unwrap().answers(&launch));

        // Each answers nothing else.
        let listed = answer(&all, body(vec![])).unwrap();
        let browsed = answer(&browse, listing("~/Dev", "repos")).unwrap();
        for (response, request) in [
            (&listed, &browse),
            (&listed, &delete),
            (&listed, &launch),
            (&browsed, &all),
        ] {
            let mut response = response.clone();
            response.re = request.id().into();
            assert!(!response.answers(request), "{request:?}");
        }
    }

    /// The host's builders sort what they found and refuse what no reader
    /// takes.
    #[test]
    fn the_workspace_builders_sort_and_refuse_what_no_reader_takes() {
        let roots = vec!["~/Dev".to_string(), "/srv/work".to_string()];
        let repo = |repo: &str| RepoBound {
            repo: repo.into(),
            refs: vec!["*".into()],
        };
        let mut b = info(WS_B, "~/Dev", REPO);
        b.sessions = vec![SES_B.into(), SES_A.into()];
        let built = workspaces_result(
            roots.clone(),
            vec![repo("h/Z"), repo("h/a")],
            vec![b, info(WS_A, "~/Dev", REPO)],
            false,
        )
        .unwrap();
        let ResultBody::Workspaces {
            roots: kept,
            repos,
            workspaces,
            more,
        } = &built
        else {
            panic!("workspaces")
        };
        assert_eq!(kept, &roots, "the roots in the host's order");
        assert_eq!(repos[0].repo, "h/a");
        assert_eq!(workspaces[0].id, WS_A);
        assert_eq!(workspaces[1].sessions, [SES_A, SES_B]);
        assert!(!more);
        let all = workspace_list(None, None);
        assert!(answer(&all, built).unwrap().answers(&all));
        let full = |n: usize| -> Vec<WorkspaceInfo> {
            (0..n)
                .map(|i| {
                    let id = format!(
                        "ws-aaaaaaaaaa{}{}",
                        (b'a' + (i / 26) as u8) as char,
                        (b'a' + (i % 26) as u8) as char
                    );
                    info(&id, "~/Dev", REPO)
                })
                .collect()
        };
        let cut = workspaces_result(vec![], vec![], full(workspace::MAX_LIST), true).unwrap();
        assert!(answer(&all, cut).unwrap().answers(&all));
        assert_eq!(
            workspaces_result(vec![], vec![], full(workspace::MAX_LIST - 1), true),
            Err("invalid host work result"),
            "more without a full list"
        );
        for (roots, repos, listed) in [
            (
                vec!["~/Dev".to_string(), "~/Dev".to_string()],
                vec![],
                vec![],
            ),
            (vec![], vec![repo("h/a"), repo("h/a")], vec![]),
            (
                vec![],
                vec![],
                vec![info(WS_A, "~/Dev", REPO), info(WS_A, "~/Dev", REPO)],
            ),
            (
                vec![],
                vec![],
                vec![WorkspaceInfo {
                    state: workspace::WorkspaceState::Failed,
                    ..info(WS_A, "~/Dev", REPO)
                }],
            ),
            (
                vec![],
                vec![],
                (0..=workspace::MAX_LIST)
                    .map(|i| {
                        let id = format!(
                            "ws-aaaaaaaaaa{}{}",
                            (b'a' + (i / 26) as u8) as char,
                            (b'a' + (i % 26) as u8) as char
                        );
                        info(&id, "~/Dev", REPO)
                    })
                    .collect(),
            ),
        ] {
            assert_eq!(
                workspaces_result(roots, repos, listed, false),
                Err("invalid host work result")
            );
        }
        let built = browse_result(
            "~/Dev".into(),
            String::new(),
            vec![browse_entry("b"), browse_entry("B"), browse_entry("a")],
            false,
        )
        .unwrap();
        let ResultBody::Browse { entries, .. } = &built else {
            panic!("browse")
        };
        assert_eq!(
            entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            ["B", "a", "b"]
        );
        let browse = workspace_browse("~/Dev", "");
        assert!(answer(&browse, built).unwrap().answers(&browse));
        let names = |n: usize| -> Vec<BrowseEntry> {
            (0..n).map(|i| browse_entry(&format!("d{i:03}"))).collect()
        };
        let cut = browse_result(
            "~/Dev".into(),
            String::new(),
            names(workspace::MAX_BROWSE),
            true,
        )
        .unwrap();
        assert!(answer(&browse, cut).unwrap().answers(&browse));
        assert_eq!(
            browse_result("~/Dev".into(), String::new(), names(3), true),
            Err("invalid host work result"),
            "more without a full list"
        );
        for (root, path, entries) in [
            ("~/Dev", "", vec![browse_entry("a"), browse_entry("a")]),
            ("~/Dev", "", vec![browse_entry(".git")]),
            ("~/Dev", "", vec![browse_entry("a\x1bb")]),
            ("~/Dev", "../x", vec![]),
            ("~/Dev", ".hidden", vec![]),
            ("", "", vec![]),
            (
                "~/Dev",
                "",
                (0..=workspace::MAX_BROWSE)
                    .map(|i| browse_entry(&format!("d{i:03}")))
                    .collect(),
            ),
        ] {
            assert_eq!(
                browse_result(root.into(), path.into(), entries, false),
                Err("invalid host work result")
            );
        }
    }

    /// The contract texts of a `work_interrupt` refused for its `rollback`
    /// part (`requests-v1.json`'s `rollback_refusals`, host-work-v1 §11.2;
    /// agreed with Astation, #120 7808168877): each case's verdict is
    /// [`rollback_refused`]'s, the host's own texts are the prefix and these
    /// constants ([`rollback_refusal`]), and every detail fits a session
    /// error's.
    #[test]
    fn the_rollback_refusals_are_the_contract_texts() {
        assert_eq!(ROLLBACK_REFUSED_PREFIX, "rollback task refused: ");
        assert_eq!(
            ROLLBACK_OF_A_ROLLBACK,
            "a rollback task can't be rolled back"
        );
        assert_eq!(ALREADY_ROLLED_BACK, "the task already has a rollback task");
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../../../designs/protocol/fixtures/host-work/requests-v1.json"
        ))
        .unwrap();
        let cases = fixtures["rollback_refusals"].as_array().unwrap();
        assert_eq!(cases.len(), 9);
        let detail_of = |name: &str| {
            cases.iter().find(|c| c["name"] == name).unwrap()["detail"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        assert_eq!(
            detail_of("rollback_of_a_rollback"),
            rollback_refusal(ROLLBACK_OF_A_ROLLBACK)
        );
        assert_eq!(
            detail_of("already_rolled_back"),
            rollback_refusal(ALREADY_ROLLED_BACK)
        );
        for case in cases {
            let detail = case["detail"].as_str().unwrap();
            assert_eq!(
                rollback_refused(detail),
                case["rollback_refused"].as_bool().unwrap(),
                "{case}"
            );
            assert!(
                matches!(case["code"].as_str(), Some("busy" | "forbidden")),
                "{case}"
            );
            assert!(
                detail.len() <= super::super::wire::MAX_DETAIL_BYTES,
                "{case}"
            );
            assert!(!detail.chars().any(char::is_control), "{case}");
        }
        // Every reason the host gives reads as a rollback refusal.
        for why in [ROLLBACK_OF_A_ROLLBACK, ALREADY_ROLLED_BACK, "forbidden"] {
            assert!(rollback_refused(&rollback_refusal(why)), "{why}");
            assert!(!rollback_refused(why), "{why}");
        }
    }
}
