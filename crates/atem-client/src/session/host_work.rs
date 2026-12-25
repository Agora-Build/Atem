//! Opt-in host launch and directed work inside an admitted atem-ch1 channel.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::agent_options::{
    self, AgentOption, AuthMode, LaunchReport, SignInAction, SignInCode, SignInKind,
};
use super::alerts::{self, Alert};
use super::wire::{Target, is_digest, is_opaque_id, is_session_id, is_uuid_v4, is_uuid_v5};
use super::workspace::{
    self, BrowseEntry, RepoBound, WORKSPACES_FEATURE, WorkspaceInfo, WorkspaceSpec,
};
use crate::canonical::MAX_SAFE_INTEGER;

pub const LAUNCH_FEATURE: &str = "host.launch";
pub const WORK_FEATURE: &str = "host.work";
/// `reply_query`: the reply the agent working on a task submitted.
pub const REPLY_FEATURE: &str = "host.reply";
/// `host_routes`: the task routes a caller may use now, for a task
/// composer (agreed with Astation, #120 comment 7370905131). A host lists it
/// whenever hosting is on; a client asks only when it is listed.
pub const ROUTES_FEATURE: &str = "host.routes";
/// Agent sign-in modes and models (designs/agent-auth.md §3):
/// `host_agent_options`, `host_launch_report`, `host_launch_sign_in`, and
/// `host_launch`'s optional `auth` and `model`. A host lists it whenever
/// hosting is on; a client asks only when it is listed.
pub const AGENT_OPTIONS_FEATURE: &str = "host.agent_options";
/// The host completes `work_enqueue` tasks at their turn's end, with the
/// turn's final answer as the task's reply and a `completed` status whose
/// `result` names it ([`ContextSnapshot::naming_reply`]; designs/task-results.md
/// §1.2, agreed with Astation, #120 7689758065). It names no op: a client
/// seeing it offers no "Complete" for tasks; one not seeing it (an older
/// host) knows tasks wait for `work_complete`. Planned: no host lists it
/// yet. A reader takes the naming result whatever the welcome lists
/// ([`WorkStatus::valid`]).
pub const TURN_RESULTS_FEATURE: &str = "host.turn_results";
/// The implied route of a native member holding `control`
/// (designs/task-results.md §2.2): a reserved route id, listed by
/// `host_routes` at [`DIRECT_ROUTE_REVISION`] with [`DIRECT_ROUTE_PROFILE_ID`]
/// and [`DIRECT_ROUTE_LABEL`], matching every live session, and named by
/// `work_enqueue` as any route is. A route as every reader already takes it
/// ([`RouteInfo::valid`]). Planned: no host lists it yet.
pub const DIRECT_ROUTE: &str = "direct";
/// The `direct` route's one revision: `work_enqueue` naming another is
/// `forbidden`.
pub const DIRECT_ROUTE_REVISION: u64 = 1;
/// The `direct` route's `profile_id` in a `routes` result: it names no
/// profile of `runtime.toml`.
pub const DIRECT_ROUTE_PROFILE_ID: &str = "direct";
/// The `direct` route's `label` in a `routes` result.
pub const DIRECT_ROUTE_LABEL: &str = "Any session";

/// Whether a client may ask `host_routes` for its workspace form
/// (`include_workspace: true`, a `workspace_routes` reply; Astation's
/// choice, #120 comment 7476817767): only when the host's welcome lists
/// both `host.routes` and `host.workspaces`. A welcome alone never makes a
/// client receive that form: only a request that asks for it gets it.
pub fn workspace_routes_allowed<S: AsRef<str>>(features: &[S]) -> bool {
    let listed = |name: &str| features.iter().any(|f| f.as_ref() == name);
    listed(ROUTES_FEATURE) && listed(WORKSPACES_FEATURE)
}
/// Whether a client may send a `work_interrupt` carrying `rollback`: only
/// when the host's welcome lists both `host.delegated` (the op's own
/// feature) and `host.interrupt_rollback`.
pub fn interrupt_rollback_allowed<S: AsRef<str>>(features: &[S]) -> bool {
    let listed = |name: &str| features.iter().any(|f| f.as_ref() == name);
    listed(DELEGATED_FEATURE) && listed(INTERRUPT_ROLLBACK_FEATURE)
}
/// Whether a client may send a `host_launch` carrying `auth` or `model`:
/// only when the host's welcome lists both `host.workspaces` (the launch's
/// own feature) and `host.agent_options`.
pub fn launch_options_allowed<S: AsRef<str>>(features: &[S]) -> bool {
    let listed = |name: &str| features.iter().any(|f| f.as_ref() == name);
    listed(WORKSPACES_FEATURE) && listed(AGENT_OPTIONS_FEATURE)
}
/// The most routes one `routes` result carries (a `runtime.toml` holds at
/// most 64).
pub const MAX_ROUTES: usize = 64;
/// The most sessions one route of a `routes` result lists (**Atem's
/// reading**: a bound for the reader; a host runs at most 16 live
/// sessions).
pub const MAX_ROUTE_SESSIONS: usize = 64;
/// Delegated host work (`work_interrupt`, `work_resolve`, and each
/// attempt's own `receipt_id`; delegated host-work design I.4.5, I.6.4,
/// plan decision 4). Planned: no host advertises it yet, so a client never
/// sends either op and a host refuses them.
pub const DELEGATED_FEATURE: &str = "host.delegated";
/// `work_interrupt`'s optional `rollback` ([`Rollback`]; owner decision
/// 2026-12-15, for Astation's agreement): the interrupted task's session
/// gets a rollback task, queued behind the stopped turn, whose prompt asks
/// the agent to undo what it did for the task. A host lists it wherever it
/// lists [`DELEGATED_FEATURE`] (it serves `work_interrupt`); a client sends
/// `rollback` only when both are listed ([`interrupt_rollback_allowed`]).
/// The agent does any rollback: the host touches no file.
pub const INTERRUPT_ROLLBACK_FEATURE: &str = "host.interrupt_rollback";
/// What starts the `detail` of every refusal of a `work_interrupt` with
/// `rollback` that is its rollback part's (contract texts, agreed with
/// Astation, #120 7808168877): the stop's own checks passed, so the same
/// stop without `rollback` would be served ([`rollback_refused`]). Then
/// why: [`ROLLBACK_OF_A_ROLLBACK`], [`ALREADY_ROLLED_BACK`],
/// [`ROLLBACK_HOSTING_PAUSED`], or the rollback task's own check's detail
/// (else its code), as a `work_enqueue` of it would be refused.
pub const ROLLBACK_REFUSED_PREFIX: &str = "rollback task refused: ";
/// Why, after [`ROLLBACK_REFUSED_PREFIX`] (`forbidden`): the task is itself
/// a rollback task, which would stay ahead of its session's queue.
pub const ROLLBACK_OF_A_ROLLBACK: &str = "a rollback task can't be rolled back";
/// Why, after [`ROLLBACK_REFUSED_PREFIX`] (`forbidden`): the task already
/// has a rollback task of another id (one per task).
pub const ALREADY_ROLLED_BACK: &str = "the task already has a rollback task";
/// Why, after [`ROLLBACK_REFUSED_PREFIX`] (`busy`): hosting is paused, when
/// a stop alone is served and a rollback task, a new task, isn't.
pub const ROLLBACK_HOSTING_PAUSED: &str = "hosting is paused";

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
/// designs/projects.md §4): several projects match the workspace and the
/// launch names none.
pub const NAME_A_PROJECT: &str = "the workspace is in several projects; name one";
/// The `detail` of a `host_launch` refused `forbidden` (contract text,
/// designs/projects.md §4): the project it names doesn't match the
/// workspace.
pub const NOT_IN_THAT_PROJECT: &str = "the workspace isn't in that project";

/// `alert_list`: the host's alerts. Planned: no host advertises it yet.
pub const ALERTS_FEATURE: &str = "host.alerts";
/// Host senders (with `host_enc_key_get` and `host_enc_key_new`, which
/// [`NATIVE_MAIL_FEATURE`] serves too). A client sends neither key op to a
/// host that lists neither feature, and such a host refuses them.
pub const SENDERS_FEATURE: &str = "host.senders";
/// The host reads natives' sealed objects from its native mailbox
/// (designs/offline-tasks.md §3.1, §7.1): listed in the welcome beside
/// `host.delegated`, so a phone may seal to it while it is offline. It
/// brings the host encryption key: `host_enc_key_get` and
/// `host_enc_key_new` go to a host listing it
/// ([`crate::session::r9::host_enc_key_allowed`]).
pub const NATIVE_MAIL_FEATURE: &str = crate::host_features::HOST_NATIVE_MAIL;
/// The host signs `task_status` push hints (session-v1 R9.9;
/// designs/offline-tasks.md §4.4, §7.1): one to a native task's sender
/// device at its admission and at each settling. Listed in every build
/// beside `host.delegated` (hosting on).
pub const TASK_HINTS_FEATURE: &str = "host.task_hints";
pub const MAX_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;
pub const MAX_CONTEXT_BYTES: usize = 128 * 1024;
pub const MAX_REQUEST_BYTES: usize = 256 * 1024;
/// The longest reply text an agent can submit.
pub const MAX_REPLY_TEXT_BYTES: usize = 16 * 1024;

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
        self.kind != ContextKind::Result && self.valid_local()
    }

    /// The `result` snapshot naming task `task_id`'s own reply
    /// (host-work-v1 §11.5): id `result:<result_id>`, version 1, its text
    /// exactly `jcs({"digest", "result_id", "task_id"})` with the reply's
    /// digest, or without `digest` when it names no reply (completed
    /// without one).
    pub fn naming_reply(task_id: &str, reply_digest: Option<&str>) -> ContextSnapshot {
        let result_id = result_id(task_id);
        let mut named = json!({"result_id": result_id, "task_id": task_id});
        if let Some(reply) = reply_digest {
            named["digest"] = json!(reply);
        }
        let text = crate::canonical::jcs(&named).expect("strings only");
        ContextSnapshot {
            kind: ContextKind::Result,
            id: format!("result:{result_id}"),
            version: 1,
            digest: digest(text.as_bytes()),
            text,
        }
    }

    /// A `result`-kind snapshot that names task `task_id`'s own reply: its
    /// id `result:<result_id(task_id)>`, otherwise valid as a local one. A
    /// host sender's `complete` may carry one in place of a `memory` or
    /// `vault` snapshot, to complete the task with the reply it got back
    /// (host-work-v1 §11.5; Atem's reading, for Astation). No other
    /// `result` snapshot leaves its host.
    ///
    /// Exactly the contract's naming ([`ContextSnapshot::naming_reply`]):
    /// a copy of the reply, another version, or a text that isn't the
    /// canonical naming is no such snapshot.
    pub fn names_reply_of(&self, task_id: &str) -> bool {
        if self.kind != ContextKind::Result || self.version != 1 {
            return false;
        }
        let Ok(named) = serde_json::from_str::<Value>(&self.text) else {
            return false;
        };
        let reply = match named.get("digest") {
            None => None,
            Some(Value::String(d)) if is_digest(d) => Some(d.as_str()),
            Some(_) => return false,
        };
        *self == ContextSnapshot::naming_reply(task_id, reply)
    }

    pub fn valid_local(&self) -> bool {
        is_opaque_id(&self.id)
            && self.version > 0
            && self.version <= MAX_SAFE_INTEGER
            && is_digest(&self.digest)
            && self.digest == digest(self.text.as_bytes())
            && self.text.len() <= MAX_CONTEXT_BYTES
            && !self.text.contains('\0')
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkTask {
    pub task_id: String,
    pub workflow_id: String,
    pub target: Target,
    pub expires_at: u64,
    pub prompt: String,
    pub context: Vec<ContextSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<super::attachments::Attachment>,
}

impl WorkTask {
    /// A task its sender enqueued (`work_enqueue`): its prompt isn't blank.
    pub fn valid(&self, host: &HostTarget) -> bool {
        !self.prompt.trim().is_empty() && self.valid_for(host, false, || self.checked_len(None))
    }

    /// A task of the runtime's own `local` sender: a local message's text
    /// or a reply, which may be blank when context comes with it. Its ids
    /// may be the deterministic UUIDv5 of a selector's fixed resolution.
    /// Every bound (prompt and context size, characters, snapshots) is the
    /// remote one.
    pub fn valid_local(&self, host: &HostTarget) -> bool {
        (!self.prompt.trim().is_empty() || !self.context.is_empty())
            && self.valid_for(host, true, || self.checked_len(None))
    }

    /// The task a message's agent recipient becomes (`Message::task`): its
    /// prompt is the message's text, which may be blank when the message
    /// carries context or a mark; the mark is measured with it.
    pub fn valid_message(&self, host: &HostTarget, mark: Option<&super::mark::MarkTask>) -> bool {
        self.valid_message_with(host, mark, || self.checked_len(mark))
    }

    /// [`WorkTask::valid_message`] with the framed size from `checked_len`,
    /// called only once every other check passed: a message's recipients
    /// share its text, mark and context, so `Message::valid` folds them once
    /// for all of them.
    pub fn valid_message_with(
        &self,
        host: &HostTarget,
        mark: Option<&super::mark::MarkTask>,
        checked_len: impl FnOnce() -> usize,
    ) -> bool {
        (!self.prompt.trim().is_empty() || !self.context.is_empty() || mark.is_some())
            && self.valid_for(host, false, checked_len)
    }

    fn valid_for(
        &self,
        host: &HostTarget,
        local: bool,
        checked_len: impl FnOnce() -> usize,
    ) -> bool {
        let clean = |text: &str| {
            !text
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
        };
        (is_uuid_v4(&self.task_id) || local && is_uuid_v5(&self.task_id))
            && is_uuid_v4(&self.workflow_id)
            && host.contains(&self.target)
            && is_session_id(&self.target.session_id)
            && is_uuid_v4(&self.target.process_gen)
            && self.expires_at <= MAX_SAFE_INTEGER
            && self.prompt.len() <= 17 * 1024
            && !self.prompt.contains('\0')
            && clean(&self.prompt)
            && self.context.len() <= 8
            && self
                .context
                .iter()
                .all(|c| (if local { c.valid_local() } else { c.valid() }) && clean(&c.text))
            && self.attachments.len() <= 4
            && self
                .attachments
                .iter()
                .all(super::attachments::Attachment::valid)
            && self
                .attachments
                .iter()
                .map(|a| &a.attachment_id)
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == self.attachments.len()
            && checked_len() <= self.prompt_bound()
    }

    /// The size its prompt is checked at (`framing::checked_len`): the
    /// exact size of its framed text, mark and context, with the longest
    /// first and last lines any sender, route or message gets.
    pub fn checked_len(&self, mark: Option<&super::mark::MarkTask>) -> usize {
        super::framing::checked_len(&self.prompt, mark, &self.context)
    }

    /// The bound on its rendered prompt: 32,768 bytes, 28,672 with
    /// attachments (room for the screenshot lines added at dispatch).
    pub fn prompt_bound(&self) -> usize {
        if self.attachments.is_empty() {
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
    /// The task routes whose consent admits the caller now, each with its
    /// current revision and the live sessions it matches in the caller's
    /// scope (`host.routes`; agreed with Astation, #120 comment
    /// 7370905131). A read under the `notify` op: it reserves and grants
    /// nothing, and `work_enqueue` still names `route_id` and
    /// `route_revision`. `session_id` and `process_gen` come together or
    /// not at all: with them, only the routes that session matches at that
    /// process generation (one the caller can't use is `forbidden`).
    /// `include_workspace` is `true` or absent: `true` asks for the
    /// workspace form (`workspace_routes`, each session with its
    /// `workspace_id`), only of a host listing `host.workspaces` too
    /// ([`workspace_routes_allowed`]; Astation's choice, #120 comment
    /// 7476817767); `false` is refused, as `workspace_delete`'s `discard:
    /// false` is, and absent leaves the request's bytes as they were.
    #[serde(rename = "host_routes")]
    HostRoutes {
        v: u8,
        id: String,
        host: HostTarget,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        process_gen: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        include_workspace: Option<bool>,
    },
    /// Launches an approved profile in a workspace (`host.workspaces`,
    /// designs/agent-workspaces.md §4): a recorded one, an existing
    /// directory under a root, or one to create. `workspace` is required.
    /// `auth` and `model` (designs/agent-auth.md §3) are omitted when
    /// absent; a launch carrying either also needs `host.agent_options`
    /// ([`launch_options_allowed`]). `project_id` names the session's
    /// project (designs/projects.md §4), omitted when absent.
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
        project_id: Option<String>,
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
    /// applies, both together when both are named (AND), and matches the
    /// workspace's `root` or `project` as an exact string (**Atem's
    /// reading**; [`Response::answers`] holds a result to it).
    #[serde(rename = "workspace_list")]
    WorkspaceList {
        v: u8,
        id: String,
        host: HostTarget,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        root: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project: Option<String>,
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
        route_id: String,
        route_revision: u64,
        task: WorkTask,
    },
    #[serde(rename = "work_query")]
    WorkQuery {
        v: u8,
        id: String,
        host: HostTarget,
        task_id: String,
    },
    #[serde(rename = "reply_query")]
    ReplyQuery {
        v: u8,
        id: String,
        host: HostTarget,
        task_id: String,
    },
    #[serde(rename = "work_cancel")]
    Cancel {
        v: u8,
        id: String,
        host: HostTarget,
        task_id: String,
    },
    #[serde(rename = "work_complete")]
    Complete {
        v: u8,
        id: String,
        host: HostTarget,
        task_id: String,
        result: ContextSnapshot,
    },
    /// Interrupts the task's turn if it is the session's current turn
    /// (`host.delegated`, I.4.5). With `rollback` (`host.interrupt_rollback`
    /// too: [`interrupt_rollback_allowed`]), a task that started also gets
    /// a rollback task of that id queued to its session behind the stopped
    /// turn, whether or not the turn still ran; one that never started gets
    /// none (host-work-v1 §11.2). Omitted when absent: the request is then
    /// today's, byte for byte.
    #[serde(rename = "work_interrupt")]
    WorkInterrupt {
        v: u8,
        id: String,
        host: HostTarget,
        task_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rollback: Option<Rollback>,
    },
    /// Resolves an `outcome_unknown` task (`host.delegated`, I.4.6).
    #[serde(rename = "work_resolve")]
    WorkResolve {
        v: u8,
        id: String,
        host: HostTarget,
        task_id: String,
        resolution: Resolution,
    },
    /// The host's alerts (`host.alerts`, I.4.6): an unresolved
    /// `outcome_unknown` task each, oldest first, [`alerts::MAX_PAGE`] at a
    /// time. `after` is the `alert_id` of the last alert the caller has;
    /// omitted for the first page.
    #[serde(rename = "alert_list")]
    AlertList {
        v: u8,
        id: String,
        host: HostTarget,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<String>,
    },
    #[serde(rename = "message_publish")]
    Publish {
        v: u8,
        id: String,
        host: HostTarget,
        message: super::messages::Message,
    },
    #[serde(rename = "message_query")]
    MessageQuery {
        v: u8,
        id: String,
        host: HostTarget,
        message_id: String,
    },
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

/// How `work_resolve` settles an `outcome_unknown` task: `failed`, with the
/// detail the task then shows, or `done`, which makes it `completed` with
/// the result snapshot (`host.delegated`, I.4.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Resolution {
    Failed { detail: String },
    Done { result: ContextSnapshot },
}

/// The longest `detail` of a status or a `failed` resolution.
pub const MAX_DETAIL_BYTES: usize = 1024;

/// A `failed` resolution's detail, and a failed launch's: shown to people
/// as it is (a client never compares it), but never blank, at most
/// [`MAX_DETAIL_BYTES`], and no control or Cf character.
pub fn failure_detail_ok(detail: &str) -> bool {
    !detail.trim().is_empty()
        && detail.len() <= MAX_DETAIL_BYTES
        && !detail
            .chars()
            .any(|c| c.is_control() || super::framing::is_format(c))
}

impl Resolution {
    pub fn valid(&self) -> bool {
        match self {
            // Kept exactly as given (the host shows it as the task's
            // detail).
            Self::Failed { detail } => failure_detail_ok(detail),
            Self::Done { result } => result.valid(),
        }
    }
}

/// The task id `work_query`, `reply_query`, `work_interrupt` and
/// `work_resolve` name, and a `work` status carries (host-work-v1 §11.2): a
/// UUID v4, or a UUID v5, the selector task id a host sender's `select`
/// resolved to on the host (§11.5, "The selector task id"), so that the
/// owner manages those tasks, and reads their replies, from a channel.
/// Lowercase with hyphens, the version and RFC 9562's variant checked. It
/// grants nothing: whose task a v5 id may name, and who may name it, is the
/// host's (only the owner, and only a host sender's selector task: anything
/// else is answered as a missing task). `work_cancel` and `work_complete`
/// keep a UUID v4.
pub fn is_owner_task_id(task_id: &str) -> bool {
    is_uuid_v4(task_id) || is_uuid_v5(task_id)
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
            | Self::HostRoutes { id, .. }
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
            | Self::WorkQuery { id, .. }
            | Self::ReplyQuery { id, .. }
            | Self::Cancel { id, .. }
            | Self::Complete { id, .. }
            | Self::WorkInterrupt { id, .. }
            | Self::WorkResolve { id, .. }
            | Self::AlertList { id, .. }
            | Self::Publish { id, .. }
            | Self::MessageQuery { id, .. } => id,
        }
    }

    pub fn host(&self) -> &HostTarget {
        match self {
            Self::Profiles { host, .. }
            | Self::HostRoutes { host, .. }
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
            | Self::WorkQuery { host, .. }
            | Self::ReplyQuery { host, .. }
            | Self::Cancel { host, .. }
            | Self::Complete { host, .. }
            | Self::WorkInterrupt { host, .. }
            | Self::WorkResolve { host, .. }
            | Self::AlertList { host, .. }
            | Self::Publish { host, .. }
            | Self::MessageQuery { host, .. } => host,
        }
    }

    /// Whether it is a `host_routes` asking for the workspace form
    /// (`include_workspace: true`).
    pub fn asks_workspace_routes(&self) -> bool {
        matches!(
            self,
            Self::HostRoutes {
                include_workspace: Some(true),
                ..
            }
        )
    }

    /// Whether it is a `work_interrupt` carrying `rollback`.
    pub fn asks_interrupt_rollback(&self) -> bool {
        matches!(
            self,
            Self::WorkInterrupt {
                rollback: Some(_),
                ..
            }
        )
    }

    /// Whether it is a `host_launch` carrying `auth` or `model`.
    pub fn asks_launch_options(&self) -> bool {
        matches!(self, Self::Launch { auth, model, .. } if auth.is_some() || model.is_some())
    }

    /// Whether a host listing `features` takes it: its [`Request::feature`]
    /// listed, for the workspace form of `host_routes`
    /// [`workspace_routes_allowed`] too, for a `host_launch` with `auth` or
    /// `model` [`launch_options_allowed`], and for a `work_interrupt` with
    /// `rollback` [`interrupt_rollback_allowed`]. The one check a client
    /// makes before it seals a request.
    pub fn available_in<S: AsRef<str>>(&self, features: &[S]) -> bool {
        let feature = self.feature();
        features.iter().any(|f| f.as_ref() == feature)
            && (!self.asks_workspace_routes() || workspace_routes_allowed(features))
            && (!self.asks_launch_options() || launch_options_allowed(features))
            && (!self.asks_interrupt_rollback() || interrupt_rollback_allowed(features))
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
        } else if matches!(self, Self::Publish { .. } | Self::MessageQuery { .. }) {
            super::messages::FEATURE
        } else if matches!(self, Self::ReplyQuery { .. }) {
            REPLY_FEATURE
        } else if matches!(self, Self::HostRoutes { .. }) {
            ROUTES_FEATURE
        } else if matches!(self, Self::WorkInterrupt { .. } | Self::WorkResolve { .. }) {
            DELEGATED_FEATURE
        } else if matches!(self, Self::AlertList { .. }) {
            ALERTS_FEATURE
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
                    project_id,
                    ..
                } => {
                    is_uuid_v4(request_id)
                        && project_id.as_deref().is_none_or(is_uuid_v4)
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
                Self::WorkspaceList { root, project, .. } => {
                    root.as_deref().is_none_or(workspace::root_ok)
                        && project.as_deref().is_none_or(workspace::is_project_key)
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
                Self::Enqueue {
                    route_id,
                    route_revision,
                    task,
                    host,
                    ..
                } => {
                    is_opaque_id(route_id)
                        && *route_revision > 0
                        && *route_revision <= MAX_SAFE_INTEGER
                        && task.valid(host)
                }
                // The owner's ops also name a host sender's selector task
                // (§11.2, §11.5); the others a UUID v4 only.
                Self::WorkQuery { task_id, .. } | Self::ReplyQuery { task_id, .. } => {
                    is_owner_task_id(task_id)
                }
                // A rollback task's id is a fresh UUID v4, never the
                // interrupted task's.
                Self::WorkInterrupt {
                    task_id, rollback, ..
                } => {
                    is_owner_task_id(task_id)
                        && rollback.as_ref().is_none_or(|r| r.valid_for(task_id))
                }
                Self::Cancel { task_id, .. } => is_uuid_v4(task_id),
                Self::WorkResolve {
                    task_id,
                    resolution,
                    ..
                } => is_owner_task_id(task_id) && resolution.valid(),
                Self::Complete {
                    task_id, result, ..
                } => is_uuid_v4(task_id) && result.valid(),
                Self::Profiles { .. } => true,
                // A session named by both of its ids, or none; the
                // workspace form asked with `true` only.
                Self::HostRoutes {
                    session_id,
                    process_gen,
                    include_workspace,
                    ..
                } => {
                    *include_workspace != Some(false)
                        && match (session_id, process_gen) {
                            (None, None) => true,
                            (Some(session_id), Some(process_gen)) => {
                                is_session_id(session_id) && is_uuid_v4(process_gen)
                            }
                            _ => false,
                        }
                }
                Self::AlertList { after, .. } => after.as_deref().is_none_or(is_uuid_v4),
                Self::Publish { host, message, .. } => {
                    message.valid() && message.recipients.iter().any(|r| &r.host == host)
                }
                Self::MessageQuery { message_id, .. } => is_uuid_v4(message_id),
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
/// no control character). The one rule for a `profiles` or `routes`
/// result's `label` and for the host's `runtime.toml`, so what a host
/// approves is what a reader takes.
pub fn is_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= 128 && !label.chars().any(char::is_control)
}

/// A live session a route matches, as the registry names it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSession {
    pub session_id: String,
    pub process_gen: String,
}

/// One route of a `routes` result (`host_routes`): its id and current
/// revision (what `work_enqueue` names), its profile, the profile's label
/// (a route has no display label of its own; its `labels` in
/// `runtime.toml` are selectors for agents and are never sent), and the
/// live sessions it matches in the caller's scope. Never its `principals`.
/// **Atem's reading, for Astation's confirmation:** the sessions are
/// sorted by `session_id`, each once (one process generation), at most
/// [`MAX_ROUTE_SESSIONS`]; and a result for a `host_routes` naming a
/// session answers it only when every route lists that session at the
/// process generation asked ([`Response::answers`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteInfo {
    pub id: String,
    pub revision: u64,
    pub profile_id: String,
    pub label: String,
    pub sessions: Vec<RouteSession>,
}

/// A session entry of either form of a `host_routes` reply ([`RouteSession`],
/// [`WorkspaceRouteSession`]): the one set of checks both forms share.
trait ListedSession {
    fn session_id(&self) -> &str;
    fn process_gen(&self) -> &str;
    /// Its own fields' forms.
    fn valid(&self) -> bool;
}

impl ListedSession for RouteSession {
    fn session_id(&self) -> &str {
        &self.session_id
    }
    fn process_gen(&self) -> &str {
        &self.process_gen
    }
    fn valid(&self) -> bool {
        is_session_id(&self.session_id) && is_uuid_v4(&self.process_gen)
    }
}

/// A route of either form as a reader takes it: an opaque `id` and
/// `profile_id`, a revision from 1 (a safe integer), its profile's label
/// ([`is_label`]), at most [`MAX_ROUTE_SESSIONS`] sessions, each valid,
/// sorted by `session_id` and each once (one process generation).
fn route_valid<S: ListedSession>(
    id: &str,
    revision: u64,
    profile_id: &str,
    label: &str,
    sessions: &[S],
) -> bool {
    is_opaque_id(id)
        && (1..=MAX_SAFE_INTEGER).contains(&revision)
        && is_opaque_id(profile_id)
        && is_label(label)
        && sessions.len() <= MAX_ROUTE_SESSIONS
        && sessions.iter().all(S::valid)
        && sessions
            .windows(2)
            .all(|pair| pair[0].session_id() < pair[1].session_id())
}

/// Whether `sessions` lists `session_id` at `process_gen`.
fn lists_session<S: ListedSession>(sessions: &[S], session_id: &str, process_gen: &str) -> bool {
    sessions
        .iter()
        .any(|s| s.session_id() == session_id && s.process_gen() == process_gen)
}

/// Whether a reply's routes (each route's sessions, either form) answer a
/// `host_routes` as to the session it named: none named, or every route
/// lists that session at the process generation asked (no route answers
/// too).
fn routes_list_asked<'a, S: ListedSession + 'a>(
    routes: impl IntoIterator<Item = &'a [S]>,
    session_id: &Option<String>,
    process_gen: &Option<String>,
) -> bool {
    match (session_id, process_gen) {
        (Some(session_id), Some(process_gen)) => routes
            .into_iter()
            .all(|sessions| lists_session(sessions, session_id, process_gen)),
        _ => true,
    }
}

impl RouteInfo {
    pub fn valid(&self) -> bool {
        route_valid(
            &self.id,
            self.revision,
            &self.profile_id,
            &self.label,
            &self.sessions,
        )
    }

    /// Whether it lists `session_id` at `process_gen`.
    pub fn lists(&self, session_id: &str, process_gen: &str) -> bool {
        lists_session(&self.sessions, session_id, process_gen)
    }
}

/// A `routes` result as a reader takes it: at most [`MAX_ROUTES`] routes,
/// sorted by `id` (by bytes), each once, each valid.
pub fn routes_valid(routes: &[RouteInfo]) -> bool {
    routes.len() <= MAX_ROUTES
        && routes.iter().all(RouteInfo::valid)
        && routes.windows(2).all(|pair| pair[0].id < pair[1].id)
}

/// The host's `routes` result from the routes it found: sorted by `id`,
/// each route's sessions by `session_id`. `Err` when a reader would refuse
/// it (more than [`MAX_ROUTES`] routes, a route twice, a session twice in
/// a route, a field out of its form), so a host never sends one.
pub fn routes_result(mut routes: Vec<RouteInfo>) -> Result<ResultBody, &'static str> {
    routes.sort_by(|a, b| a.id.cmp(&b.id));
    for route in &mut routes {
        route.sessions.sort();
    }
    if routes_valid(&routes) {
        Ok(ResultBody::Routes { routes })
    } else {
        Err("invalid host work result")
    }
}

/// A live session a route matches, in the workspace form of
/// `host_routes` (`workspace_routes`): the registry's ids and the
/// workspace the session runs in (Astation's choice, #120 comment
/// 7476817767). `workspace_id` is required.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceRouteSession {
    pub session_id: String,
    pub process_gen: String,
    pub workspace_id: String,
}

/// One route of a `workspace_routes` result: a [`RouteInfo`]'s fields,
/// exactly, its sessions each with its `workspace_id`
/// ([`WorkspaceRouteSession`]). The same bounds and order as a `routes`
/// result's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceRouteInfo {
    pub id: String,
    pub revision: u64,
    pub profile_id: String,
    pub label: String,
    pub sessions: Vec<WorkspaceRouteSession>,
}

impl ListedSession for WorkspaceRouteSession {
    fn session_id(&self) -> &str {
        &self.session_id
    }
    fn process_gen(&self) -> &str {
        &self.process_gen
    }
    fn valid(&self) -> bool {
        is_session_id(&self.session_id)
            && is_uuid_v4(&self.process_gen)
            && workspace::is_workspace_id(&self.workspace_id)
    }
}

impl WorkspaceRouteInfo {
    /// As [`RouteInfo::valid`] (the same shared checks), each session's
    /// `workspace_id` of its form ([`workspace::is_workspace_id`]).
    pub fn valid(&self) -> bool {
        route_valid(
            &self.id,
            self.revision,
            &self.profile_id,
            &self.label,
            &self.sessions,
        )
    }

    /// Whether it lists `session_id` at `process_gen` (in any workspace).
    pub fn lists(&self, session_id: &str, process_gen: &str) -> bool {
        lists_session(&self.sessions, session_id, process_gen)
    }
}

/// A `workspace_routes` result as a reader takes it: at most
/// [`MAX_ROUTES`] routes, sorted by `id` (by bytes), each once, each valid;
/// and one session in one workspace: a session (its `session_id` at its
/// `process_gen`) listed under several routes names the same `workspace_id`
/// under each, else the whole list is refused (**Atem's reading, for
/// Astation**).
pub fn workspace_routes_valid(routes: &[WorkspaceRouteInfo]) -> bool {
    let mut workspace_of = std::collections::BTreeMap::new();
    routes.len() <= MAX_ROUTES
        && routes.iter().all(WorkspaceRouteInfo::valid)
        && routes.windows(2).all(|pair| pair[0].id < pair[1].id)
        && routes.iter().flat_map(|r| &r.sessions).all(|s| {
            *workspace_of
                .entry((s.session_id.as_str(), s.process_gen.as_str()))
                .or_insert(s.workspace_id.as_str())
                == s.workspace_id
        })
}

/// The host's `workspace_routes` result (the answer to a `host_routes`
/// with `include_workspace: true`) from the routes it found: sorted by
/// `id`, each route's sessions by `session_id`. `Err` when a reader would
/// refuse it, so a host never sends one.
pub fn workspace_routes_result(
    mut routes: Vec<WorkspaceRouteInfo>,
) -> Result<ResultBody, &'static str> {
    routes.sort_by(|a, b| a.id.cmp(&b.id));
    for route in &mut routes {
        route.sessions.sort();
    }
    if workspace_routes_valid(&routes) {
        Ok(ResultBody::WorkspaceRoutes { routes })
    } else {
        Err("invalid host work result")
    }
}

/// The host's `workspaces` result from its bounds and the workspaces it
/// chose: at most [`workspace::MAX_LIST`], the ones it used most recently,
/// with `more` when it left others out. The roots in its own order (its
/// first is the default spot), the repos sorted by `repo`, the workspaces
/// by `id`, each workspace's sessions sorted. `Err` when a reader would
/// refuse it ([`workspace::workspaces_valid`]: `more` with fewer than
/// [`workspace::MAX_LIST`] included), so a host never sends one.
pub fn workspaces_result(
    roots: Vec<String>,
    mut repos: Vec<RepoBound>,
    mut workspaces: Vec<WorkspaceInfo>,
    more: bool,
) -> Result<ResultBody, &'static str> {
    repos.sort_by(|a, b| a.repo.cmp(&b.repo));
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkState {
    Queued,
    Blocked,
    Submitting,
    Submitted,
    AwaitingResult,
    Completed,
    Failed,
    Cancelled,
    Expired,
    OutcomeUnknown,
}

impl WorkState {
    pub fn terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Cancelled | Self::Expired | Self::OutcomeUnknown
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkStatus {
    pub task_id: String,
    /// The session-v1 `request_id` of the prompt: the current attempt's own
    /// id behind `host.delegated` (each dispatch is an attempt, I.6.4),
    /// the one id fixed at enqueue otherwise. Opaque to a client, which
    /// compares it with nothing.
    pub receipt_id: String,
    pub state: WorkState,
    pub detail: String,
    /// Exactly when `completed`: a `memory` or `vault` snapshot (the
    /// sender's own, from `work_complete` or a resolution), or the `result`
    /// snapshot naming the task's own reply ([`ContextSnapshot::naming_reply`]):
    /// a task completed at its turn's end with its final answer
    /// (`host.turn_results`, designs/task-results.md §1.2), or a host
    /// sender's task completed with the reply its host got back
    /// (host-work-v1 §11.5). It names the reply, never copies it:
    /// `reply_query` reads the reply.
    pub result: Option<ContextSnapshot>,
    /// Who resolved the task and when, once `work_resolve` (or the host's
    /// own `atem task resolve`) has; omitted until then, never `null`
    /// (`host.delegated`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub resolved: Option<Resolved>,
}

impl WorkStatus {
    /// Its task a UUID v4, or a host sender's selector task (its UUID v5,
    /// which only the owner's ops name, [`is_owner_task_id`]): which task
    /// a status is, the request it answers decides ([`Response::answers`]).
    /// Its `result` a `memory` or `vault` snapshot, or the one naming this
    /// task's own reply ([`ContextSnapshot::names_reply_of`]; the reader
    /// change of designs/task-results.md §1.2, agreed with Astation, #120
    /// 7689758065), and only on a `completed` status.
    pub fn valid(&self) -> bool {
        is_owner_task_id(&self.task_id)
            && is_uuid_v4(&self.receipt_id)
            && self.detail.len() <= MAX_DETAIL_BYTES
            && self
                .result
                .as_ref()
                .is_none_or(|result| result.valid() || result.names_reply_of(&self.task_id))
            && (self.state == WorkState::Completed) == self.result.is_some()
            // A resolution settles the task for good: `failed`, or
            // `completed` with the resolver's result.
            && self.resolved.as_ref().is_none_or(|resolved| {
                resolved.valid() && matches!(self.state, WorkState::Completed | WorkState::Failed)
            })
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

/// `resolved{by, at}`: the principal that resolved a task and the host's
/// wall clock then, Unix ms. `by` is `member:<id>` or `service:<id>` (an id
/// of 1-128 bytes, as a message's sender is): the task's delegated sender or
/// the owner, or `local` for the host's own command. Only a delegated task
/// is resolved, so a browser grant, whose tasks keep v1, never
/// is one; a host sender (`host:`) has no `work_resolve` (design I.4.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolved {
    pub by: String,
    pub at: u64,
}

impl Resolved {
    pub fn valid(&self) -> bool {
        (self.by == "local"
            || ["member:", "service:"]
                .iter()
                .any(|prefix| self.by.strip_prefix(prefix).is_some_and(is_opaque_id)))
            && self.at <= MAX_SAFE_INTEGER
    }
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
/// hyphens; a UUID v4, or a selector's UUID v5), with RFC 9562's
/// `NAMESPACE_OID`, written lowercase with hyphens (host-work-v1 §11.5,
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
    /// `host_routes`: the routes the caller may use now ([`routes_result`]).
    Routes {
        routes: Vec<RouteInfo>,
    },
    /// `host_routes` with `include_workspace: true`: the same routes, each
    /// session with its `workspace_id` ([`workspace_routes_result`]).
    WorkspaceRoutes {
        routes: Vec<WorkspaceRouteInfo>,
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
    Work {
        work: WorkStatus,
    },
    /// The task's reply, or none yet.
    Reply {
        reply: Option<ResultReply>,
    },
    Message {
        message: super::messages::MessageReceipt,
    },
    /// The host's alerts, oldest first (`host.alerts`, I.4.6): at most
    /// [`alerts::MAX_PAGE`]; `more` when others follow (and then the page
    /// isn't empty, so its last alert is the next request's `after`).
    Alerts {
        alerts: Vec<Alert>,
        more: bool,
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
            ResultBody::Routes { routes } => routes_valid(routes),
            ResultBody::WorkspaceRoutes { routes } => workspace_routes_valid(routes),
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
            ResultBody::Work { work } => work.valid(),
            ResultBody::Reply { reply } => reply.as_ref().is_none_or(ResultReply::valid),
            ResultBody::Message { message } => message.valid(),
            // Every alert is this host's own, in the host's order; a page
            // that goes on has a last alert to go on from.
            ResultBody::Alerts { alerts, more } => {
                alerts.len() <= alerts::MAX_PAGE
                    && alerts
                        .iter()
                        .all(|a| a.valid() && a.host_id == r.host.atem_device_id)
                    && alerts::in_order(alerts)
                    && (!*more || !alerts.is_empty())
            }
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
            (ResultBody::Message { message: receipt }, Request::Publish { message, host, .. }) => {
                receipt.answers(message, host)
            }
            (ResultBody::Message { message }, Request::MessageQuery { message_id, .. }) => {
                &message.message_id == message_id
            }
            (ResultBody::Profiles { .. }, Request::Profiles { .. }) => true,
            // Asked for one session: every route listed is one that session
            // matches, so each lists it, at the process generation asked.
            // Each form answers only the request that asks for it: `routes`
            // one without `include_workspace`, `workspace_routes` one with
            // it.
            (
                ResultBody::Routes { routes },
                Request::HostRoutes {
                    session_id,
                    process_gen,
                    include_workspace: None,
                    ..
                },
            ) => routes_list_asked(
                routes.iter().map(|r| r.sessions.as_slice()),
                session_id,
                process_gen,
            ),
            (
                ResultBody::WorkspaceRoutes { routes },
                Request::HostRoutes {
                    session_id,
                    process_gen,
                    include_workspace: Some(true),
                    ..
                },
            ) => routes_list_asked(
                routes.iter().map(|r| r.sessions.as_slice()),
                session_id,
                process_gen,
            ),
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
            // `workspace_list`: asked for one root or project, every
            // workspace listed is under that root or of that project
            // (**Atem's reading**, as `host_routes` asked for one session).
            (
                ResultBody::Workspaces { workspaces, .. },
                Request::WorkspaceList { root, project, .. },
            ) => workspaces.iter().all(|w| {
                root.as_ref().is_none_or(|root| &w.root == root)
                    && project.as_ref().is_none_or(|project| &w.project == project)
            }),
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
            (ResultBody::Work { work }, Request::Enqueue { task, .. }) => {
                work.task_id == task.task_id
            }
            (
                ResultBody::Work { work },
                Request::WorkQuery { task_id, .. } | Request::Cancel { task_id, .. },
            ) => &work.task_id == task_id,
            (
                ResultBody::Work { work },
                Request::Complete {
                    task_id, result, ..
                },
            ) => &work.task_id == task_id && work.result.as_ref() == Some(result),
            // `work_interrupt`: the task's status as it is, `not running`
            // and unchanged included; with `rollback` too (the rollback
            // task's own status answers nothing: its client queries it).
            (ResultBody::Work { work }, Request::WorkInterrupt { task_id, .. }) => {
                &work.task_id == task_id
            }
            // `work_resolve`: the task as resolved, settled the way it asked.
            (
                ResultBody::Work { work },
                Request::WorkResolve {
                    task_id,
                    resolution,
                    ..
                },
            ) => {
                &work.task_id == task_id
                    && work.resolved.is_some()
                    && match resolution {
                        Resolution::Failed { .. } => work.state == WorkState::Failed,
                        Resolution::Done { result } => {
                            work.state == WorkState::Completed
                                && work.result.as_ref() == Some(result)
                        }
                    }
            }
            // `alert_list`: a page that never repeats the cursor it follows.
            (ResultBody::Alerts { alerts, .. }, Request::AlertList { after, .. }) => after
                .as_ref()
                .is_none_or(|after| alerts.iter().all(|a| &a.alert_id != after)),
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
        // The delegated ops' vectors are among them (valid and invalid).
        let cases = fixtures["cases"].as_array().unwrap();
        for (op, kind) in [
            ("work_interrupt", None),
            ("work_resolve", Some("failed")),
            ("work_resolve", Some("done")),
        ] {
            for valid in [true, false] {
                assert!(
                    cases.iter().any(|c| {
                        let data = &c["message"]["data"];
                        c["valid"] == valid
                            && data["op"] == op
                            && kind.is_none_or(|k| data["resolution"]["kind"] == k || !valid)
                    }),
                    "{op} {kind:?} valid={valid}"
                );
            }
        }
        // The owner's ops name a host sender's selector task (its UUID v5,
        // §11.2, §11.5), read as strictly as a UUID v4; the other task ops
        // keep a UUID v4.
        for (name, valid) in [
            ("work_query_selector_task", true),
            ("work_query_selector_task_upper_case", false),
            ("work_query_task_id_version_3", false),
            ("work_query_task_id_variant", false),
            ("reply_query_selector_task", true),
            ("reply_query_selector_task_upper_case", false),
            ("reply_query_task_id_version_3", false),
            ("reply_query_task_id_variant", false),
            ("work_interrupt_selector_task", true),
            ("work_interrupt_selector_task_upper_case", false),
            ("work_interrupt_task_id_version_1", false),
            ("work_interrupt_task_id_variant", false),
            ("work_resolve_selector_task", true),
            ("work_resolve_selector_task_upper_case", false),
            ("work_resolve_task_id_version_3", false),
            ("work_resolve_task_id_variant", false),
            ("work_cancel_task_id_must_be_uuid_v4", false),
            ("work_complete_task_id_must_be_uuid_v4", false),
            // Requests don't change with results at the turn's end
            // (designs/task-results.md §1.2): a request's result is still a
            // `memory` or `vault` snapshot, never the one naming a reply.
            ("work_complete_result_naming_its_reply", false),
            ("work_resolve_done_naming_its_reply", false),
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
            ("work_interrupt_selector_task_with_rollback", true),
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
        // `alert_list` (`host.alerts`, I.4.6): the first page and a page after
        // a cursor, and what a host refuses.
        // A failed resolution's detail: kept as given, never blank, no Cf.
        for (name, valid) in [
            ("work_resolve_failed_detail_not_blank", false),
            ("work_resolve_failed_detail_without_cf", false),
            ("work_resolve_failed_detail_kept_as_given", true),
        ] {
            assert!(
                cases
                    .iter()
                    .any(|c| c["name"] == name && c["valid"] == valid),
                "{name}"
            );
        }
        // A channel Message never carries `select` (host-work-v1 §11.5): the
        // decoder refuses it, alone or beside another recipient, as it does
        // the other local-only fields.
        for (name, valid) in [
            ("message_select_is_local_only", false),
            ("message_select_beside_a_host_is_refused_whole", false),
            ("message_from_session_is_local_only", false),
        ] {
            assert!(
                cases
                    .iter()
                    .any(|c| c["name"] == name && c["valid"] == valid),
                "{name}"
            );
        }
        // `host_routes` (`host.routes`, agreed with Astation, #120 comment
        // 7370905131): a session named by both of its ids or by none.
        for (name, valid) in [
            ("list_routes", true),
            ("list_routes_of_a_session", true),
            ("host_routes_session_id_needs_its_process_gen", false),
            ("host_routes_process_gen_needs_its_session_id", false),
            ("host_routes_ids_null", false),
            ("host_routes_session_id_form", false),
            ("host_routes_process_gen_must_be_uuid_v4", false),
            ("host_routes_names_no_route", false),
            ("host_routes_names_no_principals", false),
            ("host_routes_process_gen_null", false),
            ("host_routes_session_id_not_a_string", false),
            ("host_routes_process_gen_upper_case", false),
            // The workspace form (Astation's choice, #120 comment
            // 7476817767): `include_workspace: true` only.
            ("list_workspace_routes", true),
            ("list_workspace_routes_of_a_session", true),
            ("host_routes_include_workspace_false", false),
            ("host_routes_include_workspace_null", false),
            ("host_routes_include_workspace_string", false),
            ("host_routes_include_workspace_number", false),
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
            ("workspace_list_of_a_root_and_a_project", true),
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
            ("launch_naming_a_project", true),
            ("launch_naming_a_project_with_auth_and_model", true),
            ("launch_project_id_null", false),
            ("launch_project_id_version_5", false),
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
        for (name, valid) in [
            ("alert_list_first_page", true),
            ("alert_list_after", true),
            ("alert_list_after_must_be_uuid_v4", false),
            ("alert_list_after_null", false),
            ("alert_list_unknown_field", false),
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
                let digest = match &request {
                    Request::Publish { message, .. } => message.digest(),
                    _ => request.launch_digest().expect("a digest fixture"),
                };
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
        // A `resolved` that is `null` is refused, as the resolvers that
        // aren't principals.
        for name in [
            "work_resolved_null",
            "work_resolved_by_a_bare_id",
            "work_resolved_not_by_a_browser_grant",
        ] {
            assert!(
                cases
                    .iter()
                    .any(|c| c["name"] == name && c["valid"] == false),
                "{name}"
            );
        }
        // Alerts results (`alert_list`): a page, the senders an alert may
        // name, and every strictness rule.
        for (name, valid) in [
            ("alerts_empty", true),
            ("alerts_page", true),
            ("alerts_senders", true),
            ("alerts_more_needs_an_alert", false),
            ("alert_kind_is_outcome_unknown", false),
            ("alerts_in_order", false),
            ("alert_is_this_hosts", false),
            // Only a delegated sender's UUID v4 task.
            ("alert_sender_not_local", false),
            ("alert_sender_not_a_browser_grant", false),
            ("alert_task_id_is_uuid_v4", false),
            // The host's order, by its sequence number.
            ("alerts_by_seq_not_time", true),
            ("alerts_by_seq_even_when_time_ascends", false),
            ("alert_seq_from_one", false),
            ("alert_needs_a_seq", false),
            // No Cf character in a reason, and not a reason of white space
            // only (ASCII, or Unicode's: no-break, em, ideographic).
            ("alert_reason_without_cf", false),
            ("alert_reason_all_blank", false),
            ("alert_reason_all_unicode_space", false),
        ] {
            assert!(
                cases
                    .iter()
                    .any(|c| c["name"] == name && c["valid"] == valid),
                "{name}"
            );
        }
        // A reply in each state it has (a host sender's selector task's,
        // its `result_id` the selector's), and what a reply may not carry.
        for (name, valid) in [
            ("reply_selector_task_publishing", true),
            ("reply_selector_task_submitted", true),
            ("reply_selector_task_refused", true),
            ("reply_selector_task_dropped", true),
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
        // A host sender's selector task's status (its UUID v5), as strict.
        // And a `completed` status whose `result` names its task's own
        // reply, with the reply's digest or without one (designs/task-results.md
        // §1.2, agreed with Astation, #120 7689758065); any other `result`
        // snapshot refused, the naming one on another state too.
        for (name, valid) in [
            ("work_status_selector_task", true),
            ("work_resolved_selector_task_by_the_owner", true),
            ("work_status_selector_task_upper_case", false),
            ("work_status_task_id_version_3", false),
            ("work_status_task_id_variant", false),
            ("work_completed_naming_its_reply", true),
            ("work_completed_naming_its_reply_cut", true),
            ("work_completed_naming_no_reply", true),
            ("work_completed_naming_no_reply_unreadable", true),
            ("work_completed_selector_task_naming_its_reply", true),
            ("work_completed_naming_another_tasks_reply", false),
            (
                "work_completed_naming_another_tasks_reply_under_its_id",
                false,
            ),
            ("work_completed_naming_another_result_id", false),
            ("work_completed_result_copies_the_reply", false),
            ("work_completed_naming_another_version", false),
            ("work_completed_naming_not_canonical", false),
            ("work_completed_naming_with_spaces", false),
            ("work_completed_naming_an_extra_member", false),
            ("work_completed_naming_digest_upper_case", false),
            ("work_completed_naming_digest_null", false),
            ("work_completed_naming_id_is_the_task_id", false),
            ("work_completed_naming_digest_mismatch", false),
            ("work_completed_naming_unknown_field", false),
            ("work_completed_result_kind_under_another_id", false),
            ("work_awaiting_result_with_the_naming_result", false),
            ("work_failed_with_the_naming_result", false),
            ("work_completed_without_a_result", false),
        ] {
            assert!(
                cases
                    .iter()
                    .any(|c| c["name"] == name && c["valid"] == valid),
                "{name}"
            );
        }
        // Routes results (`host_routes`): sorted, bounded, the reply's exact
        // fields, never a route's principals.
        for (name, valid) in [
            ("routes_empty", true),
            ("routes_sorted_by_id", true),
            ("routes_64", true),
            ("route_sessions_64", true),
            ("route_label_128_bytes", true),
            ("routes_at_most_64", false),
            ("routes_out_of_order", false),
            ("routes_each_once", false),
            ("route_revision_from_one", false),
            ("route_revision_is_a_safe_integer", false),
            ("route_label_null", false),
            ("route_never_names_principals", false),
            ("route_sessions_at_most_64", false),
            ("route_sessions_in_order", false),
            ("route_session_once_at_one_generation", false),
            ("route_revision_string", false),
            ("route_revision_negative", false),
            ("route_revision_boolean", false),
            ("route_label_c1_control", false),
            ("route_label_delete", false),
            ("route_label_format_character", true),
            // The workspace form: the same rules, each session with its
            // `workspace_id`; an ordinary session entry in it refused, and
            // the reverse.
            ("workspace_routes_empty", true),
            ("workspace_routes_sorted_by_id", true),
            ("workspace_routes_64", true),
            ("workspace_route_sessions_64", true),
            ("workspace_route_sessions_share_a_workspace", true),
            ("workspace_routes_at_most_64", false),
            ("workspace_route_sessions_at_most_64", false),
            ("workspace_route_session_needs_its_workspace_id", false),
            ("routes_with_a_workspace_session", false),
            ("workspace_route_session_workspace_id_null", false),
            ("workspace_route_session_workspace_id_form", false),
            ("workspace_route_session_extra_field", false),
            ("workspace_route_session_listed_twice", false),
            ("workspace_route_session_twice_in_two_workspaces", false),
            ("workspace_route_needs_its_sessions", false),
            ("workspace_route_session_id_form", false),
            ("workspace_route_process_gen_is_uuid_v4", false),
            ("workspace_route_id_is_an_opaque_id", false),
            ("workspace_route_profile_id_is_an_opaque_id", false),
            ("workspace_route_label_null", false),
            ("workspace_route_revision_string", false),
            ("workspace_route_revision_negative", false),
            ("workspace_route_revision_boolean", false),
            ("workspace_routes_unknown_result_field", false),
            ("workspace_routes_null", false),
            // One session, one workspace, across routes (Atem's reading).
            (
                "workspace_routes_one_session_in_two_routes_one_workspace",
                true,
            ),
            ("workspace_routes_one_session_in_two_workspaces", false),
            ("workspace_routes_named_session_in_two_workspaces", false),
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
            ("browse_project_null", false),
            ("browse_git_needs_its_project", false),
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
        // Work results too: a task's current attempt and a resolved task.
        assert!(
            cases.iter().any(
                |c| c["valid"] == true && c["result"]["result"]["work"]["resolved"].is_object()
            )
        );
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
    /// task's `result_id`, and no reply yet always does; a `routes` result
    /// answers its `host_routes`, asked for one session only when every
    /// route lists that session at the process generation asked.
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
            assert!(is_uuid_v4(task) || is_uuid_v5(task), "{}", case["name"]);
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
            ("work_status_answers_its_selector_task", true),
            ("another_tasks_status_does_not_answer", false),
            // The owner's `reply_query` of a selector task (§11.2): no reply
            // yet, and a reply in each state with the selector's
            // `result_id`; another task's reply, a reply to a `work_query`
            // and a status to a `reply_query` answer nothing.
            ("null_reply_answers_its_selector_task", true),
            ("reply_publishing_answers_its_selector_task", true),
            ("reply_submitted_answers_its_selector_task", true),
            ("reply_refused_answers_its_selector_task", true),
            ("reply_dropped_answers_its_selector_task", true),
            ("another_tasks_reply_does_not_answer_a_selector_task", false),
            ("a_reply_does_not_answer_a_work_query", false),
            ("a_work_status_does_not_answer_a_reply_query", false),
            // `host_routes`: asked for one session, every route lists it at
            // the process generation asked; no route answers too.
            ("routes_answer_host_routes", true),
            ("routes_of_a_session_list_it", true),
            ("no_route_answers_a_session", true),
            ("a_route_without_the_session_does_not_answer", false),
            (
                "a_route_with_the_session_at_another_generation_does_not_answer",
                false,
            ),
            ("routes_do_not_answer_host_profiles", false),
            ("profiles_do_not_answer_host_routes", false),
            ("routes_with_another_re_do_not_answer", false),
            ("routes_for_another_host_do_not_answer", false),
            // The workspace form answers only the request that asks for it,
            // and the ordinary form only one that doesn't.
            ("workspace_routes_answer_their_request", true),
            ("workspace_routes_of_a_session_list_it", true),
            (
                "a_workspace_route_without_the_session_does_not_answer",
                false,
            ),
            ("workspace_routes_do_not_answer_ordinary_host_routes", false),
            (
                "empty_workspace_routes_do_not_answer_ordinary_host_routes",
                false,
            ),
            ("ordinary_routes_do_not_answer_a_workspace_request", false),
            (
                "empty_ordinary_routes_do_not_answer_a_workspace_request",
                false,
            ),
            // Agent workspaces: a list asked for a root or a project lists
            // only those; a browse result its directory; a deletion its
            // request and workspace; a launch into a workspace by its
            // `request_id`.
            ("workspaces_answer_workspace_list", true),
            ("a_cut_list_answers_workspace_list", true),
            ("a_cut_browse_answers_its_directory", true),
            ("workspaces_of_a_root_answer_it", true),
            ("a_workspace_under_another_root_does_not_answer", false),
            ("workspaces_of_a_project_answer_it", true),
            ("a_workspace_of_another_project_does_not_answer", false),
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
            // A status naming its task's own reply answers that task's
            // `work_query`, the owner's of a selector task too; never a
            // `work_complete`, whose answer carries the asked result
            // (designs/task-results.md §1.2, §1.5).
            ("a_status_naming_its_reply_answers_its_work_query", true),
            ("a_status_naming_no_reply_answers_its_work_query", true),
            (
                "a_selector_tasks_status_naming_its_reply_answers_the_owners_work_query",
                true,
            ),
            (
                "a_status_naming_its_reply_does_not_answer_a_work_complete",
                false,
            ),
            // A `work_interrupt` with `rollback` is answered by the
            // interrupted task's status, as without it (`not running`
            // included); the rollback task's own status answers nothing
            // (its client asks `work_query` for it).
            (
                "the_interrupted_tasks_status_answers_an_interrupt_with_rollback",
                true,
            ),
            ("not_running_answers_an_interrupt_with_rollback", true),
            (
                "the_rollback_tasks_status_does_not_answer_its_interrupt",
                false,
            ),
            (
                "a_selector_tasks_status_answers_the_owners_interrupt_with_rollback",
                true,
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
    /// beside `host.delegated`; the workspace form of `host_routes`, and a
    /// launch with `auth` or `model`, theirs).
    #[test]
    fn shared_host_work_fixture_gates() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../../../designs/protocol/fixtures/host-work/requests-v1.json"
        ))
        .unwrap();
        let cases = fixtures["cases"].as_array().unwrap();
        let gates = fixtures["gates"].as_array().unwrap();
        for (name, available) in [
            ("an_interrupt_needs_host_delegated", false),
            ("an_interrupt_with_host_delegated", true),
            ("an_interrupt_without_rollback_needs_no_more", true),
            ("a_rollback_needs_host_interrupt_rollback", false),
            ("a_rollback_needs_host_delegated_too", false),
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
    fn result_correlation_distinguishes_task_and_message_identities() {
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
        // A task id: a UUID v4, or a selector's UUID v5 (the owner's,
        // `the_owners_reply_query_reads_a_selector_tasks_reply`), no more.
        for (field, value) in [
            ("task_id", json!("6ba7b810-9dad-31d1-80b4-00c04fd430c8")),
            ("task_id", json!("6BA7B810-9DAD-51D1-80B4-00C04FD430C8")),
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
        assert!(!submitted.answers(&Request::WorkQuery {
            v: 1,
            id: request.id().into(),
            host: reply_host(),
            task_id: super::super::new_id(),
        }));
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
        let Request::ReplyQuery { v, id, host, .. } = request.clone() else {
            unreachable!()
        };
        assert!(!none.answers(&Request::WorkQuery {
            v,
            id,
            host,
            task_id: reply_task(&request).into(),
        }));
    }

    /// The derivation, `UUIDv5(NAMESPACE_OID, "result:" + task_id)`, with
    /// host-work-v1 §11.5's known answers: a UUID v4 task and a selector's
    /// UUID v5 task.
    #[test]
    fn result_id_is_the_uuid_v5_of_the_task() {
        assert_eq!(
            result_id("22222222-2222-4222-8222-222222222222"),
            "005c9723-949b-57f6-bfb1-db9b896dcfed"
        );
        assert_eq!(
            result_id("80160896-4fcd-5e6e-adac-98bac5497321"),
            "996a448a-cf99-5e86-aa67-7f9a582a7eaa"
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
            project_id: None,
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

    /// The runtime's own `local` sender makes deterministic UUIDv5 task ids;
    /// every other rule is the remote one.
    #[test]
    fn a_local_task_may_carry_a_derived_id_but_obeys_every_other_bound() {
        let host = HostTarget {
            account_id: "account".into(),
            atem_device_id: "host".into(),
            host_trust_gen: 1,
        };
        let task = |prompt: &str| WorkTask {
            task_id: "6ba7b810-9dad-51d1-80b4-00c04fd430c8".into(),
            workflow_id: super::super::new_id(),
            target: Target {
                account_id: "account".into(),
                atem_device_id: "host".into(),
                host_trust_gen: 1,
                session_id: "ses-aaaaaaaaaaaa".into(),
                process_gen: super::super::new_id(),
            },
            expires_at: 1,
            prompt: prompt.into(),
            context: vec![],
            attachments: vec![],
        };
        let derived = task("work");
        assert!(!derived.valid(&host), "a remote task id is a UUIDv4");
        assert!(derived.valid_local(&host));
        assert!(!task("bell \u{7}").valid_local(&host));
        assert!(!task(&"x".repeat(33_000)).valid_local(&host));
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
            !context.valid_local(&host),
            "prompt and context share the 32 KiB bound"
        );
    }

    // ── `work_interrupt` and `work_resolve` (`host.delegated`, I.4.5) ──

    fn work_interrupt() -> Request {
        Request::WorkInterrupt {
            v: 1,
            id: super::super::new_id(),
            host: reply_host(),
            task_id: super::super::new_id(),
            rollback: None,
        }
    }

    /// `work_interrupt` with `rollback` (`host.interrupt_rollback`; owner
    /// decision 2026-12-15, for Astation's agreement): the field is exactly
    /// `{task_id}`, the rollback task's fresh UUID v4, never the interrupted
    /// task's; it is sent only to a host listing both `host.delegated` and
    /// `host.interrupt_rollback`; its answer is the interrupted task's
    /// status, as without it, never the rollback task's.
    #[test]
    fn work_interrupt_with_rollback() {
        assert_eq!(INTERRUPT_ROLLBACK_FEATURE, "host.interrupt_rollback");
        let plain = work_interrupt();
        let Request::WorkInterrupt { task_id, .. } = &plain else {
            unreachable!()
        };
        let rollback_id = super::super::new_id();
        let asked = Request::WorkInterrupt {
            v: 1,
            id: plain.id().into(),
            host: reply_host(),
            task_id: task_id.clone(),
            rollback: Some(Rollback {
                task_id: rollback_id.clone(),
            }),
        };
        let data = asked.to_json()["data"].clone();
        assert_eq!(
            data,
            json!({
                "v": 1, "id": plain.id(), "host": reply_host(), "op": "work_interrupt",
                "task_id": task_id, "rollback": {"task_id": rollback_id},
            })
        );
        assert_eq!(Request::from_data(&data), Ok(asked.clone()));
        // Absent, the request is today's, byte for byte.
        assert!(plain.to_json()["data"].get("rollback").is_none());
        assert!(!plain.asks_interrupt_rollback() && asked.asks_interrupt_rollback());
        // Its own feature, beside `host.delegated`'s.
        assert_eq!(asked.feature(), DELEGATED_FEATURE);
        let both = [DELEGATED_FEATURE, INTERRUPT_ROLLBACK_FEATURE];
        assert!(interrupt_rollback_allowed(&both));
        assert!(!interrupt_rollback_allowed(&[DELEGATED_FEATURE]));
        assert!(!interrupt_rollback_allowed(&[INTERRUPT_ROLLBACK_FEATURE]));
        assert!(asked.available_in(&both));
        assert!(!asked.available_in(&[DELEGATED_FEATURE]));
        assert!(!asked.available_in(&[INTERRUPT_ROLLBACK_FEATURE]));
        assert!(plain.available_in(&[DELEGATED_FEATURE]));
        assert!(plain.available_in(&both));
        // Never the interrupted task's own id; a UUID v4 only.
        let mut itself = data.clone();
        itself["rollback"]["task_id"] = json!(task_id);
        assert_eq!(Request::from_data(&itself), Err("invalid_request"));
        let mut v5 = data.clone();
        v5["rollback"]["task_id"] = json!(SELECTOR_TASK);
        assert_eq!(Request::from_data(&v5), Err("invalid_request"));
        // Answered by the interrupted task's status only.
        let answer = work_answer(&asked, work_status(task_id, WorkState::Submitted)).unwrap();
        assert!(answer.answers(&asked));
        let other = work_answer(&asked, work_status(&rollback_id, WorkState::Queued)).unwrap();
        assert!(!other.answers(&asked));
    }

    fn work_resolve(resolution: Resolution) -> Request {
        Request::WorkResolve {
            v: 1,
            id: super::super::new_id(),
            host: reply_host(),
            task_id: super::super::new_id(),
            resolution,
        }
    }

    fn done_snapshot() -> ContextSnapshot {
        ContextSnapshot {
            kind: ContextKind::Vault,
            id: "v-notes:entry".into(),
            version: 3,
            digest: digest(b"the notes"),
            text: "the notes".into(),
        }
    }

    fn failed(detail: &str) -> Resolution {
        Resolution::Failed {
            detail: detail.into(),
        }
    }

    fn work_status(task_id: &str, state: WorkState) -> WorkStatus {
        WorkStatus {
            task_id: task_id.into(),
            receipt_id: super::super::new_id(),
            state,
            detail: "d".into(),
            result: None,
            resolved: None,
        }
    }

    fn work_answer(request: &Request, work: WorkStatus) -> Result<Response, &'static str> {
        let json = result(
            &super::super::new_id(),
            request.id(),
            request.host(),
            &super::super::new_id(),
            "channel",
            ResultBody::Work { work },
        );
        Response::from_data(&json["data"])
    }

    fn task_of(request: &Request) -> String {
        match request {
            Request::WorkInterrupt { task_id, .. } | Request::WorkResolve { task_id, .. } => {
                task_id.clone()
            }
            _ => panic!("not a delegated op"),
        }
    }

    /// Both ops are `host.delegated`'s, whatever else a request is.
    #[test]
    fn feature_is_host_delegated() {
        assert_eq!(DELEGATED_FEATURE, "host.delegated");
        for request in [work_interrupt(), work_resolve(failed("agent exited"))] {
            assert_eq!(request.feature(), DELEGATED_FEATURE);
            assert!(!request.is_launch());
        }
        // The feature of every older op is as it was.
        let host = reply_host();
        let task_id = super::super::new_id();
        let id = super::super::new_id();
        let work = |op: &str| {
            Request::from_data(&json!({
                "v": 1, "id": id, "host": host, "op": op, "task_id": task_id,
            }))
            .unwrap()
        };
        assert_eq!(work("work_query").feature(), WORK_FEATURE);
        assert_eq!(work("work_cancel").feature(), WORK_FEATURE);
        assert_eq!(work("reply_query").feature(), REPLY_FEATURE);
    }

    /// The two requests have exactly the fields below, and a result that
    /// answers them is the task's status, `resolved` once it is resolved.
    #[test]
    fn work_interrupt_and_resolve_round_trip() {
        let interrupt = work_interrupt();
        let data = interrupt.to_json()["data"].clone();
        assert_eq!(data["op"], "work_interrupt");
        assert_eq!(
            data,
            json!({
                "v": 1, "id": interrupt.id(), "host": reply_host(),
                "op": "work_interrupt", "task_id": task_of(&interrupt),
            })
        );
        assert_eq!(Request::from_data(&data), Ok(interrupt.clone()));
        assert_eq!(
            Request::decode(interrupt.to_json().to_string().as_bytes()),
            Ok(interrupt.clone())
        );

        let resolutions = [
            (
                failed("agent exited"),
                json!({"kind":"failed","detail":"agent exited"}),
            ),
            (
                Resolution::Done {
                    result: done_snapshot(),
                },
                json!({"kind":"done","result":done_snapshot()}),
            ),
        ];
        for (resolution, wire) in resolutions {
            let resolve = work_resolve(resolution.clone());
            let data = resolve.to_json()["data"].clone();
            assert_eq!(data["op"], "work_resolve");
            assert_eq!(data["resolution"], wire);
            assert_eq!(Request::from_data(&data), Ok(resolve.clone()));
            assert_eq!(
                Request::decode(resolve.to_json().to_string().as_bytes()),
                Ok(resolve)
            );
        }

        // `work_interrupt` is answered by the task's status, whatever it is
        // (`not running` leaves it unchanged), and by no other task's.
        let task = task_of(&interrupt);
        for state in [
            WorkState::Submitted,
            WorkState::AwaitingResult,
            WorkState::Queued,
        ] {
            let answer = work_answer(&interrupt, work_status(&task, state)).unwrap();
            assert!(answer.answers(&interrupt), "{state:?}");
            // It is the same wire as a query's (no `resolved` unless resolved).
            let wire = serde_json::to_value(&answer.result).unwrap();
            assert!(wire["work"].get("resolved").is_none(), "{wire}");
        }
        let other = work_answer(
            &interrupt,
            work_status(&super::super::new_id(), WorkState::Submitted),
        )
        .unwrap();
        assert!(!other.answers(&interrupt));

        // `work_resolve{done}`: the task is `completed` with that result,
        // and the resolver and the time are recorded.
        let resolve = work_resolve(Resolution::Done {
            result: done_snapshot(),
        });
        let task = task_of(&resolve);
        let resolved = |by: &str| {
            Some(Resolved {
                by: by.into(),
                at: 1_793_620_800_000,
            })
        };
        let mut done = work_status(&task, WorkState::Completed);
        done.result = Some(done_snapshot());
        done.resolved = resolved("member:dev-phone");
        let answer = work_answer(&resolve, done.clone()).unwrap();
        assert!(answer.answers(&resolve));
        let wire = serde_json::to_value(&answer.result).unwrap();
        assert_eq!(
            wire["work"]["resolved"],
            json!({"by": "member:dev-phone", "at": 1_793_620_800_000u64})
        );
        assert_eq!(
            serde_json::from_value::<ResultBody>(wire).unwrap(),
            answer.result
        );
        // Not the result it asked for, not resolved, or another task's.
        let mut other_result = done.clone();
        other_result.result.as_mut().unwrap().version = 4;
        assert!(
            !work_answer(&resolve, other_result)
                .unwrap()
                .answers(&resolve)
        );
        let mut unresolved = done.clone();
        unresolved.resolved = None;
        assert!(!work_answer(&resolve, unresolved).unwrap().answers(&resolve));
        let mut failed_status = work_status(&task, WorkState::Failed);
        failed_status.resolved = resolved("local");
        assert!(
            !work_answer(&resolve, failed_status)
                .unwrap()
                .answers(&resolve)
        );
        let mut elsewhere = done;
        elsewhere.task_id = super::super::new_id();
        assert!(!work_answer(&resolve, elsewhere).unwrap().answers(&resolve));

        // `work_resolve{failed}`: the task is `failed`, resolved.
        let resolve = work_resolve(failed("agent exited"));
        let task = task_of(&resolve);
        let mut status = work_status(&task, WorkState::Failed);
        status.detail = "agent exited".into();
        status.resolved = resolved("service:svc-bot");
        assert!(
            work_answer(&resolve, status.clone())
                .unwrap()
                .answers(&resolve)
        );
        status.state = WorkState::Completed;
        status.result = Some(done_snapshot());
        assert!(!work_answer(&resolve, status).unwrap().answers(&resolve));
        // Neither op is answered by a reply, a launch or a message.
        let reply = reply_answer(&resolve, None);
        assert!(!reply.answers(&resolve));
        assert!(!reply.answers(&interrupt));
    }

    /// Host-work-v1 §11.2 (Astation's asks, #120 comments 7028723996 and
    /// 7082465179): the owner's four ops name a host sender's selector task,
    /// the UUID v5 its `select` resolved to on the host (§11.5), as well as
    /// a UUID v4. Strict otherwise: lowercase with hyphens, version 4 or 5,
    /// RFC 9562's variant. `work_cancel` and `work_complete` keep a UUID v4
    /// only. A `work` result naming the v5 task answers the request that
    /// named it, and no other task's.
    #[test]
    fn the_owners_ops_name_a_selector_task() {
        const SELECTOR: &str = "80160896-4fcd-5e6e-adac-98bac5497321";
        const V4: &str = "22222222-2222-4222-8222-222222222222";
        let refused = [
            "80160896-4FCD-5E6E-ADAC-98BAC5497321",
            "80160896-4fcd-3e6e-adac-98bac5497321",
            "80160896-4fcd-1e6e-adac-98bac5497321",
            "80160896-4fcd-5e6e-cdac-98bac5497321",
            "80160896-4fcd-5e6e-7dac-98bac5497321",
            "801608964fcd5e6eadac98bac5497321",
            "{80160896-4fcd-5e6e-adac-98bac5497321}",
        ];
        let data = |op: &str, task_id: &str| {
            let mut data = json!({
                "v": 1, "id": super::super::new_id(), "host": reply_host(),
                "op": op, "task_id": task_id,
            });
            match op {
                "work_resolve" => {
                    data["resolution"] = json!({"kind":"failed","detail":"agent exited"})
                }
                "work_complete" => data["result"] = json!(done_snapshot()),
                _ => {}
            }
            data
        };
        for op in [
            "work_query",
            "reply_query",
            "work_interrupt",
            "work_resolve",
        ] {
            for task_id in [SELECTOR, V4] {
                let request = Request::from_data(&data(op, task_id))
                    .unwrap_or_else(|e| panic!("{op} {task_id}: {e}"));
                assert_eq!(
                    Request::decode(request.to_json().to_string().as_bytes()),
                    Ok(request.clone()),
                    "{op} {task_id}"
                );
            }
            for task_id in refused {
                assert!(
                    Request::from_data(&data(op, task_id)).is_err(),
                    "{op} {task_id}"
                );
            }
        }
        for op in ["work_cancel", "work_complete"] {
            assert!(Request::from_data(&data(op, V4)).is_ok(), "{op}");
            assert!(Request::from_data(&data(op, SELECTOR)).is_err(), "{op}");
        }
        assert!(is_owner_task_id(SELECTOR) && is_owner_task_id(V4));
        assert!(refused.iter().all(|id| !is_owner_task_id(id)));

        // The task's status, its id the selector's, answers what named it.
        let query = Request::from_data(&data("work_query", SELECTOR)).unwrap();
        let interrupt = Request::from_data(&data("work_interrupt", SELECTOR)).unwrap();
        let resolve = Request::from_data(&data("work_resolve", SELECTOR)).unwrap();
        let status = work_status(SELECTOR, WorkState::OutcomeUnknown);
        for request in [&query, &interrupt] {
            let answer = work_answer(request, status.clone()).expect("read");
            assert!(answer.answers(request));
        }
        let mut failed_status = work_status(SELECTOR, WorkState::Failed);
        failed_status.detail = "agent exited".into();
        failed_status.resolved = Some(Resolved {
            by: "member:dev-mac".into(),
            at: 1_793_620_800_000,
        });
        assert!(
            work_answer(&resolve, failed_status)
                .unwrap()
                .answers(&resolve)
        );
        // Another task's status, the v4 one's included, answers nothing.
        let v4_query = Request::from_data(&data("work_query", V4)).unwrap();
        assert!(
            !work_answer(&v4_query, status.clone())
                .unwrap()
                .answers(&v4_query)
        );
        assert!(
            !work_answer(&query, work_status(V4, WorkState::Queued))
                .unwrap()
                .answers(&query)
        );
        // A status's task id is read as strictly as the request's.
        for task_id in refused {
            assert!(
                work_answer(&query, work_status(task_id, WorkState::Queued)).is_err(),
                "{task_id}"
            );
        }
    }

    /// Host-work-v1 §11.2 (Astation's ask, #120 comment 7082465179): the
    /// owner's `reply_query` names a host sender's selector task (its UUID
    /// v5), read as strictly as the other owner's ops, and its result is
    /// correlated as any reply's: `null` (no reply yet) answers it, and a
    /// reply only with the selector task's own `result_id`
    /// (`UUIDv5(NAMESPACE_OID, "result:" + task_id)`), in every state a
    /// reply has (`publishing`, `submitted`, `refused`, and `submitted` once
    /// dropped). A reply naming another task's `result_id` answers nothing,
    /// a reply never answers a `work_query`, and a `work` status never
    /// answers a `reply_query`.
    #[test]
    fn the_owners_reply_query_reads_a_selector_tasks_reply() {
        const SELECTOR: &str = "80160896-4fcd-5e6e-adac-98bac5497321";
        const V4: &str = "22222222-2222-4222-8222-222222222222";
        let query = |task_id: &str| {
            Request::from_data(&json!({
                "v": 1, "id": super::super::new_id(), "host": reply_host(),
                "op": "reply_query", "task_id": task_id,
            }))
        };
        let request = query(SELECTOR).expect("the owner's reply_query of a selector task");
        assert_eq!(
            Request::decode(request.to_json().to_string().as_bytes()),
            Ok(request.clone())
        );
        assert_eq!(request.feature(), REPLY_FEATURE);
        for task_id in [
            "80160896-4FCD-5E6E-ADAC-98BAC5497321",
            "80160896-4fcd-3e6e-adac-98bac5497321",
            "80160896-4fcd-1e6e-adac-98bac5497321",
            "80160896-4fcd-5e6e-cdac-98bac5497321",
            "80160896-4fcd-5e6e-7dac-98bac5497321",
            "801608964fcd5e6eadac98bac5497321",
            "{80160896-4fcd-5e6e-adac-98bac5497321}",
        ] {
            assert_eq!(query(task_id), Err("invalid_request"), "{task_id}");
        }
        // The selector task's one result_id, §11.5's known answer.
        assert_eq!(result_id(SELECTOR), "996a448a-cf99-5e86-aa67-7f9a582a7eaa");
        assert!(reply_answer(&request, None).answers(&request));
        let submitted = reply_for(&request);
        assert_eq!(submitted.result_id, result_id(SELECTOR));
        let mut publishing = submitted.clone();
        publishing.state = ReplyState::Publishing;
        publishing.context.clear();
        publishing.submitted_at = None;
        let mut refused = publishing.clone();
        refused.state = ReplyState::Refused;
        let mut dropped = submitted.clone();
        dropped.text.clear();
        dropped.context.clear();
        dropped.dropped = true;
        for (state, reply) in [
            ("submitted", &submitted),
            ("publishing", &publishing),
            ("refused", &refused),
            ("dropped", &dropped),
        ] {
            assert!(
                reply_answer(&request, Some(reply.clone())).answers(&request),
                "{state}"
            );
            // Another task's result_id (the v4 task's) answers nothing.
            let mut wrong = reply.clone();
            wrong.result_id = result_id(V4);
            assert!(
                !reply_answer(&request, Some(wrong)).answers(&request),
                "{state}: another task's"
            );
            // Nor does the selector task's reply answer the v4 task's query.
            let v4 = query(V4).unwrap();
            assert!(
                !reply_answer(&v4, Some(reply.clone())).answers(&v4),
                "{state}: the v4 task's query"
            );
        }
        // A reply answers no `work_query` of the same task; a status no
        // `reply_query`.
        let Request::ReplyQuery { v, id, host, .. } = request.clone() else {
            unreachable!()
        };
        let work_query = Request::WorkQuery {
            v,
            id,
            host,
            task_id: SELECTOR.into(),
        };
        assert!(!reply_answer(&request, Some(submitted.clone())).answers(&work_query));
        assert!(!reply_answer(&request, None).answers(&work_query));
        let status = work_answer(&request, work_status(SELECTOR, WorkState::Submitted)).unwrap();
        assert!(status.answers(&work_query));
        assert!(!status.answers(&request));
    }

    /// `receipt_id` is the current attempt's id (I.6.4): two statuses of one
    /// task with other ids are both valid, and each answers the same query.
    #[test]
    fn receipt_id_may_change_between_attempts() {
        let query = Request::from_data(&json!({
            "v": 1, "id": super::super::new_id(), "host": reply_host(),
            "op": "work_query", "task_id": "22222222-2222-4222-8222-222222222222",
        }))
        .unwrap();
        let first = work_status("22222222-2222-4222-8222-222222222222", WorkState::Queued);
        let mut second = first.clone();
        second.receipt_id = super::super::new_id();
        assert_ne!(first.receipt_id, second.receipt_id);
        for work in [first, second] {
            assert!(work_answer(&query, work).unwrap().answers(&query));
        }
        let mut bad = work_status("22222222-2222-4222-8222-222222222222", WorkState::Queued);
        bad.receipt_id = "not-a-uuid".into();
        assert!(work_answer(&query, bad).is_err());
    }

    /// A resolution is `failed{detail}` or `done{result}`, nothing else, and
    /// every bound of the fields it carries holds.
    #[test]
    fn resolution_forms_strict() {
        let resolve = work_resolve(failed("agent exited"));
        let base = resolve.to_json()["data"].clone();
        let with = |resolution: Value| {
            let mut data = base.clone();
            data["resolution"] = resolution;
            Request::from_data(&data)
        };
        let snapshot = json!(done_snapshot());
        // The two valid forms, at their bounds.
        assert!(with(json!({"kind":"failed","detail":"x"})).is_ok());
        assert!(with(json!({"kind":"failed","detail":"x".repeat(1024)})).is_ok());
        assert!(with(json!({"kind":"done","result":snapshot})).is_ok());
        let mut tabs = snapshot.clone();
        tabs["text"] = json!("a\tb\nc");
        tabs["digest"] = json!(digest(b"a\tb\nc"));
        assert!(with(json!({"kind":"done","result":tabs})).is_ok());

        let mut bad_digest = snapshot.clone();
        bad_digest["digest"] = json!(digest(b"other"));
        let mut version_zero = snapshot.clone();
        version_zero["version"] = json!(0);
        let mut local_kind = snapshot.clone();
        local_kind["kind"] = json!("result");
        let mut extra_field = snapshot.clone();
        extra_field["extra"] = json!(1);
        // As `work_complete`'s result: a NUL is refused, nothing else of the
        // text is (a snapshot's text is the publisher's).
        let mut nul = snapshot.clone();
        nul["text"] = json!("a\0b");
        nul["digest"] = json!(digest("a\0b".as_bytes()));
        let invalid: Vec<(&str, Value)> = vec![
            ("no kind", json!({"detail":"x"})),
            ("unknown kind", json!({"kind":"unknown","detail":"x"})),
            (
                "another kind",
                json!({"kind":"completed","result":snapshot}),
            ),
            ("kind is a case off", json!({"kind":"Failed","detail":"x"})),
            ("failed without detail", json!({"kind":"failed"})),
            (
                "failed with a null detail",
                json!({"kind":"failed","detail":null}),
            ),
            (
                "failed with an empty detail",
                json!({"kind":"failed","detail":""}),
            ),
            (
                "failed detail too long",
                json!({"kind":"failed","detail":"x".repeat(1025)}),
            ),
            (
                "failed detail with a control character",
                json!({"kind":"failed","detail":"bell \u{7}"}),
            ),
            (
                "failed detail with a NUL",
                json!({"kind":"failed","detail":"a\0b"}),
            ),
            (
                "failed detail is a number",
                json!({"kind":"failed","detail":1}),
            ),
            (
                "failed with a result",
                json!({"kind":"failed","detail":"x","result":snapshot}),
            ),
            (
                "failed with an unknown field",
                json!({"kind":"failed","detail":"x","by":"owner"}),
            ),
            ("done without a result", json!({"kind":"done"})),
            (
                "done with a null result",
                json!({"kind":"done","result":null}),
            ),
            (
                "done with a detail",
                json!({"kind":"done","result":snapshot,"detail":"x"}),
            ),
            (
                "done with an unknown field",
                json!({"kind":"done","result":snapshot,"extra":1}),
            ),
            (
                "done digest mismatch",
                json!({"kind":"done","result":bad_digest}),
            ),
            (
                "done version zero",
                json!({"kind":"done","result":version_zero}),
            ),
            (
                "done with a local-only kind",
                json!({"kind":"done","result":local_kind}),
            ),
            (
                "done snapshot with an unknown field",
                json!({"kind":"done","result":extra_field}),
            ),
            (
                "done snapshot with a NUL",
                json!({"kind":"done","result":nul}),
            ),
            ("a string", json!("failed")),
            ("an array", json!([{"kind":"failed","detail":"x"}])),
            ("null", Value::Null),
            ("an empty object", json!({})),
        ];
        for (name, resolution) in invalid {
            assert!(with(resolution).is_err(), "{name}");
        }
        // The request's own fields: a resolution, a task id (a UUID v4, or
        // a selector's UUID v5: `the_owners_ops_name_a_selector_task`), no
        // more.
        let mut missing = base.clone();
        missing.as_object_mut().unwrap().remove("resolution");
        assert!(Request::from_data(&missing).is_err());
        let mut no_task = base.clone();
        no_task.as_object_mut().unwrap().remove("task_id");
        assert!(Request::from_data(&no_task).is_err());
        for task_id in [
            "6ba7b810-9dad-31d1-80b4-00c04fd430c8",
            "6BA7B810-9DAD-51D1-80B4-00C04FD430C8",
            "not a uuid",
        ] {
            let mut bad = base.clone();
            bad["task_id"] = json!(task_id);
            assert!(Request::from_data(&bad).is_err(), "{task_id}");
        }
        let mut extra = base.clone();
        extra["extra"] = json!(1);
        assert!(Request::from_data(&extra).is_err());
        // The interrupt has no resolution and no other field.
        let mut interrupt = work_interrupt().to_json()["data"].clone();
        assert!(Request::from_data(&interrupt).is_ok());
        interrupt["resolution"] = json!({"kind":"failed","detail":"x"});
        assert!(Request::from_data(&interrupt).is_err());
    }

    /// A `failed` resolution's `detail` is kept exactly as given (the client
    /// doesn't compare it), but it says something: one that is blank after
    /// trimming white space, or that carries a Cf character (bidi controls,
    /// zero-width characters: the framing module's rule), is refused.
    #[test]
    fn failed_detail_is_not_blank_and_has_no_cf_character() {
        let data = |detail: &str| {
            let mut data = work_resolve(failed("x")).to_json()["data"].clone();
            data["resolution"]["detail"] = json!(detail);
            data
        };
        for good in [
            "agent exited",
            "  agent exited ",
            "the owner checked: nothing ran",
            "é ü 中文",
        ] {
            assert!(Request::from_data(&data(good)).is_ok(), "{good:?}");
        }
        for bad in [
            "",
            " ",
            "   ",
            "\u{3000}",
            "a\u{200B}b",
            "\u{202E}detail",
            "x\u{2066}y",
            "\u{FEFF}x",
            "a\nb",
        ] {
            assert!(Request::from_data(&data(bad)).is_err(), "{bad:?}");
        }
    }

    /// `resolved{by, at}` is the resolver and the time, on a settled task
    /// only; a status without it is as it was.
    #[test]
    fn resolved_is_the_resolver_and_the_time_of_a_settled_task() {
        let task = super::super::new_id();
        let query = Request::WorkQuery {
            v: 1,
            id: super::super::new_id(),
            host: reply_host(),
            task_id: task.clone(),
        };
        let build = |state: WorkState, resolved: Option<Resolved>| {
            let mut work = work_status(&task, state);
            if state == WorkState::Completed {
                work.result = Some(done_snapshot());
            }
            work.resolved = resolved;
            work_answer(&query, work)
        };
        let by = |by: &str, at: u64| Some(Resolved { by: by.into(), at });
        // The resolver is the task's delegated sender or the owner
        // (`member:` or `service:` and an id of 1-128 bytes), or the host's
        // own `local` command. Only a delegated task is resolved, so a
        // browser grant never is one.
        let long_id = "x".repeat(128);
        for who in [
            "member:dev-phone",
            "service:svc-bot",
            "local",
            "member:x",
            &format!("member:{long_id}"),
            &format!("service:{long_id}"),
            "member:a.b_c:d-e",
        ] {
            assert!(build(WorkState::Failed, by(who, 1)).is_ok(), "{who}");
        }
        assert!(
            build(
                WorkState::Completed,
                by("member:dev-phone", MAX_SAFE_INTEGER)
            )
            .is_ok()
        );
        for (why, state, resolved) in [
            ("no resolver", WorkState::Failed, by("", 1)),
            (
                "a resolver with a space",
                WorkState::Failed,
                by("member: x", 1),
            ),
            ("a bare id", WorkState::Failed, by("x", 1)),
            ("a prefix and no id", WorkState::Failed, by("member:", 1)),
            ("an unknown prefix", WorkState::Failed, by("whatever:y", 1)),
            (
                "a host sender (it has no work_resolve)",
                WorkState::Failed,
                by("host:host-a", 1),
            ),
            (
                "a browser grant (its tasks keep v1 and are never resolved)",
                WorkState::Failed,
                by("browser:grant-1", 1),
            ),
            (
                "a prefix of another case",
                WorkState::Failed,
                by("Member:x", 1),
            ),
            ("local with an id", WorkState::Failed, by("local:x", 1)),
            (
                "a prefix with a space",
                WorkState::Failed,
                by("service:a b", 1),
            ),
            (
                "an id over 128 bytes",
                WorkState::Failed,
                by(&format!("member:{}", "x".repeat(129)), 1),
            ),
            (
                "a resolver over 128 bytes, no prefix",
                WorkState::Failed,
                by(&"x".repeat(129), 1),
            ),
            (
                "an unsafe time",
                WorkState::Failed,
                by("local", MAX_SAFE_INTEGER + 1),
            ),
            ("a queued task", WorkState::Queued, by("local", 1)),
            ("a running task", WorkState::Submitted, by("local", 1)),
            (
                "an unknown outcome",
                WorkState::OutcomeUnknown,
                by("local", 1),
            ),
            ("an expired task", WorkState::Expired, by("local", 1)),
        ] {
            assert!(build(state, resolved).is_err(), "{why}");
        }
        // Unknown fields of `resolved`, or one of another type.
        let good = serde_json::to_value(ResultBody::Work {
            work: {
                let mut work = work_status(&task, WorkState::Failed);
                work.resolved = by("local", 1);
                work
            },
        })
        .unwrap();
        for edit in [
            |v: &mut Value| v["work"]["resolved"]["extra"] = json!(1),
            |v: &mut Value| v["work"]["resolved"]["at"] = json!("1"),
            |v: &mut Value| v["work"]["resolved"]["by"] = json!(null),
            |v: &mut Value| v["work"]["resolved"] = json!("local"),
            // Absent fields are omitted, never `null`.
            |v: &mut Value| v["work"]["resolved"] = json!(null),
        ] {
            let mut bad = good.clone();
            edit(&mut bad);
            assert!(serde_json::from_value::<ResultBody>(bad).is_err());
        }
        // Omitted, the status is as before; present, it reads back.
        let mut omitted = good.clone();
        omitted["work"].as_object_mut().unwrap().remove("resolved");
        let ResultBody::Work { work } = serde_json::from_value(omitted).unwrap() else {
            panic!("work")
        };
        assert_eq!(work.resolved, None);
        assert!(matches!(
            serde_json::from_value::<ResultBody>(good).unwrap(),
            ResultBody::Work { work } if work.resolved == by("local", 1)
        ));
    }

    /// A status that says `"resolved": null` is no `work` result: the
    /// host never writes it, and a reader that took it would let an SDK
    /// drift from "omitted, never null".
    #[test]
    fn resolved_null_is_refused() {
        let task = super::super::new_id();
        let query = Request::WorkQuery {
            v: 1,
            id: super::super::new_id(),
            host: reply_host(),
            task_id: task.clone(),
        };
        let mut wire = result(
            &super::super::new_id(),
            query.id(),
            query.host(),
            &super::super::new_id(),
            "channel",
            ResultBody::Work {
                work: work_status(&task, WorkState::Failed),
            },
        );
        assert!(Response::from_data(&wire["data"]).is_ok());
        wire["data"]["result"]["work"]["resolved"] = json!(null);
        assert!(Response::from_data(&wire["data"]).is_err());
    }

    const SES_A: &str = "ses-aaaaaaaaaaaa";
    const SES_B: &str = "ses-bbbbbbbbbbbb";
    const GEN_A: &str = "22222222-2222-4222-8222-222222222222";
    const GEN_B: &str = "33333333-3333-4333-8333-333333333333";

    fn host_routes(session: Option<(&str, &str)>) -> Request {
        Request::HostRoutes {
            v: 1,
            id: super::super::new_id(),
            host: reply_host(),
            session_id: session.map(|(s, _)| s.to_owned()),
            process_gen: session.map(|(_, g)| g.to_owned()),
            include_workspace: None,
        }
    }

    fn session(session_id: &str, process_gen: &str) -> RouteSession {
        RouteSession {
            session_id: session_id.into(),
            process_gen: process_gen.into(),
        }
    }

    fn route(id: &str, sessions: Vec<RouteSession>) -> RouteInfo {
        RouteInfo {
            id: id.into(),
            revision: 1,
            profile_id: "backend".into(),
            label: "Backend Claude".into(),
            sessions,
        }
    }

    /// The `host_work_result` for `request` carrying `routes` as they are,
    /// read back (`Err` when the reader refuses it).
    fn routes_answer(request: &Request, routes: Vec<RouteInfo>) -> Result<Response, &'static str> {
        let json = result(
            &super::super::new_id(),
            request.id(),
            request.host(),
            &super::super::new_id(),
            "channel",
            ResultBody::Routes { routes },
        );
        Response::from_data(&json["data"])
    }

    /// `host_routes` is a `host.routes` request with exactly the fields of
    /// `host_profiles`, and a session named by both of its ids or by none
    /// (agreed with Astation, #120 comment 7370905131).
    #[test]
    fn host_routes_names_a_session_by_both_ids_or_none() {
        assert_eq!(ROUTES_FEATURE, "host.routes");
        for request in [host_routes(None), host_routes(Some((SES_A, GEN_A)))] {
            assert_eq!(request.feature(), ROUTES_FEATURE);
            assert!(!request.is_launch());
            let data = request.to_json()["data"].clone();
            assert_eq!(data["op"], "host_routes");
            assert_eq!(Request::from_data(&data), Ok(request.clone()));
            assert_eq!(
                Request::decode(request.to_json().to_string().as_bytes()),
                Ok(request)
            );
        }
        let all = host_routes(None);
        assert_eq!(
            all.to_json()["data"],
            json!({"v": 1, "id": all.id(), "host": reply_host(), "op": "host_routes"})
        );
        let one = host_routes(Some((SES_A, GEN_A)));
        let data = one.to_json()["data"].clone();
        assert_eq!(data["session_id"], SES_A);
        assert_eq!(data["process_gen"], GEN_A);
        for (what, edit) in [
            (
                "no process_gen",
                (|d: &mut Value| {
                    d.as_object_mut().unwrap().remove("process_gen");
                }) as fn(&mut Value),
            ),
            ("no session_id", |d| {
                d.as_object_mut().unwrap().remove("session_id");
            }),
            ("null ids", |d| {
                d["session_id"] = Value::Null;
                d["process_gen"] = Value::Null;
            }),
            ("a null process_gen", |d| d["process_gen"] = Value::Null),
            ("an uppercase session id", |d| {
                d["session_id"] = json!("ses-AAAAAAAAAAAA")
            }),
            ("a short session id", |d| {
                d["session_id"] = json!("ses-aaaa")
            }),
            ("a session id that is no string", |d| {
                d["session_id"] = json!(1)
            }),
            ("a UUID v5 process_gen", |d| {
                d["process_gen"] = json!("80160896-4fcd-5e6e-adac-98bac5497321")
            }),
            ("an uppercase process_gen", |d| {
                d["process_gen"] = json!("AAAAAAAA-0000-4000-8000-0000000000AB")
            }),
            ("a route", |d| d["route_id"] = json!("backend")),
            ("principals", |d| {
                d["principals"] = json!(["member:dev-phone"])
            }),
            ("v 2", |d| d["v"] = json!(2)),
            ("no host", |d| {
                d.as_object_mut().unwrap().remove("host");
            }),
            ("an id that is no UUID v4", |d| d["id"] = json!("routes-1")),
        ] {
            let mut bad = data.clone();
            edit(&mut bad);
            assert!(Request::from_data(&bad).is_err(), "{what}: {bad}");
        }
    }

    /// A `routes` result reads only as the reply's shape: at most 64 routes,
    /// sorted by `id` and each once; each route's revision a safe positive
    /// integer, its profile's label as `host_profiles` has it, its sessions
    /// sorted by `session_id` and each once (at most 64); nothing else (never
    /// a route's `principals`).
    #[test]
    fn a_routes_result_is_sorted_bounded_and_strict() {
        let request = host_routes(None);
        let good = vec![
            route(
                "backend",
                vec![session(SES_A, GEN_A), session(SES_B, GEN_B)],
            ),
            route("frontend", vec![]),
        ];
        let answer = routes_answer(&request, good.clone()).unwrap();
        assert!(answer.answers(&request));
        let wire = serde_json::to_value(&answer.result).unwrap();
        assert_eq!(
            wire,
            json!({"kind": "routes", "routes": [
                {"id": "backend", "revision": 1, "profile_id": "backend",
                 "label": "Backend Claude", "sessions": [
                    {"session_id": SES_A, "process_gen": GEN_A},
                    {"session_id": SES_B, "process_gen": GEN_B}]},
                {"id": "frontend", "revision": 1, "profile_id": "backend",
                 "label": "Backend Claude", "sessions": []}]})
        );
        assert!(routes_answer(&request, vec![]).unwrap().answers(&request));
        // 64 routes read; 65 don't.
        let many = |n: usize| -> Vec<RouteInfo> {
            (0..n).map(|i| route(&format!("r{i:03}"), vec![])).collect()
        };
        assert!(routes_answer(&request, many(MAX_ROUTES)).is_ok());
        assert!(routes_answer(&request, many(MAX_ROUTES + 1)).is_err());
        // 64 sessions in a route read; 65 don't.
        let sessions = |n: usize| -> Vec<RouteSession> {
            (0..n)
                .map(|i| {
                    let (high, low) = (
                        (b'a' + (i / 26) as u8) as char,
                        (b'a' + (i % 26) as u8) as char,
                    );
                    session(&format!("ses-aaaaaaaaaa{high}{low}"), GEN_A)
                })
                .collect()
        };
        assert!(routes_answer(&request, vec![route("a", sessions(MAX_ROUTE_SESSIONS))]).is_ok());
        assert!(
            routes_answer(&request, vec![route("a", sessions(MAX_ROUTE_SESSIONS + 1))]).is_err()
        );
        for (what, edit) in [
            (
                "routes out of order",
                (|r: &mut Vec<RouteInfo>| r.swap(0, 1)) as fn(&mut Vec<RouteInfo>),
            ),
            ("a route twice", |r| r[1].id = r[0].id.clone()),
            ("revision 0", |r| r[0].revision = 0),
            ("an unsafe revision", |r| {
                r[0].revision = MAX_SAFE_INTEGER + 1
            }),
            ("an id out of its form", |r| r[0].id = "back end".into()),
            ("an empty id", |r| r[0].id = String::new()),
            ("a profile id out of its form", |r| {
                r[0].profile_id = "back end".into()
            }),
            ("an empty label", |r| r[0].label = String::new()),
            ("a label over 128 bytes", |r| r[0].label = "x".repeat(129)),
            ("a control character in a label", |r| {
                r[0].label = "Back\nend".into()
            }),
            ("sessions out of order", |r| r[0].sessions.swap(0, 1)),
            ("a session twice", |r| {
                let first = r[0].sessions[0].clone();
                r[0].sessions[1] = first;
            }),
            ("a session twice, at two generations", |r| {
                r[0].sessions[1].session_id = SES_A.into();
            }),
            ("a session id out of its form", |r| {
                r[0].sessions[0].session_id = "ses-A".into()
            }),
            ("a process_gen that is no UUID v4", |r| {
                r[0].sessions[0].process_gen = "80160896-4fcd-5e6e-adac-98bac5497321".into()
            }),
        ] {
            let mut bad = good.clone();
            edit(&mut bad);
            assert!(routes_answer(&request, bad.clone()).is_err(), "{what}");
            assert!(!routes_valid(&bad), "{what}");
        }
        // A label of 128 bytes, any script, reads.
        let mut long = good.clone();
        long[0].label = "é".repeat(64);
        assert!(routes_answer(&request, long).is_ok());
        // Exact fields: nothing more, nothing less, never `null`.
        let wire = result(
            &super::super::new_id(),
            request.id(),
            request.host(),
            &super::super::new_id(),
            "channel",
            ResultBody::Routes { routes: good },
        );
        assert!(Response::from_data(&wire["data"]).is_ok());
        for (what, edit) in [
            (
                "a route's principals",
                (|r: &mut Value| r["routes"][0]["principals"] = json!(["member:dev-phone"]))
                    as fn(&mut Value),
            ),
            ("a route's provider", |r| {
                r["routes"][0]["provider"] = json!("claude")
            }),
            ("no label", |r| {
                r["routes"][0].as_object_mut().unwrap().remove("label");
            }),
            ("a null label", |r| r["routes"][0]["label"] = Value::Null),
            ("no sessions", |r| {
                r["routes"][0].as_object_mut().unwrap().remove("sessions");
            }),
            ("null sessions", |r| {
                r["routes"][0]["sessions"] = Value::Null
            }),
            ("no revision", |r| {
                r["routes"][0].as_object_mut().unwrap().remove("revision");
            }),
            ("a revision as text", |r| {
                r["routes"][0]["revision"] = json!("1")
            }),
            // Floats aren't in the shared vectors (strict I-JSON, integers
            // only; a binding suite's own JSON writer may print 1.0 as 1):
            // here, as a reader gets them.
            ("a revision as a float", |r| {
                r["routes"][0]["revision"] = json!(1.0)
            }),
            ("a revision with a fraction", |r| {
                r["routes"][0]["revision"] = json!(1.5)
            }),
            ("a negative revision", |r| {
                r["routes"][0]["revision"] = json!(-1)
            }),
            ("a revision as a boolean", |r| {
                r["routes"][0]["revision"] = json!(true)
            }),
            ("no profile_id", |r| {
                r["routes"][0].as_object_mut().unwrap().remove("profile_id");
            }),
            ("a session's extra field", |r| {
                r["routes"][0]["sessions"][0]["state"] = json!("ready")
            }),
            ("a session without its process_gen", |r| {
                r["routes"][0]["sessions"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("process_gen");
            }),
            ("a session as its id", |r| {
                r["routes"][0]["sessions"][0] = json!(SES_A)
            }),
            ("no routes", |r| {
                r.as_object_mut().unwrap().remove("routes");
            }),
            ("null routes", |r| r["routes"] = Value::Null),
            ("a field beside the routes", |r| r["more"] = json!(false)),
        ] {
            let mut bad = wire.clone();
            edit(&mut bad["data"]["result"]);
            assert!(Response::from_data(&bad["data"]).is_err(), "{what}");
        }
    }

    /// The host's builder sorts what it found (routes by `id`, each route's
    /// sessions by `session_id`) and refuses what no reader takes.
    #[test]
    fn the_routes_builder_sorts_and_refuses_what_no_reader_takes() {
        let built = routes_result(vec![
            route("frontend", vec![]),
            route(
                "backend",
                vec![session(SES_B, GEN_B), session(SES_A, GEN_A)],
            ),
        ])
        .unwrap();
        let ResultBody::Routes { routes } = &built else {
            panic!("routes")
        };
        assert_eq!(
            routes.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            ["backend", "frontend"]
        );
        assert_eq!(
            routes[0].sessions,
            [session(SES_A, GEN_A), session(SES_B, GEN_B)]
        );
        let request = host_routes(None);
        let ResultBody::Routes { routes } = built else {
            unreachable!()
        };
        assert!(routes_answer(&request, routes).is_ok());
        assert_eq!(
            routes_result(vec![]),
            Ok(ResultBody::Routes { routes: vec![] })
        );
        for bad in [
            vec![route("a", vec![]), route("a", vec![])],
            vec![route(
                "a",
                vec![session(SES_A, GEN_A), session(SES_A, GEN_B)],
            )],
            (0..=MAX_ROUTES)
                .map(|i| route(&format!("r{i:03}"), vec![]))
                .collect(),
            vec![RouteInfo {
                label: String::new(),
                ..route("a", vec![])
            }],
            vec![RouteInfo {
                revision: 0,
                ..route("a", vec![])
            }],
        ] {
            assert_eq!(routes_result(bad), Err("invalid host work result"));
        }
    }

    /// A `routes` result answers its `host_routes` (its `re`, its host);
    /// asked for one session, only when every route lists that session at
    /// the process generation asked (no route is an answer too: the session
    /// matches none). It answers no other request, and no other result
    /// answers a `host_routes`.
    #[test]
    fn routes_answer_their_request_and_list_the_session_asked() {
        let all = host_routes(None);
        let both = vec![
            route(
                "backend",
                vec![session(SES_A, GEN_A), session(SES_B, GEN_B)],
            ),
            route("frontend", vec![session(SES_B, GEN_B)]),
        ];
        assert!(routes_answer(&all, both.clone()).unwrap().answers(&all));
        let one = host_routes(Some((SES_B, GEN_B)));
        assert!(routes_answer(&one, both.clone()).unwrap().answers(&one));
        assert!(routes_answer(&one, vec![]).unwrap().answers(&one));
        let a = host_routes(Some((SES_A, GEN_A)));
        assert!(!routes_answer(&a, both.clone()).unwrap().answers(&a));
        assert!(
            routes_answer(&a, vec![both[0].clone()])
                .unwrap()
                .answers(&a)
        );
        let other_gen = host_routes(Some((SES_B, GEN_A)));
        assert!(
            !routes_answer(&other_gen, both.clone())
                .unwrap()
                .answers(&other_gen)
        );
        // Another request's id or host: no answer.
        let mut answer = routes_answer(&all, both.clone()).unwrap();
        answer.re = super::super::new_id();
        assert!(!answer.answers(&all));
        let mut answer = routes_answer(&all, both.clone()).unwrap();
        answer.host.host_trust_gen += 1;
        assert!(!answer.answers(&all));
        // A `routes` result answers no `host_profiles`, and a `profiles`
        // result no `host_routes`.
        let profiles = Request::Profiles {
            v: 1,
            id: all.id().to_owned(),
            host: reply_host(),
        };
        assert!(!routes_answer(&all, both).unwrap().answers(&profiles));
        let json = result(
            &super::super::new_id(),
            all.id(),
            all.host(),
            &super::super::new_id(),
            "channel",
            ResultBody::Profiles { profiles: vec![] },
        );
        let listed = Response::from_data(&json["data"]).unwrap();
        assert!(listed.answers(&profiles));
        assert!(!listed.answers(&all));
    }

    // ------------------------------------- host_routes' workspace form

    const WS_ONE: &str = "ws-aaaaaaaaaaaa";
    const WS_TWO: &str = "ws-bbbbbbbbbbbb";

    fn workspace_host_routes(session: Option<(&str, &str)>) -> Request {
        let Request::HostRoutes {
            v,
            id,
            host,
            session_id,
            process_gen,
            ..
        } = host_routes(session)
        else {
            unreachable!()
        };
        Request::HostRoutes {
            v,
            id,
            host,
            session_id,
            process_gen,
            include_workspace: Some(true),
        }
    }

    fn workspace_session(
        session_id: &str,
        process_gen: &str,
        workspace_id: &str,
    ) -> WorkspaceRouteSession {
        WorkspaceRouteSession {
            session_id: session_id.into(),
            process_gen: process_gen.into(),
            workspace_id: workspace_id.into(),
        }
    }

    fn workspace_route(id: &str, sessions: Vec<WorkspaceRouteSession>) -> WorkspaceRouteInfo {
        WorkspaceRouteInfo {
            id: id.into(),
            revision: 1,
            profile_id: "backend".into(),
            label: "Backend Claude".into(),
            sessions,
        }
    }

    fn workspace_routes_answer(
        request: &Request,
        routes: Vec<WorkspaceRouteInfo>,
    ) -> Result<Response, &'static str> {
        let json = result(
            &super::super::new_id(),
            request.id(),
            request.host(),
            &super::super::new_id(),
            "channel",
            ResultBody::WorkspaceRoutes { routes },
        );
        Response::from_data(&json["data"])
    }

    /// The opt-in (Astation's choice, #120 comment 7476817767): `host_routes`
    /// with `include_workspace: true`, still a `host.routes` request; `false`,
    /// `null` or another type refused, as `discard: false` is; absent, the
    /// request's bytes as before. A client sends it only to a host listing
    /// both `host.routes` and `host.workspaces`.
    #[test]
    fn host_routes_asks_for_the_workspace_form_with_true_only() {
        for request in [
            workspace_host_routes(None),
            workspace_host_routes(Some((SES_A, GEN_A))),
        ] {
            assert_eq!(request.feature(), ROUTES_FEATURE);
            assert!(request.asks_workspace_routes());
            let data = request.to_json()["data"].clone();
            assert_eq!(data["include_workspace"], true);
            assert_eq!(Request::from_data(&data), Ok(request.clone()));
            assert_eq!(
                Request::decode(request.to_json().to_string().as_bytes()),
                Ok(request)
            );
        }
        let plain = host_routes(None);
        assert!(!plain.asks_workspace_routes());
        assert!(
            !plain.to_json()["data"]
                .as_object()
                .unwrap()
                .contains_key("include_workspace")
        );
        let data = workspace_host_routes(None).to_json()["data"].clone();
        for value in [
            json!(false),
            Value::Null,
            json!("true"),
            json!(1),
            json!([true]),
            json!({}),
        ] {
            let mut bad = data.clone();
            bad["include_workspace"] = value;
            assert!(Request::from_data(&bad).is_err(), "{bad}");
        }
        // Still a session by both of its ids, or none.
        let mut half = data.clone();
        half["session_id"] = json!(SES_A);
        assert!(Request::from_data(&half).is_err());

        // The gate: both features listed.
        let both = [ROUTES_FEATURE, WORKSPACES_FEATURE];
        assert!(workspace_routes_allowed(&both));
        assert!(workspace_routes_allowed(&[
            "host.work".to_string(),
            WORKSPACES_FEATURE.to_string(),
            ROUTES_FEATURE.to_string(),
        ]));
        for features in [
            &[ROUTES_FEATURE][..],
            &[WORKSPACES_FEATURE][..],
            &[][..],
            &["host.routes.v2", "host.workspaces"][..],
        ] {
            assert!(!workspace_routes_allowed(features), "{features:?}");
        }
        assert!(plain.available_in(&[ROUTES_FEATURE]));
        assert!(!workspace_host_routes(None).available_in(&[ROUTES_FEATURE]));
        assert!(workspace_host_routes(None).available_in(&both));
        assert!(!workspace_host_routes(None).available_in(&[WORKSPACES_FEATURE]));
    }

    /// A `workspace_routes` result reads only as its shape: a `routes`
    /// result's, each session with a `workspace_id` of its form; an
    /// ordinary session entry in it is no result, nor a workspace session
    /// in a `routes` result; the same bounds.
    #[test]
    fn a_workspace_routes_result_is_strict_and_bounded() {
        let request = workspace_host_routes(None);
        let good = vec![
            workspace_route(
                "backend",
                vec![
                    workspace_session(SES_A, GEN_A, WS_ONE),
                    workspace_session(SES_B, GEN_B, WS_TWO),
                ],
            ),
            workspace_route("frontend", vec![workspace_session(SES_B, GEN_B, WS_TWO)]),
        ];
        let answer = workspace_routes_answer(&request, good.clone()).unwrap();
        assert!(answer.answers(&request));
        assert_eq!(
            serde_json::to_value(&answer.result).unwrap(),
            json!({"kind": "workspace_routes", "routes": [
                {"id": "backend", "revision": 1, "profile_id": "backend",
                 "label": "Backend Claude", "sessions": [
                    {"session_id": SES_A, "process_gen": GEN_A, "workspace_id": WS_ONE},
                    {"session_id": SES_B, "process_gen": GEN_B, "workspace_id": WS_TWO}]},
                {"id": "frontend", "revision": 1, "profile_id": "backend",
                 "label": "Backend Claude", "sessions": [
                    {"session_id": SES_B, "process_gen": GEN_B, "workspace_id": WS_TWO}]}]})
        );
        assert!(workspace_routes_answer(&request, vec![]).is_ok());
        let many = |n: usize| -> Vec<WorkspaceRouteInfo> {
            (0..n)
                .map(|i| workspace_route(&format!("r{i:03}"), vec![]))
                .collect()
        };
        assert!(workspace_routes_answer(&request, many(MAX_ROUTES)).is_ok());
        assert!(workspace_routes_answer(&request, many(MAX_ROUTES + 1)).is_err());
        let sessions = |n: usize| -> Vec<WorkspaceRouteSession> {
            (0..n)
                .map(|i| {
                    let (high, low) = (
                        (b'a' + (i / 26) as u8) as char,
                        (b'a' + (i % 26) as u8) as char,
                    );
                    workspace_session(&format!("ses-aaaaaaaaaa{high}{low}"), GEN_A, WS_ONE)
                })
                .collect()
        };
        assert!(
            workspace_routes_answer(
                &request,
                vec![workspace_route("a", sessions(MAX_ROUTE_SESSIONS))]
            )
            .is_ok()
        );
        assert!(
            workspace_routes_answer(
                &request,
                vec![workspace_route("a", sessions(MAX_ROUTE_SESSIONS + 1))]
            )
            .is_err()
        );
        type Edit = fn(&mut Vec<WorkspaceRouteInfo>);
        let cases: [(&str, Edit); 9] = [
            ("routes out of order", |r| r.swap(0, 1)),
            ("a route twice", |r| r[1].id = r[0].id.clone()),
            ("sessions out of order", |r| r[0].sessions.swap(0, 1)),
            ("a session twice", |r| {
                let first = r[0].sessions[0].clone();
                r[0].sessions[1] = first;
            }),
            ("a session id as the workspace", |r| {
                r[0].sessions[0].workspace_id = SES_A.into()
            }),
            ("an uppercase workspace id", |r| {
                r[0].sessions[0].workspace_id = "ws-AAAAAAAAAAAA".into()
            }),
            ("an empty workspace id", |r| {
                r[0].sessions[0].workspace_id = String::new()
            }),
            // One session, one workspace, across routes.
            ("a session in two workspaces across routes", |r| {
                r[1].sessions[0].workspace_id = WS_ONE.into()
            }),
            ("a session twice in a route, in two workspaces", |r| {
                let mut twin = r[0].sessions[1].clone();
                twin.workspace_id = WS_ONE.into();
                r[0].sessions.push(twin);
            }),
        ];
        for (what, edit) in cases {
            let mut bad = good.clone();
            edit(&mut bad);
            assert!(
                workspace_routes_answer(&request, bad.clone()).is_err(),
                "{what}"
            );
            assert!(!workspace_routes_valid(&bad), "{what}");
        }
        let wire = result(
            &super::super::new_id(),
            request.id(),
            request.host(),
            &super::super::new_id(),
            "channel",
            ResultBody::WorkspaceRoutes { routes: good },
        );
        for (what, edit) in [
            (
                "an ordinary session entry",
                (|r: &mut Value| {
                    r["routes"][0]["sessions"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("workspace_id");
                }) as fn(&mut Value),
            ),
            ("a null workspace id", |r| {
                r["routes"][0]["sessions"][0]["workspace_id"] = Value::Null
            }),
            ("a workspace id that is no string", |r| {
                r["routes"][0]["sessions"][0]["workspace_id"] = json!(1)
            }),
            ("a session's extra field", |r| {
                r["routes"][0]["sessions"][0]["workspace_path"] = json!("atem")
            }),
            ("a route's principals", |r| {
                r["routes"][0]["principals"] = json!(["member:dev-phone"])
            }),
            ("the ordinary kind", |r| r["kind"] = json!("routes")),
        ] {
            let mut bad = wire.clone();
            edit(&mut bad["data"]["result"]);
            assert!(Response::from_data(&bad["data"]).is_err(), "{what}");
        }
        // And the reverse: a workspace session in an ordinary result.
        let ordinary = host_routes(None);
        let mut bad = result(
            &super::super::new_id(),
            ordinary.id(),
            ordinary.host(),
            &super::super::new_id(),
            "channel",
            ResultBody::Routes {
                routes: vec![route("backend", vec![session(SES_A, GEN_A)])],
            },
        );
        bad["data"]["result"]["routes"][0]["sessions"][0]["workspace_id"] = json!(WS_ONE);
        assert!(Response::from_data(&bad["data"]).is_err());
    }

    /// Each form answers only the request that asks for it: `routes` a
    /// `host_routes` without `include_workspace`, `workspace_routes` one
    /// with it; asked for one session, every route listing it at the
    /// process generation asked, as before.
    #[test]
    fn each_routes_form_answers_only_its_own_request() {
        let plain = host_routes(None);
        let opted = workspace_host_routes(None);
        let ordinary = vec![route("backend", vec![session(SES_A, GEN_A)])];
        let with_workspace = vec![workspace_route(
            "backend",
            vec![workspace_session(SES_A, GEN_A, WS_ONE)],
        )];
        assert!(
            routes_answer(&plain, ordinary.clone())
                .unwrap()
                .answers(&plain)
        );
        assert!(
            workspace_routes_answer(&opted, with_workspace.clone())
                .unwrap()
                .answers(&opted)
        );
        // Cross-paired, with the other request's id and host: no answer.
        let mut cross = routes_answer(&plain, ordinary.clone()).unwrap();
        cross.re = opted.id().into();
        assert!(!cross.answers(&opted));
        let mut cross = workspace_routes_answer(&opted, with_workspace.clone()).unwrap();
        cross.re = plain.id().into();
        assert!(!cross.answers(&plain));
        // Empty lists too.
        let mut cross = routes_answer(&plain, vec![]).unwrap();
        cross.re = opted.id().into();
        assert!(!cross.answers(&opted));
        let mut cross = workspace_routes_answer(&opted, vec![]).unwrap();
        cross.re = plain.id().into();
        assert!(!cross.answers(&plain));
        // One session in two workspaces across routes: no result, whatever
        // was asked.
        let split = vec![
            workspace_route("backend", vec![workspace_session(SES_A, GEN_A, WS_ONE)]),
            workspace_route("frontend", vec![workspace_session(SES_A, GEN_A, WS_TWO)]),
        ];
        let named = workspace_host_routes(Some((SES_A, GEN_A)));
        assert!(workspace_routes_answer(&opted, split.clone()).is_err());
        assert!(workspace_routes_answer(&named, split.clone()).is_err());
        // In the same workspace under both: it reads and answers.
        let mut same = split;
        same[1].sessions[0].workspace_id = WS_ONE.into();
        assert!(
            workspace_routes_answer(&named, same.clone())
                .unwrap()
                .answers(&named)
        );
        assert!(
            workspace_routes_answer(&opted, same)
                .unwrap()
                .answers(&opted)
        );
        // One session: listed at the asked process generation, or no answer.
        let one = workspace_host_routes(Some((SES_A, GEN_A)));
        assert!(
            workspace_routes_answer(&one, with_workspace.clone())
                .unwrap()
                .answers(&one)
        );
        assert!(workspace_routes_answer(&one, vec![]).unwrap().answers(&one));
        let other = workspace_host_routes(Some((SES_A, GEN_B)));
        assert!(
            !workspace_routes_answer(&other, with_workspace.clone())
                .unwrap()
                .answers(&other)
        );
        let b = workspace_host_routes(Some((SES_B, GEN_B)));
        assert!(
            !workspace_routes_answer(&b, with_workspace.clone())
                .unwrap()
                .answers(&b)
        );
        // No other request is answered by it.
        let profiles = Request::Profiles {
            v: 1,
            id: opted.id().to_owned(),
            host: reply_host(),
        };
        assert!(
            !workspace_routes_answer(&opted, with_workspace)
                .unwrap()
                .answers(&profiles)
        );
    }

    /// The host's builder sorts the routes and their sessions and refuses
    /// what no reader takes.
    #[test]
    fn the_workspace_routes_builder_sorts_and_refuses_what_no_reader_takes() {
        let built = workspace_routes_result(vec![
            workspace_route("frontend", vec![]),
            workspace_route(
                "backend",
                vec![
                    workspace_session(SES_B, GEN_B, WS_TWO),
                    workspace_session(SES_A, GEN_A, WS_ONE),
                ],
            ),
        ])
        .unwrap();
        let ResultBody::WorkspaceRoutes { routes } = &built else {
            panic!("workspace_routes")
        };
        assert_eq!(routes[0].id, "backend");
        assert_eq!(
            routes[0].sessions,
            [
                workspace_session(SES_A, GEN_A, WS_ONE),
                workspace_session(SES_B, GEN_B, WS_TWO)
            ]
        );
        let request = workspace_host_routes(None);
        let ResultBody::WorkspaceRoutes { routes } = built else {
            unreachable!()
        };
        assert!(
            workspace_routes_answer(&request, routes)
                .unwrap()
                .answers(&request)
        );
        for bad in [
            vec![workspace_route("a", vec![]), workspace_route("a", vec![])],
            vec![workspace_route(
                "a",
                vec![
                    workspace_session(SES_A, GEN_A, WS_ONE),
                    workspace_session(SES_A, GEN_B, WS_ONE),
                ],
            )],
            vec![workspace_route(
                "a",
                vec![workspace_session(SES_A, GEN_A, "ws-1")],
            )],
            (0..=MAX_ROUTES)
                .map(|i| workspace_route(&format!("r{i:03}"), vec![]))
                .collect(),
        ] {
            assert_eq!(
                workspace_routes_result(bad),
                Err("invalid host work result")
            );
        }
    }

    /// The ordinary form is unchanged: byte-exact requests and results of
    /// the published reader's vectors (`atem-client-sdk-23faea080378`,
    /// `requests-v1.json` at 23faea08) read and serialize back to the same
    /// bytes (the requests in their canonical JSON, the results as
    /// written), and no `workspace_routes` result answers those requests.
    #[test]
    fn the_ordinary_routes_form_keeps_its_published_bytes() {
        const REQUESTS: [&str; 2] = [
            r#"{"data":{"host":{"account_id":"account","atem_device_id":"host","host_trust_gen":1},"id":"11111111-1111-4111-8111-111111111111","op":"host_routes","v":1},"type":"session"}"#,
            r#"{"data":{"host":{"account_id":"account","atem_device_id":"host","host_trust_gen":1},"id":"11111111-1111-4111-8111-111111111111","op":"host_routes","process_gen":"66666666-6666-4666-8666-666666666666","session_id":"ses-aaaaaaaaaaaa","v":1},"type":"session"}"#,
        ];
        const RESULTS: [&str; 3] = [
            r#"{"v":1,"op":"host_work_result","id":"33333333-3333-4333-8333-333333333333","re":"11111111-1111-4111-8111-111111111111","host":{"account_id":"account","atem_device_id":"host","host_trust_gen":1},"attachment_gen":"44444444-4444-4444-8444-444444444444","channel_id":"channel-1","result":{"kind":"routes","routes":[]}}"#,
            r#"{"v":1,"op":"host_work_result","id":"33333333-3333-4333-8333-333333333333","re":"11111111-1111-4111-8111-111111111111","host":{"account_id":"account","atem_device_id":"host","host_trust_gen":1},"attachment_gen":"44444444-4444-4444-8444-444444444444","channel_id":"channel-1","result":{"kind":"routes","routes":[{"id":"backend","revision":1,"profile_id":"backend","label":"Backend Claude","sessions":[{"session_id":"ses-aaaaaaaaaaaa","process_gen":"66666666-6666-4666-8666-666666666666"},{"session_id":"ses-bbbbbbbbbbbb","process_gen":"77777777-7777-4777-8777-777777777777"}]},{"id":"frontend","revision":1,"profile_id":"backend","label":"Backend Claude","sessions":[]}]}}"#,
            "{\"v\":1,\"op\":\"host_work_result\",\"id\":\"33333333-3333-4333-8333-333333333333\",\"re\":\"11111111-1111-4111-8111-111111111111\",\"host\":{\"account_id\":\"account\",\"atem_device_id\":\"host\",\"host_trust_gen\":1},\"attachment_gen\":\"44444444-4444-4444-8444-444444444444\",\"channel_id\":\"channel-1\",\"result\":{\"kind\":\"routes\",\"routes\":[{\"id\":\"backend\",\"revision\":1,\"profile_id\":\"backend\",\"label\":\"Back\u{200b}end\",\"sessions\":[]}]}}",
        ];
        let requests: Vec<Request> = REQUESTS
            .iter()
            .map(|text| {
                let request = Request::decode(text.as_bytes()).unwrap();
                assert!(!request.asks_workspace_routes());
                assert_eq!(
                    crate::canonical::jcs(&request.to_json()).unwrap(),
                    *text,
                    "the request's bytes"
                );
                request
            })
            .collect();
        for text in RESULTS {
            let value: Value = serde_json::from_str(text).unwrap();
            let response = Response::from_data(&value).unwrap();
            assert_eq!(serde_json::to_string(&response).unwrap(), text);
            assert!(response.answers(&requests[0]), "{text}");
            // The workspace form of the same request isn't answered by it.
            let Request::HostRoutes { v, id, host, .. } = requests[0].clone() else {
                unreachable!()
            };
            let opted = Request::HostRoutes {
                v,
                id,
                host,
                session_id: None,
                process_gen: None,
                include_workspace: Some(true),
            };
            assert!(!response.answers(&opted), "{text}");
        }
        // No `workspace_routes` result answers the published requests.
        for request in &requests {
            let ResultBody::Routes { routes } =
                Response::from_data(&serde_json::from_str(RESULTS[1]).unwrap())
                    .unwrap()
                    .result
            else {
                unreachable!()
            };
            let with_workspace: Vec<WorkspaceRouteInfo> = routes
                .into_iter()
                .map(|r| WorkspaceRouteInfo {
                    id: r.id,
                    revision: r.revision,
                    profile_id: r.profile_id,
                    label: r.label,
                    sessions: r
                        .sessions
                        .into_iter()
                        .map(|s| workspace_session(&s.session_id, &s.process_gen, WS_ONE))
                        .collect(),
                })
                .collect();
            let response = workspace_routes_answer(request, with_workspace).unwrap();
            assert!(!response.answers(request));
            let response = workspace_routes_answer(request, vec![]).unwrap();
            assert!(!response.answers(request));
        }
    }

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
            project_id: None,
        }
    }

    fn workspace_list(root: Option<&str>, project: Option<&str>) -> Request {
        Request::WorkspaceList {
            v: 1,
            id: super::super::new_id(),
            host: reply_host(),
            root: root.map(str::to_owned),
            project: project.map(str::to_owned),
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

    fn info(id: &str, root: &str, project: &str) -> WorkspaceInfo {
        WorkspaceInfo {
            id: id.into(),
            root: root.into(),
            path: "atem".into(),
            kind: workspace::WorkspaceKind::Existing,
            project: project.into(),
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
            project: None,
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
            workspace_browse("~/Dev", "projects/agora"),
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
            ("an empty project", workspace_list(None, None), |d| {
                d["project"] = json!("")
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
                d["path"] = json!("projects/.git")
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
    /// their own request: a list asked for a root or a project lists only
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
        let by_project = workspace_list(None, Some("local:notes"));
        assert!(
            answer(&by_project, body(vec![b.clone()]))
                .unwrap()
                .answers(&by_project)
        );
        assert!(
            !answer(&by_project, body(vec![a.clone()]))
                .unwrap()
                .answers(&by_project)
        );
        assert!(
            answer(&by_project, body(vec![]))
                .unwrap()
                .answers(&by_project)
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

        let browse = workspace_browse("~/Dev", "projects");
        let entries = vec![browse_entry("Notes"), browse_entry("atem")];
        let listing = |root: &str, path: &str| ResultBody::Browse {
            root: root.into(),
            path: path.into(),
            entries: entries.clone(),
            more: false,
        };
        let wire = serde_json::to_value(listing("~/Dev", "projects")).unwrap();
        assert_eq!(
            wire,
            json!({"kind": "browse", "root": "~/Dev", "path": "projects", "entries": [
                {"name": "Notes", "git": false, "in_use": false},
                {"name": "atem", "git": false, "in_use": false}], "more": false})
        );
        assert!(
            answer(
                &browse,
                ResultBody::Browse {
                    root: "~/Dev".into(),
                    path: "projects".into(),
                    entries: entries.clone(),
                    more: true,
                }
            )
            .is_err(),
            "more without a full list"
        );
        // The browse result echoes a request's path: no hidden or `.`
        // component.
        assert!(answer(&browse, listing("~/Dev", "projects/.git")).is_err());
        assert!(answer(&browse, listing("~/Dev", ".")).is_err());
        assert!(
            answer(&browse, listing("~/Dev", "projects"))
                .unwrap()
                .answers(&browse)
        );
        assert!(
            !answer(&browse, listing("~/Dev", ""))
                .unwrap()
                .answers(&browse)
        );
        assert!(
            !answer(&browse, listing("/srv", "projects"))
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
        let browsed = answer(&browse, listing("~/Dev", "projects")).unwrap();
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
            vec![repo("h/z"), repo("h/a")],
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

    // ── Results at the turn's end (`host.turn_results`, designs/task-results.md
    // §1.2; agreed with Astation, #120 7689758065) ──

    const TASK: &str = "22222222-2222-4222-8222-222222222222";
    const SELECTOR_TASK: &str = "80160896-4fcd-5e6e-adac-98bac5497321";

    fn work_query(task_id: &str) -> Request {
        Request::from_data(&json!({
            "v": 1, "id": super::super::new_id(), "host": reply_host(),
            "op": "work_query", "task_id": task_id,
        }))
        .unwrap()
    }

    fn completed(task_id: &str, result: ContextSnapshot) -> WorkStatus {
        WorkStatus {
            result: Some(result),
            ..work_status(task_id, WorkState::Completed)
        }
    }

    /// A `result` snapshot with exactly `text`, its own digest, version 1
    /// and the task's own id: what [`ContextSnapshot::naming_reply`] makes
    /// when `text` is its canonical naming, else some other snapshot.
    fn result_snapshot(task_id: &str, text: &str) -> ContextSnapshot {
        ContextSnapshot {
            kind: ContextKind::Result,
            id: format!("result:{}", result_id(task_id)),
            version: 1,
            digest: digest(text.as_bytes()),
            text: text.into(),
        }
    }

    #[test]
    fn the_turn_results_constants() {
        assert_eq!(TURN_RESULTS_FEATURE, "host.turn_results");
        assert_eq!(DIRECT_ROUTE, "direct");
        assert_eq!(DIRECT_ROUTE_REVISION, 1);
        assert_eq!(DIRECT_ROUTE_PROFILE_ID, "direct");
        assert_eq!(DIRECT_ROUTE_LABEL, "Any session");
        // A feature of no op: no request is gated on it.
        let host = reply_host();
        for op in ["work_query", "work_cancel", "reply_query"] {
            let request = Request::from_data(&json!({
                "v": 1, "id": super::super::new_id(), "host": host,
                "op": op, "task_id": TASK,
            }))
            .unwrap();
            assert_ne!(request.feature(), TURN_RESULTS_FEATURE, "{op}");
        }
    }

    /// The contract texts of a task's status as its turn ends
    /// (`requests-v1.json`'s `turn_end_details`, designs/task-results.md
    /// §1.4, §1.12): each is a status this reader takes in its state and
    /// answers its task's `work_query` with (a `completed` one carrying the
    /// result naming its task's own reply, without the reply's digest where
    /// `reply_query` answers `null`), within a detail's bound.
    #[test]
    fn the_turn_end_details_read_as_statuses() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../../../designs/protocol/fixtures/host-work/requests-v1.json"
        ))
        .unwrap();
        let cases = fixtures["turn_end_details"].as_array().unwrap();
        assert_eq!(cases.len(), 6);
        let reply = digest(b"the reply");
        for case in cases {
            let state: WorkState = serde_json::from_value(case["state"].clone()).unwrap();
            let detail = case["detail"].as_str().unwrap();
            let null_reply = case.get("reply").is_some_and(Value::is_null);
            assert!(detail.len() <= MAX_DETAIL_BYTES, "{case}");
            let mut status = WorkStatus {
                detail: detail.into(),
                ..work_status(TASK, state)
            };
            if state == WorkState::Completed {
                let named = (!null_reply).then_some(reply.as_str());
                status.result = Some(ContextSnapshot::naming_reply(TASK, named));
            } else {
                assert!(!null_reply, "{case}");
            }
            assert!(status.valid(), "{case}");
            let query = work_query(TASK);
            assert!(
                work_answer(&query, status).unwrap().answers(&query),
                "{case}"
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
        assert_eq!(ROLLBACK_HOSTING_PAUSED, "hosting is paused");
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../../../designs/protocol/fixtures/host-work/requests-v1.json"
        ))
        .unwrap();
        let cases = fixtures["rollback_refusals"].as_array().unwrap();
        assert_eq!(cases.len(), 11);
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
        assert_eq!(
            detail_of("hosting_paused"),
            rollback_refusal(ROLLBACK_HOSTING_PAUSED)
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
        for why in [
            ROLLBACK_OF_A_ROLLBACK,
            ALREADY_ROLLED_BACK,
            ROLLBACK_HOSTING_PAUSED,
            "forbidden",
        ] {
            assert!(rollback_refused(&rollback_refusal(why)), "{why}");
            assert!(!rollback_refused(why), "{why}");
        }
    }

    /// The contract texts of a delegated task's wait at the host's start
    /// check (`requests-v1.json`'s `wait_details`, designs/offline-tasks.md
    /// §3.7, §7.3: `waiting for the Station's mailbox` and the
    /// `revocations not yet checked` it gives way to): each is a `blocked`
    /// status this reader takes and answers its task's `work_query` with,
    /// within a detail's bound.
    #[test]
    fn the_wait_details_read_as_statuses() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../../../designs/protocol/fixtures/host-work/requests-v1.json"
        ))
        .unwrap();
        let cases = fixtures["wait_details"].as_array().unwrap();
        assert_eq!(cases.len(), 5);
        for case in cases {
            let state: WorkState = serde_json::from_value(case["state"].clone()).unwrap();
            assert_eq!(state, WorkState::Blocked, "{case}");
            let detail = case["detail"].as_str().unwrap();
            assert!(detail.len() <= MAX_DETAIL_BYTES, "{case}");
            let status = WorkStatus {
                detail: detail.into(),
                ..work_status(TASK, state)
            };
            assert!(status.valid(), "{case}");
            let query = work_query(TASK);
            assert!(
                work_answer(&query, status).unwrap().answers(&query),
                "{case}"
            );
        }
    }

    /// The implied route (task-results §2.2) is a route as any reader
    /// already takes it: `host_routes` lists it in a `routes` result, which
    /// answers the request, the one session asked included.
    #[test]
    fn the_direct_route_reads_as_any_route() {
        let direct = RouteInfo {
            id: DIRECT_ROUTE.into(),
            revision: DIRECT_ROUTE_REVISION,
            profile_id: DIRECT_ROUTE_PROFILE_ID.into(),
            label: DIRECT_ROUTE_LABEL.into(),
            sessions: vec![session(SES_A, GEN_A), session(SES_B, GEN_B)],
        };
        assert!(direct.valid());
        let built = routes_result(vec![direct.clone()]).unwrap();
        assert_eq!(
            serde_json::to_value(&built).unwrap()["routes"][0],
            json!({"id": "direct", "revision": 1, "profile_id": "direct",
                "label": "Any session", "sessions": [
                    {"session_id": SES_A, "process_gen": GEN_A},
                    {"session_id": SES_B, "process_gen": GEN_B}]})
        );
        for request in [host_routes(None), host_routes(Some((SES_A, GEN_A)))] {
            let answer = routes_answer(&request, vec![direct.clone()]).unwrap();
            assert!(answer.answers(&request));
        }
    }

    /// A `completed` status's `result` may be the snapshot naming the
    /// task's own reply, with the reply's digest or without one (completed
    /// without an answer), for a task the request named: a UUID v4, or a
    /// host sender's selector task (its UUID v5) the owner asks about. It
    /// answers the `work_query` of its task. A `memory` or `vault` result
    /// still reads.
    #[test]
    fn a_completed_status_takes_the_snapshot_naming_its_own_reply() {
        let reply = digest(b"Done: /v2/orders is live");
        for task in [TASK, SELECTOR_TASK] {
            for named in [Some(reply.as_str()), None] {
                let result = ContextSnapshot::naming_reply(task, named);
                let status = completed(task, result.clone());
                assert!(status.valid(), "{task} {named:?}");
                let query = work_query(task);
                let answer = work_answer(&query, status.clone()).unwrap();
                assert!(answer.answers(&query), "{task} {named:?}");
                // It reads as written, and goes on as written.
                let ResultBody::Work { work } = &answer.result else {
                    panic!("a work result")
                };
                assert_eq!(work.result.as_ref(), Some(&result));
                assert_eq!(
                    serde_json::to_value(work).unwrap()["result"]["kind"],
                    "result"
                );
                // Another task's query isn't answered by it.
                assert!(!answer.answers(&work_query(&super::super::new_id())));
            }
        }
        assert_eq!(
            ContextSnapshot::naming_reply(TASK, Some(&reply)).text,
            format!(
                r#"{{"digest":"{reply}","result_id":"{}","task_id":"{TASK}"}}"#,
                result_id(TASK)
            )
        );
        assert!(completed(TASK, done_snapshot()).valid());
    }

    /// Any other `result` snapshot stays refused, as does the naming one
    /// anywhere but on a `completed` status.
    #[test]
    fn a_completed_status_refuses_any_other_result_snapshot() {
        let other = "33333333-3333-4333-8333-333333333333";
        let reply = digest(b"Done: /v2/orders is live");
        let rid = result_id(TASK);
        let naming = ContextSnapshot::naming_reply(TASK, Some(&reply));
        let refused: Vec<(&str, ContextSnapshot)> = vec![
            (
                "another task's reply named",
                ContextSnapshot::naming_reply(other, Some(&reply)),
            ),
            (
                "another task's naming under this task's id",
                ContextSnapshot {
                    id: naming.id.clone(),
                    ..ContextSnapshot::naming_reply(other, Some(&reply))
                },
            ),
            (
                "a copy of the reply",
                result_snapshot(TASK, "Done: /v2/orders is live"),
            ),
            (
                "not canonical",
                result_snapshot(
                    TASK,
                    &format!(r#"{{"task_id":"{TASK}","result_id":"{rid}","digest":"{reply}"}}"#),
                ),
            ),
            (
                "an extra member",
                result_snapshot(
                    TASK,
                    &format!(
                        r#"{{"digest":"{reply}","result_id":"{rid}","state":"submitted","task_id":"{TASK}"}}"#
                    ),
                ),
            ),
            (
                "a digest not lowercase hex",
                result_snapshot(
                    TASK,
                    &format!(
                        r#"{{"digest":"{}","result_id":"{rid}","task_id":"{TASK}"}}"#,
                        reply.to_uppercase()
                    ),
                ),
            ),
            (
                "a null digest",
                result_snapshot(
                    TASK,
                    &format!(r#"{{"digest":null,"result_id":"{rid}","task_id":"{TASK}"}}"#),
                ),
            ),
            (
                "another result_id",
                result_snapshot(
                    TASK,
                    &format!(
                        r#"{{"digest":"{reply}","result_id":"{}","task_id":"{TASK}"}}"#,
                        result_id(other)
                    ),
                ),
            ),
            (
                "the task id as the snapshot's id",
                ContextSnapshot {
                    id: format!("result:{TASK}"),
                    ..naming.clone()
                },
            ),
            (
                "another version",
                ContextSnapshot {
                    version: 2,
                    ..naming.clone()
                },
            ),
            (
                "a digest that isn't the text's",
                ContextSnapshot {
                    digest: reply.clone(),
                    ..naming.clone()
                },
            ),
            (
                "a result-kind snapshot with the naming text under another id",
                ContextSnapshot {
                    id: "v-notes:entry".into(),
                    ..naming.clone()
                },
            ),
        ];
        for (what, result) in refused {
            assert!(!result.names_reply_of(TASK), "{what}");
            let status = completed(TASK, result);
            assert!(!status.valid(), "{what}");
            assert!(work_answer(&work_query(TASK), status).is_err(), "{what}");
        }
        // The naming snapshot only on a `completed` status; a `completed`
        // status only with a result.
        for state in [
            WorkState::Submitted,
            WorkState::AwaitingResult,
            WorkState::Failed,
            WorkState::Expired,
        ] {
            let status = WorkStatus {
                result: Some(naming.clone()),
                ..work_status(TASK, state)
            };
            assert!(!status.valid(), "{state:?}");
        }
        assert!(!work_status(TASK, WorkState::Completed).valid());
    }

    /// Requests don't change: `work_complete` and `work_resolve{done}`
    /// still carry a `memory` or `vault` snapshot only, so a status naming
    /// the task's reply never answers a `work_complete` (the host answers
    /// one of a task completed at its turn's end `request_id_reused`).
    #[test]
    fn a_work_complete_is_answered_only_by_its_own_result() {
        let naming = ContextSnapshot::naming_reply(TASK, Some(&digest(b"reply")));
        let complete = |result: &ContextSnapshot| {
            Request::from_data(&json!({
                "v": 1, "id": super::super::new_id(), "host": reply_host(),
                "op": "work_complete", "task_id": TASK, "result": result,
            }))
        };
        assert!(complete(&naming).is_err());
        let resolve = Request::from_data(&json!({
            "v": 1, "id": super::super::new_id(), "host": reply_host(),
            "op": "work_resolve", "task_id": TASK,
            "resolution": {"kind": "done", "result": naming},
        }));
        assert!(resolve.is_err());
        let request = complete(&done_snapshot()).unwrap();
        let answer = work_answer(&request, completed(TASK, naming)).unwrap();
        assert!(!answer.answers(&request));
        let answer = work_answer(&request, completed(TASK, done_snapshot())).unwrap();
        assert!(answer.answers(&request));
    }
}
