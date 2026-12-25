//! `atem status`: one read-only report of the pairing, this device's
//! verification and its credentials, and — from an `atem runtime` that is
//! already running, asked as a passive client within 500 ms — the Astation
//! link, its session authorization, the local agents and the default Agora
//! connection. It never
//! connects to the network, never starts the cred agent or the runtime (it
//! asks only ones already running) and never writes a file.
//!
//! The same facts decide `atem pair` (the first pairing, the verification
//! of an existing one, a no-op once paired and verified, never after a
//! revocation) and the `atem cred unlock` gate.
use anyhow::{Result, anyhow};
#[cfg(test)]
use std::path::Path;

use crate::memory::cred_agent::AgentStatus;
#[cfg(test)]
use crate::memory::cred_agent::CredAgentApi;
use crate::memory::trust::TrustStore;
use crate::paths::CredPaths;
use crate::profile::Sources;
use crate::records::PairingRecord;
use crate::runtime::client::Look;
use crate::runtime::protocol::LockedStatus;

/// `atem pair` on a profile that is paired and verified (after the status).
pub const ALREADY_PAIRED: &str = "Already paired. Replace the pairing: atem unpair, then atem pair";
/// `atem cred unlock` on a device no Astation verified.
pub const UNVERIFIED_UNLOCK: &str = "This device isn't verified. Run atem pair first.";
/// What to do when a paired profile can't authenticate: `atem pair` alone
/// keeps the pairing, and with it the session that was refused.
pub const SESSION_GONE: &str =
    "The saved Astation session expired or was refused. Run `atem unpair`, then `atem pair`.";
/// Credentials note: the running cred agent was started by another build.
const OLDER_BUILD_NOTE: &str =
    " (started by another atem build; run atem cred lock, then atem cred unlock)";
/// The same when Atem's runtime (which starts the agent for an unlock) is
/// another build too.
const OLDER_RUNTIME_NOTE: &str = " (started by another atem build, and Atem's runtime is another build too; run atem runtime restart, then atem cred lock and atem cred unlock)";
/// Authorization, relay and local agents without a running runtime.
pub const NO_RUNTIME: &str = "no runtime running";

/// The Authorization line of a host with no device list pinned (session-v1
/// "No r8 admission").
const NO_PIN_LINE: &str = "not authorized (no device list pinned; Atem serves remote sessions only over r9: run atem pair)";
/// The Authorization line of a host whose device list failed to open: the
/// `Device list:` line says why. No missing pin: the runtime's refusal names
/// a device list, and `atem pair` never verifies over one.
const LIST_FAILED_LINE: &str = "not authorized (the device list failed to open; see Device list)";

/// `atem pair` on a device the paired Astation revoked.
pub fn revoked_message(astation_id: &str) -> String {
    format!(
        "This device was revoked by Astation {astation_id}. Run atem unpair, then atem pair, to set it up again."
    )
}

/// `atem pair` on a verified pairing with no device list, on a host
/// that froze on a device list before (`frozen_genesis`, kept by `atem
/// unpair`): the ceremony would refuse that list only after Touch ID.
pub const FROZEN_RERUN: &str = "This host froze on a device list before, so verifying again can't pin one here: pair from a new device list, or remove pairing/frozen_genesis and runtime/journal/frozen_genesis in Atem's config directory (~/.config/atem by default) to forget every frozen device list.";

/// One status value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub value: String,
}

impl Line {
    fn new(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusReport {
    /// This host (`Host:`, designs/atem-identity.md): its display name,
    /// where that came from, and its `atem_id` (read only: none is made).
    pub host: Line,
    /// The default Agora connection from here (`Agora:`).
    pub agora: Line,
    pub pairing: Line,
    pub verification: Line,
    pub credentials: Line,
    pub authorization: Line,
    pub relay: Line,
    pub local_agents: Line,
    /// The service that starts the runtime with the machine (`Service:`,
    /// `service.rs`): only on a paired host.
    pub service: Option<Line>,
    /// The runtime's r9 device list, when it has one (`Device list:`).
    pub device_list: Option<Line>,
    /// The runtime's delegated clock (`Clock:`, host-work-v1 §11.6): while
    /// it holds deadlines back, while its record is damaged, and for a day
    /// after a repair or a lowering.
    pub clock: Option<Line>,
    /// The runtime's control feeds (`Control feeds:`, host-work-v1 §11.4;
    /// step 4's Decisions 12 and 20), on a host with a pinned device list
    /// that keeps a control state, or one that doesn't read: the host's own
    /// Station's gate and
    /// why it is closed, a refusal included.
    pub feeds: Option<Line>,
    /// The runtime's tasks (`Delegated:`, host-work-v1 §11.6 "On
    /// the host"): on a host with a pinned device list, or while its store
    /// holds a task or an unresolved outcome.
    pub delegated: Option<Line>,
    /// The runtime's created workspaces (`Workspaces:`,
    /// designs/agent-workspaces.md §3, "Lifecycle"): how many, how many
    /// aren't safe to remove and how many expire at the next daily expiry;
    /// only with hosting on and a created workspace.
    pub workspaces: Option<Line>,
    /// The host encryption key (`Host key:`, host-work-v1 §11.5): from the
    /// key file, the current key's id, a pending one and the previous one
    /// with its deadline on the delegated clock. Only while the running
    /// runtime runs under a pinned device list and the file exists.
    pub host_key: Option<Line>,
    /// Unlock custody (`Custody:`, e2e-encryption.md "Unlock custody
    /// (#234)"; the custody plan's row 9): what the running runtime's
    /// rotation driver reports, only while custody runs there (a pinned
    /// list; every build since the cutover, row 13), else what the cred
    /// agent's `custody_status` says (`passive_custody_line`): `pending …` until
    /// the first rotation completes (Astation's item 7), who holds the key,
    /// a rotation under way or what one waits for, an alarm (let running
    /// work finish, then `atem unpair`, then `atem pair`), no custodian.
    pub custody: Option<Line>,
    /// K rotation v2 (`Memory key:`, e2e-encryption.md "K rotation v2
    /// (#234)"): the account's current key on this host and what it waits
    /// for (a manager's grant, its signed state, `on`), the items kept
    /// pending; the running runtime's line (with the managers its hint
    /// asked), else a passive look at the running cred agent, else
    /// `unknown`. Only for a paired host with a pinned list.
    pub memory_key: Option<Line>,
    /// `Projects:`: the projects this host is in, by address, with their
    /// repos or why one has none here (designs/projects.md §3); the running
    /// runtime's line.
    pub projects: Option<Line>,
    /// Atem Memory's local store (`Memory:`, then its further lines under
    /// it): how much it holds, what waits to sync, and what in it needs
    /// the owner's attention. Only on a paired profile.
    pub memory: Vec<Line>,
    /// `Folders:`: the folders agents may start under (`runtime.toml`'s
    /// `folders` in use), or that there is none, so nothing can be
    /// launched from outside.
    pub folders: Line,
    /// One `runtime.toml:` line per problem of the file (an entry, key or
    /// value skipped, and why), at most [`MAX_CONFIG_PROBLEMS`], then a
    /// count of the rest.
    pub config_problems: Vec<Line>,
    /// Printed after the block (e.g. the reset steps for broken key files).
    pub notes: Vec<String>,
}

/// The Astation this profile is paired with; `session_expired` when its
/// saved session expired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pairing {
    pub astation_id: String,
    pub session_expired: bool,
}

/// The pairing, if this profile has one (an unreadable record reads as
/// none here; `atem status` shows why).
pub fn pairing(src: &Sources) -> Option<Pairing> {
    let record = PairingRecord::load(&src.paths.pairing).ok()??;
    Some(Pairing {
        session_expired: record.session_expired(),
        astation_id: record.astation_id,
    })
}

/// Whether the pairing with `astation_id` has its current binding: only
/// `atem pair` finishes one. A record without one (a pairing that never
/// finished, an `atem unpair` interrupted after its commit) is not a pairing:
/// `atem pair` replaces it.
fn bound(src: &Sources, astation_id: &str) -> bool {
    crate::pairing::load(src)
        .ok()
        .and_then(|state| state.binding)
        .is_some_and(|binding| binding.astation_id == astation_id)
}

/// Whether this profile holds a pairing record `atem unpair` removes.
pub fn profile_paired(src: &Sources) -> bool {
    src.paths.pairing.record.exists()
}

/// `profile_paired` for this user's profile (production entry points only;
/// everything below them takes `paired` or a `Sources`).
pub fn current_profile_paired() -> bool {
    Sources::current().is_ok_and(|src| profile_paired(&src))
}

/// The advice for a profile that can't authenticate: `SESSION_GONE` when
/// it is paired (`atem pair` alone keeps the pairing), else `fallback`.
pub fn pairing_advice(paired: bool, fallback: &str) -> String {
    if paired {
        SESSION_GONE.to_string()
    } else {
        fallback.to_string()
    }
}

/// This device's verification with the paired Astation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verification {
    Verified {
        safety_code: String,
    },
    NotVerified,
    /// Revoked by this Astation (its revocation wins over its pin).
    Revoked {
        by: String,
    },
    /// `cred/state.json` can't be read.
    Unknown(String),
}

pub fn verification(keys: &CredPaths, astation_id: &str) -> Verification {
    let trust = match TrustStore::load_from(&keys.trust) {
        Ok(trust) => trust,
        Err(error) => return Verification::Unknown(format!("{error:#}")),
    };
    if let Some(revoked) = trust
        .revoked()
        .filter(|revoked| revoked.astation_id == astation_id)
    {
        return Verification::Revoked {
            by: revoked.astation_id.clone(),
        };
    }
    match trust.verified(astation_id) {
        Some(entry) => Verification::Verified {
            safety_code: entry.safety_code.clone(),
        },
        None => Verification::NotVerified,
    }
}

/// Since when the keys are open, for whom and by whose grant; an agent of
/// another build says none of it.
fn open_text(status: &AgentStatus, when: impl Fn(u64) -> String) -> String {
    let Some(open) = &status.open else {
        return "unlocked".into();
    };
    let what = match &open.sessions {
        None => "unlocked".to_string(),
        Some(ids) => {
            let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
            format!("locked, except for session {}", ids.join(", "))
        }
    };
    let by = open.by.as_ref().map(|by| format!(", granted by {by}"));
    format!(
        "{what} since {}{}",
        when(open.since),
        by.unwrap_or_default()
    )
}

/// The cause of a removed host's lock (`CredCause::Removed`).
const REMOVED: &str = atem_client::session::creds::CredCause::Removed.as_str();

/// The lock as the running runtime holds it.
fn told_locked(runtime: &Look) -> Option<LockedStatus> {
    match runtime {
        Look::Running {
            status: Some(status),
            ..
        } => status.locked.clone(),
        _ => None,
    }
}

/// Since when and why the keys are locked, as the running runtime holds it,
/// else as the lock that outlives a restart says; plain `locked` with
/// neither.
fn locked_text(keys: &CredPaths, runtime: &Look, when: impl Fn(u64) -> String) -> String {
    use crate::memory::host_lock::{self, InForce};
    use atem_client::session::creds::CredCause;
    let kept = || {
        Some(match host_lock::load(keys).in_force()? {
            InForce::Command { since } => LockedStatus {
                since,
                cause: CredCause::Command.as_str().into(),
                by: None,
            },
            InForce::Manager { since, by } => LockedStatus {
                since,
                cause: CredCause::Manager.as_str().into(),
                by: Some(by),
            },
        })
    };
    let Some(locked) = told_locked(runtime).or_else(kept) else {
        return "locked".into();
    };
    let why = match CredCause::of_str(&locked.cause) {
        Some(CredCause::Start) => "Atem's runtime started".to_string(),
        Some(CredCause::Command) => "atem cred lock".into(),
        Some(CredCause::Manager) => format!("by {}", locked.by.as_deref().unwrap_or("a manager")),
        Some(CredCause::SessionEnd) => "the session it was unlocked for ended".into(),
        Some(CredCause::Removed) => "removed, or refused by the Station".into(),
        _ => locked.cause.clone(),
    };
    format!("locked since {} ({why})", when(locked.since))
}

/// The credentials line: this host's lock state, since when and why; and
/// the notes printed after the block. `runtime_differs`: Atem's runtime is
/// another build than this atem.
fn credentials_line(
    keys: &CredPaths,
    agent: Option<&Result<AgentStatus, String>>,
    runtime: &Look,
    runtime_differs: bool,
    when: impl Fn(u64) -> String,
) -> (Line, Vec<String>) {
    let status = match agent {
        None => None,
        Some(Ok(status)) => Some(status),
        Some(Err(error)) => {
            let line = format!("unknown (cred agent not answering: {error})");
            return (Line::new(line), Vec::new());
        }
    };
    // A host paired before custody (the custody plan's row 13) gets only
    // its `Custody:` line's advice to pair again (review M7): another
    // build's agent, or a reset, would end at the same refusal.
    let before_custody = crate::memory::custody::paired_before_custody(keys);
    let older = match status.as_ref().is_some_and(|status| status.older_build) {
        _ if before_custody => "",
        true if runtime_differs => OLDER_RUNTIME_NOTE,
        true => OLDER_BUILD_NOTE,
        false => "",
    };
    let value = match &status {
        // Custody pending (plan-fixes M4): the first custody rotation holds
        // it next; nothing for the owner to run.
        // Another build's custody isn't known: its status is read for its
        // build only (review R1).
        Some(status)
            if status.unlocked
                && !status.custodian_held
                && !status.older_build
                && !before_custody =>
        {
            let open = open_text(status, when);
            format!("{open} (storage key not yet held by custodians)")
        }
        Some(status) if status.unlocked => open_text(status, when),
        // It deleted its keys: their files aren't missing.
        _ if told_locked(runtime).is_some_and(|locked| locked.cause == REMOVED) => {
            locked_text(keys, runtime, when)
        }
        _ => {
            let problem = TrustStore::load_from(&keys.trust)
                .ok()
                .and_then(|trust| crate::memory::unlock::key_file_problem(keys, &trust));
            if let Some(problem) = problem {
                let line = format!("broken ({problem}){older}");
                let notes = if before_custody {
                    Vec::new()
                } else {
                    vec![crate::memory::cred_agent::RESET.to_string()]
                };
                return (Line::new(line), notes);
            }
            if crate::memory::verification::has_device_keys(keys) {
                // No running agent holds them unlocked: locked.
                locked_text(keys, runtime, when)
            } else {
                "not set up".into()
            }
        }
    };
    (Line::new(format!("{value}{older}")), Vec::new())
}

/// The pairing and verification lines.
fn pairing_lines(src: &Sources, pairing: Option<&Pairing>) -> (Line, Line) {
    let Some(pairing) = pairing else {
        if let Err(error) = PairingRecord::load(&src.paths.pairing) {
            return (Line::new(format!("unknown ({error:#})")), Line::new("—"));
        }
        return (Line::new("not paired"), Line::new("—"));
    };
    let astation_id = &pairing.astation_id;
    let expired = if pairing.session_expired {
        ", session expired"
    } else {
        ""
    };
    if let Ok(state) = crate::pairing::load(src)
        && state.binding.is_none()
    {
        return (
            Line::new(format!(
                "not paired (unfinished pairing with {astation_id}; run `atem pair`)"
            )),
            Line::new("—"),
        );
    }
    let trust = trust_note(src, astation_id);
    let verification = match verification(&src.paths.cred, astation_id) {
        Verification::Verified { safety_code } => match this_pairing(src, astation_id) {
            ThisPairing::Verified => format!("verified (safety code {safety_code})"),
            ThisPairing::ListUnread => {
                format!("verified (safety code {safety_code}); {LIST_UNREAD}")
            }
            ThisPairing::InProgress => IN_PROGRESS.into(),
        },
        Verification::NotVerified => "not verified".into(),
        Verification::Revoked { by } => format!("revoked by {by}"),
        Verification::Unknown(error) => format!("unknown ({error})"),
    };
    (
        Line::new(format!("paired ({astation_id}{trust}{expired})")),
        Line::new(verification),
    )
}

/// The Verification line of a verification this pairing hasn't pinned yet
/// (Astation's 6b: `atem unpair`, then `atem pair` with the same Astation,
/// whose old verification stays in `cred/state.json` until the new
/// ceremony's pin).
pub const IN_PROGRESS: &str = "not verified (pairing in progress; if it stopped: atem pair)";

/// What the Verification line adds to a verification whose device list
/// is there but doesn't read (a damaged `membership.json`, its pin or its
/// entries, or list files without it): the verification as it stands
/// (`atem pair` takes it as verified too), the damage on the
/// `Device list:` line.
pub const LIST_UNREAD: &str = "its device list doesn't read: see Device list";

/// Whether the verification recorded for an Astation is this pairing's
/// ([`this_pairing`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThisPairing {
    /// Its device list is pinned for this pairing.
    Verified,
    /// Device-list files are there, but no pin reads from them, or this
    /// pairing's pin reads over a list that doesn't: the verification
    /// stands, as `atem pair` takes it ([`has_device_list`]).
    ListUnread,
    /// No pin yet, or one of an earlier pairing: the new pairing's ceremony
    /// hasn't replaced the old verification.
    InProgress,
}

/// Whether the verification recorded for `astation_id` is this pairing's:
/// a device list is pinned (`membership::peek_pin`) in the binding's host
/// trust generation, for the device that verification names. A pin of an
/// earlier pairing (or none yet) leaves an old verification the new
/// pairing's ceremony hasn't replaced. Device-list files with no pin that
/// reads are a list that doesn't read, not a pairing in progress (`atem
/// unpair` removes them all). Read only; no fallback for state from before
/// device lists were pinned.
fn this_pairing(src: &Sources, astation_id: &str) -> ThisPairing {
    let Ok(Some(binding)) = crate::pairing::load(src).map(|state| state.binding) else {
        return ThisPairing::InProgress;
    };
    let Some((_, pin)) = crate::session_protocol::membership::peek_pin(&src.paths.pairing) else {
        return if has_device_list(src) {
            ThisPairing::ListUnread
        } else {
            ThisPairing::InProgress
        };
    };
    let entry = TrustStore::load_from(&src.paths.cred.trust)
        .ok()
        .and_then(|trust| trust.verified(astation_id).map(|e| e.device_id.clone()));
    if !entry.is_some_and(|device_id| {
        pin.host_trust_gen == binding.host_trust_gen && pin.host_id == device_id
    }) {
        return ThisPairing::InProgress;
    }
    // This pairing's pin, over a list that doesn't read (an entry that
    // doesn't verify, say): the `Device list:` line says `failed`.
    let failed = crate::session_protocol::membership::passive_status(&src.paths.pairing)
        .is_some_and(|(state, ..)| state == "failed");
    if failed {
        ThisPairing::ListUnread
    } else {
        ThisPairing::Verified
    }
}

/// The Pairing line's trust generation: `, trust gen N` for the binding with
/// `astation_id`. Read-only.
fn trust_note(src: &Sources, astation_id: &str) -> String {
    match crate::pairing::load(src) {
        Ok(state) => match state.binding {
            Some(binding) if binding.astation_id == astation_id => {
                format!(", trust gen {}", binding.host_trust_gen)
            }
            Some(binding) => format!(
                ", trust gen {} is with {}; run `atem unpair`, then `atem pair`",
                binding.host_trust_gen, binding.astation_id
            ),
            // `pairing_lines` shows a pairing without a binding as not paired.
            None => ", no pairing binding; run `atem pair`".into(),
        },
        Err(error) => format!(", trust gen unknown: {error:#}"),
    }
}

/// The status from `src`, with `agent` the already running cred agent (if
/// any: its custody status too) and no runtime running.
#[cfg(test)]
pub fn gather_with(src: &Sources, agent: Option<&dyn CredAgentApi>) -> StatusReport {
    let custody = agent.and_then(|agent| agent.custody_status().ok());
    let keys = agent.map(|agent| agent.key_status().map_err(|error| format!("{error:#}")));
    let agent = agent.map(|agent| agent.status().map_err(|error| format!("{error:#}")));
    gather_report(src, agent.as_ref(), custody, keys, &Look::NotRunning)
}

/// Whether this profile has a device list, in any state: any device-list
/// file (`membership::passive_status`'s test, so a frozen, held or damaged
/// list, or list files without the list, count). Read only.
fn has_device_list(src: &Sources) -> bool {
    crate::session_protocol::membership::has_device_list_files(&src.paths.pairing)
}

/// Whether this host froze on a device list before: `frozen_genesis` or
/// its mirror exists (in any state). Read only.
fn frozen_genesis_present(src: &Sources) -> bool {
    let pairing = &src.paths.pairing;
    [
        pairing.frozen_genesis.clone(),
        crate::session_protocol::membership::frozen_genesis_mirror(pairing),
    ]
    .iter()
    .any(|path| path.symlink_metadata().is_ok())
}

/// The status from `src`, with what the running cred agent answered (if
/// one runs) and what a passive look at the runtime found; custody, when
/// the runtime gives no line, from the files (`passive_custody_line`).
#[cfg(test)]
pub fn gather_full(
    src: &Sources,
    agent: Option<&Result<AgentStatus, String>>,
    runtime: &Look,
) -> StatusReport {
    gather_report(src, agent, None, None, runtime)
}

/// [`gather_full`], with the running cred agent's own `custody_status`
/// (`agent_custody`, when one runs and answered it).
fn gather_report(
    src: &Sources,
    agent: Option<&Result<AgentStatus, String>>,
    agent_custody: Option<crate::memory::custody::Status>,
    agent_keys: Option<Result<crate::memory::cred_agent::KeyReport, String>>,
    runtime: &Look,
) -> StatusReport {
    let paired = pairing(src);
    let (pairing_line, verification_line) = pairing_lines(src, paired.as_ref());
    let runtime_differs = matches!(runtime, Look::Running { welcome, .. }
        if welcome.build != crate::memory::cred_agent::build_id());
    let (credentials, notes) = credentials_line(
        &src.paths.cred,
        agent,
        runtime,
        runtime_differs,
        local_datetime,
    );
    let (authorization, relay, local_agents) = runtime_lines(runtime);
    let device_list = match runtime {
        Look::Running { .. } => device_list_line(runtime, local_datetime),
        // No runtime: what the files say (read only).
        _ => passive_device_list_line(&src.paths.pairing, local_datetime),
    };
    let clock = match runtime {
        Look::Running {
            status: Some(status),
            ..
        } => status.clock.clone().map(Line::new),
        _ => None,
    };
    let feeds = match runtime {
        Look::Running {
            status: Some(status),
            ..
        } => status.feeds.clone().map(Line::new),
        _ => None,
    };
    let delegated = match runtime {
        Look::Running {
            status: Some(status),
            ..
        } => status.delegated.as_ref().map(delegated_line),
        _ => None,
    };
    let workspaces = match runtime {
        Look::Running {
            status: Some(status),
            ..
        } => status.workspaces.as_ref().and_then(workspaces_line),
        _ => None,
    };
    let projects = match runtime {
        Look::Running {
            status: Some(status),
            ..
        } => status.projects.clone().map(Line::new),
        _ => None,
    };
    let custody = match runtime {
        Look::Running {
            status: Some(status),
            ..
        } => status.custody.clone().map(Line::new),
        _ => None,
    };
    // With no line from the runtime (none runs, or custody doesn't run
    // there: no list pinned), what custody's own state says: custody pending
    // shows with the runtime down (Astation's item 7; plan-fixes row 13), and
    // a host paired before custody is told to pair again.
    let custody = custody.or_else(|| {
        let bound = paired.as_ref().is_some_and(|p| bound(src, &p.astation_id));
        bound
            .then(|| passive_custody_line(&src.paths.cred, &src.paths.pairing, agent_custody))
            .flatten()
    });
    let memory_key = memory_key_line(src, paired.as_ref(), agent, agent_keys, runtime);
    let running = matches!(
        runtime,
        Look::Running {
            status: Some(status),
            ..
        } if status.list_pinned
    );
    let (folders, config_problems) = host_config_lines(src, runtime);
    StatusReport {
        host: Line::new(crate::identity::host_line(&src.config)),
        agora: Line::new(crate::creds::cmd::default_agora(src, runtime)),
        pairing: pairing_line,
        verification: verification_line,
        credentials,
        authorization,
        relay,
        local_agents,
        service: paired
            .as_ref()
            .filter(|p| bound(src, &p.astation_id))
            .and_then(|_| crate::service::status_line(src.service.as_ref()))
            .map(Line::new),
        device_list,
        clock,
        feeds,
        delegated,
        workspaces,
        host_key: host_key_line(src, running),
        custody,
        memory_key,
        projects,
        memory: memory_lines(src),
        folders,
        config_problems,
        notes,
    }
}

/// `Memory:`: Atem Memory's local store, read only (`cmd::status_lines`).
fn memory_lines(src: &Sources) -> Vec<Line> {
    let Some(dir) = src.paths.config.parent().filter(|_| profile_paired(src)) else {
        return Vec::new();
    };
    crate::memory::cmd::status_lines(&dir.join("knowledge.db"))
        .into_iter()
        .map(Line::new)
        .collect()
}

/// `Memory key:` (K rotation v2): the running runtime's line, else what the
/// running cred agent's `key_status` says (`agent_keys`), else `unknown`
/// with no agent running. Only for a paired host with a pinned list.
fn memory_key_line(
    src: &Sources,
    paired: Option<&Pairing>,
    agent: Option<&Result<AgentStatus, String>>,
    agent_keys: Option<Result<crate::memory::cred_agent::KeyReport, String>>,
    runtime: &Look,
) -> Option<Line> {
    if let Look::Running {
        status: Some(status),
        ..
    } = runtime
        && let Some(line) = &status.keys
    {
        return Some(Line::new(line.clone()));
    }
    let bound = paired.is_some_and(|p| bound(src, &p.astation_id));
    if !bound || !crate::session_protocol::membership::has_device_list_files(&src.paths.pairing) {
        return None;
    }
    let running = matches!(runtime, Look::Running { .. });
    Some(Line::new(match (agent, agent_keys) {
        (_, Some(Ok(report))) => {
            let line = crate::runtime::keys::status_line(
                &report.status,
                None,
                None,
                report.migration.as_ref().map_or(0, |m| m.remaining),
            );
            // A runtime runs but said no key line: never "start it"
            // (re-review 2 of PR B, N-4).
            if running {
                crate::runtime::keys::runtime_silent(line)
            } else {
                line
            }
        }
        (Some(Ok(_)), Some(Err(error))) => format!("unknown ({error})"),
        _ => crate::runtime::keys::STATUS_NO_AGENT.to_string(),
    }))
}

/// How many `runtime.toml:` lines `atem status` prints before a count.
pub const MAX_CONFIG_PROBLEMS: usize = 8;

/// `Folders:` with no folder in use.
pub const NO_FOLDERS: &str =
    "none (nothing can be launched from outside: set `folders` in runtime.toml)";

/// `Folders:` and the `runtime.toml:` lines: the folders in use and what
/// of `runtime.toml` isn't, as the running runtime uses the file (so one
/// that stopped being TOML shows what stays in use); with no runtime
/// answering, or one that doesn't say, as this command reads the file.
/// Read only.
fn host_config_lines(src: &Sources, runtime: &Look) -> (Line, Vec<Line>) {
    let told = match runtime {
        Look::Running {
            status: Some(status),
            ..
        } => status.host_config.clone(),
        _ => None,
    };
    let (folders, problems) = match (told, src.paths.config.parent()) {
        (Some(told), _) => (told.folders, told.problems),
        (None, Some(dir)) => {
            let loaded = crate::runtime::host_work::Config::load(dir);
            (loaded.config.folders, loaded.problems)
        }
        (None, None) => Default::default(),
    };
    let folders = if folders.is_empty() {
        Line::new(NO_FOLDERS)
    } else {
        Line::new(folders.join(", "))
    };
    let mut lines: Vec<Line> = problems
        .iter()
        .take(MAX_CONFIG_PROBLEMS)
        .map(Line::new)
        .collect();
    if let Some(more) = problems
        .len()
        .checked_sub(MAX_CONFIG_PROBLEMS)
        .filter(|n| *n > 0)
    {
        let s = if more == 1 { "" } else { "s" };
        lines.push(Line::new(format!("{more} more problem{s}")));
    }
    (folders, lines)
}

/// `Host key:` (host-work-v1 §11.5): only while a runtime runs with a
/// pinned device list (`running`: it keeps the key file reconciled with the
/// list, so without one a line could name a key the list voided), from the
/// key file, whichever build made it. No runtime running: no line.
fn host_key_line(src: &Sources, running: bool) -> Option<Line> {
    if !running {
        return None;
    }
    crate::session_protocol::r9::host_enc::status_text(
        &src.paths.pairing,
        crate::runtime::host_clock::status_reading,
    )
    .map(Line::new)
}

/// `Workspaces:` (designs/agent-workspaces.md §3, "Lifecycle"): the created
/// workspaces, then those not safe to remove (with work to save: something
/// uncommitted, unpushed, or that Git couldn't tell) and those due at the
/// next expiry, when there are any (`Workspaces: 3 (1 with work to save,
/// 1 expiring)`); none without a created workspace.
fn workspaces_line(status: &crate::runtime::protocol::WorkspacesStatus) -> Option<Line> {
    if status.total == 0 {
        return None;
    }
    let mut parts = Vec::new();
    if status.unsafe_to_remove > 0 {
        parts.push(format!("{} with work to save", status.unsafe_to_remove));
    }
    if status.expiring > 0 {
        parts.push(format!("{} expiring", status.expiring));
    }
    Some(Line::new(match parts.is_empty() {
        true => status.total.to_string(),
        false => format!("{} ({})", status.total, parts.join(", ")),
    }))
}

/// `Delegated:` (host-work-v1 §11.6 "On the host"): how many delegated
/// tasks' outcomes are unknown and unresolved, and where to see them.
fn delegated_line(status: &crate::runtime::protocol::DelegatedStatus) -> Line {
    Line::new(match status.unresolved {
        0 => "no unresolved outcomes".to_string(),
        1 => "1 unresolved outcome (atem task list --unknown)".to_string(),
        n => format!("{n} unresolved outcomes (atem task list --unknown)"),
    })
}

/// `Device list:` from the files when no runtime runs (read only; held is
/// as the files record it, the runtime decides at its start).
pub fn passive_device_list_line(
    pairing: &crate::paths::PairingPaths,
    datetime: impl Fn(u64) -> String,
) -> Option<Line> {
    let (_, text, capacity, pending) =
        crate::session_protocol::membership::passive_status(pairing)?;
    let mut text = format!("{text} (from disk; no runtime running)");
    if let Some(c) = capacity {
        text.push_str("; ");
        text.push_str(&crate::session_protocol::membership::capacity_text(&c));
    }
    // This build's verifier (labelled: no runtime reported one), the one
    // the runtime it starts judges the list with.
    text.push_str(&format!(
        "; verifier v{} (this build)",
        atem_client::membership::VERIFIER_VERSION
    ));
    for (subject, action, at) in pending {
        text.push_str(&format!(
            "; recovery pending: {subject} ({action}) takes effect at {} unless a managing device vetoes it",
            datetime(at)
        ));
    }
    Some(Line::new(text))
}

/// `Device list:` from the running runtime (r9, §R9.3, §R9.5): pinned,
/// held, frozen, paused or failed, with what to do, the runtime's
/// device-list verifier version (`verifier v3`, R9.2), each pending
/// recovery with when it takes effect, and the push hints and seens the
/// relay hasn't acknowledged yet (§R9.9).
pub fn device_list_line(look: &Look, hhmm: impl Fn(u64) -> String) -> Option<Line> {
    let Look::Running {
        status: Some(status),
        ..
    } = look
    else {
        return None;
    };
    let list = status.device_list.as_ref()?;
    let mut text = list.text.clone();
    if let Some(version) = list.verifier_version {
        text.push_str(&format!("; verifier v{version}"));
    }
    for p in &list.pending_recovery {
        text.push_str(&format!(
            "; recovery pending: {} ({}) takes effect at {} unless a managing device vetoes it",
            p.subject,
            p.action,
            hhmm(p.effective_at)
        ));
    }
    if list.push_pending > 0 {
        let oldest = list
            .push_oldest_ms
            .map(|ms| format!(", oldest {} s", ms / 1000))
            .unwrap_or_default();
        text.push_str(&format!(
            "; push: {} waiting for the relay's acknowledgment{oldest}",
            list.push_pending
        ));
    }
    Some(Line::new(text))
}

/// A passive look at the runtime of `src`, when one runs.
pub fn look(src: &Sources) -> Look {
    src.runtime.as_ref().map_or(Look::NotRunning, |locator| {
        crate::runtime::client::look(locator, crate::runtime::client::LOOK_TIMEOUT)
    })
}

/// The status from `src`, asking an already running cred agent when
/// `src.query_agent` and an already running runtime when `src.runtime`
/// (blocking: socket I/O).
pub fn gather(src: &Sources) -> StatusReport {
    let agent = if src.query_agent {
        crate::memory::cred_agent::look(&src.paths.cred, crate::runtime::client::LOOK_TIMEOUT)
            .map(|found| found.map(|(status, _pid)| status))
    } else {
        None
    };
    let runtime = look(src);
    // The running agent's own custody status, when the runtime gives no
    // Custody line (`passive_custody_line`).
    let runtime_line = matches!(&runtime, Look::Running { status: Some(status), .. }
        if status.custody.is_some());
    let agent_custody = match &agent {
        Some(Ok(status)) if status.custody && !runtime_line => {
            crate::memory::cred_agent::look_custody(
                &src.paths.cred,
                crate::runtime::client::LOOK_TIMEOUT,
            )
        }
        _ => None,
    };
    // The running agent's own key status, when the runtime gives no
    // `Memory key:` line (none runs, or no list is pinned there).
    let runtime_keys = matches!(&runtime, Look::Running { status: Some(status), .. }
        if status.keys.is_some());
    let agent_keys = match &agent {
        Some(Ok(_)) if !runtime_keys => crate::memory::cred_agent::look_keys(
            &src.paths.cred,
            crate::runtime::client::LOOK_TIMEOUT,
        ),
        _ => None,
    };
    gather_report(src, agent.as_ref(), agent_custody, agent_keys, &runtime)
}

/// `atem status`'s `Custody:` value when the runtime gives none: the cred
/// agent's own `custody_status` (`agent_custody`, when one runs), else the
/// same status read from the files (`custody::status`, read only, as the
/// agent reads them). A host paired before custody is told to pair again
/// ([`crate::memory::custody::BEFORE_CUSTODY_LINE`]), and so is one its
/// list no longer holds (a `remove_host` of it:
/// [`crate::session_protocol::membership::HOST_REMOVED_CUSTODY`]); an alarm
/// of this host's generation is said as the runtime says it; otherwise custody
/// pending, or who holds the current key. Nothing for a device that isn't
/// verified or has no list pinned, or a state that doesn't read.
fn passive_custody_line(
    cred: &CredPaths,
    pairing: &crate::paths::PairingPaths,
    agent_custody: Option<crate::memory::custody::Status>,
) -> Option<Line> {
    use crate::runtime::custody::driver;
    let status = match agent_custody {
        Some(status) => status,
        None => crate::memory::custody::status(cred, None, None).ok()?,
    };
    if status.before_custody {
        return Some(Line::new(crate::memory::custody::BEFORE_CUSTODY_LINE));
    }
    // Custody runs on a host with a pinned list.
    if matches!(status.list.state.as_str(), "not_verified" | "not_pinned") {
        return None;
    }
    // Paired during the account's recovery (#234 item 2): this host's own
    // `add_host` is held behind it; nothing begins until it applies. Said
    // only of an open list, as "removed" is.
    if status.list.state == "open"
        && status.list.host_removed
        && let Some(wait) = crate::session_protocol::membership::passive_recovery_wait(pairing)
    {
        let now = crate::session_protocol::membership::host_now().wall_ms;
        return Some(Line::new(wait.custody_text(now)));
    }
    // A list read that no longer holds this host (a `remove_host` of it,
    // `membership::host_removed_at`): custody stopped. Said only of an
    // open list: a frozen or held one, or one with a write to replay, is
    // that first (the `Device list:` line).
    if status.list.state == "open" && status.list.host_removed {
        return Some(Line::new(
            crate::session_protocol::membership::HOST_REMOVED_CUSTODY,
        ));
    }
    if let Some(alarm) = &status.alarm
        && status
            .list
            .host_trust_gen
            .is_none_or(|generation| generation == alarm.host_trust_gen)
    {
        return Some(Line::new(driver::alarm_text(&alarm.code)));
    }
    if status.pending {
        return Some(Line::new(driver::PENDING));
    }
    let file = status.last_complete.as_ref()?;
    Some(Line::new(format!(
        "sealed for {} custodian{} (epoch {}, generation {})",
        file.custodians.len(),
        if file.custodians.len() == 1 { "" } else { "s" },
        file.epoch,
        file.host_trust_gen
    )))
}

/// A Unix ms time as local `YYYY-MM-DD HH:MM`.
pub(crate) fn local_datetime(at: u64) -> String {
    let t = (at / 1000) as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return "?".into();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min
    )
}

/// What `atem status`'s `Relay:` line adds on a host paired during the
/// account's recovery (#234 item 2): its link may be Astation's, never an
/// r9 route yet.
const RECOVERY_WAIT_RELAY: &str = "no r9 route yet: waiting for the account's recovery";
/// The same once the held entries never apply.
const RECOVERY_UNUSABLE_RELAY: &str = "no r9 route: this host must be paired again";

/// Whether a device list is pinned, as `HostBridge::list_pinned` says (a list
/// that is there and opened: `open`, `held`, `frozen` or `paused`; `failed`
/// and no `device_list` at all are not). A reply from a runtime of an older
/// build has no `list_pinned` (it reads as false), so the same reply's
/// `device_list` decides too: otherwise right after an upgrade this line
/// would say "no device list pinned" beside a `Device list:` line that shows
/// one.
fn list_is_pinned(status: &crate::runtime::protocol::RuntimeStatus) -> bool {
    status.list_pinned
        || status
            .device_list
            .as_ref()
            .is_some_and(|list| list.state != "failed")
}

/// Why the device list's own state stops remote access, from its `state`
/// (`device_list_status_of`'s): frozen, held, paused by a write fault, or
/// held at an action this build doesn't know.
fn list_stopped(state: &str) -> Option<&'static str> {
    match state {
        "frozen" => Some("the device list is frozen"),
        "held" => Some("the device list is held"),
        "paused" => Some("the device list is paused"),
        "update" => Some(crate::session_protocol::membership::NEEDS_UPDATE_HELD),
        _ => None,
    }
}

/// The Authorization, Relay and Local agents lines from a passive look at
/// the runtime.
pub fn runtime_lines(look: &Look) -> (Line, Line, Line) {
    use crate::runtime::protocol::Transport;
    let status = match look {
        Look::NotRunning => {
            return (
                Line::new(NO_RUNTIME),
                Line::new(NO_RUNTIME),
                Line::new(NO_RUNTIME),
            );
        }
        Look::Unreachable(error) => {
            let line = format!("unknown (the runtime didn't answer: {error})");
            return (
                Line::new(line.clone()),
                Line::new(line.clone()),
                Line::new(line),
            );
        }
        Look::Running {
            status: None,
            welcome,
            ..
        } => {
            let line = format!(
                "unknown (Atem's runtime is build {}, which doesn't report it; run atem runtime restart)",
                welcome.build
            );
            return (
                Line::new(line.clone()),
                Line::new(line.clone()),
                Line::new(line),
            );
        }
        Look::Running {
            status: Some(status),
            ..
        } => status,
    };
    // Removed from its own device list (a `remove_host` of this host
    // committed): no r9 client is ever authorized, whatever the link.
    let removed = status
        .device_list
        .as_ref()
        .is_some_and(|list| list.state == "removed");
    // Paired during the account's recovery (#234 item 2): the device list
    // says what authorizes nothing yet (or ever).
    let recovery = status
        .device_list
        .as_ref()
        .and_then(|list| list.authorization.clone());
    // The device list's own state stops remote access (frozen, held, or
    // paused by a write fault): no r9 client is authorized, whatever the
    // link; on one the relay routed before it, nothing is served (#296's
    // review, finding 7).
    let stopped = status
        .device_list
        .as_ref()
        .and_then(|list| list_stopped(&list.state));
    let authorization = if let Some(error) = &status.host_error {
        format!("unavailable ({error})")
    } else if status.journal_halted {
        "paused (journal halted; run atem runtime restart)".into()
    } else if removed {
        crate::session_protocol::membership::HOST_REMOVED_AUTHORIZATION.into()
    } else if let Some(text) = &recovery {
        text.clone()
    } else if let Some(why) = stopped {
        format!("not authorized ({why}; see Device list)")
    } else if status.reauthenticating {
        "not authorized (Astation is authenticating the link again)".into()
    } else if !status.astation && status.routed {
        "r9 routed (no Astation)".into()
    } else if !status.astation {
        "not authorized (Astation not connected)".into()
    } else if status
        .device_list
        .as_ref()
        .is_some_and(|list| list.state == "failed")
    {
        LIST_FAILED_LINE.into()
    } else if !list_is_pinned(status) {
        NO_PIN_LINE.into()
    } else {
        "r9 only (each client's channel is authorized by the device list)".into()
    };
    // The Station's suspension of this host's service (the delegated
    // host-work design III.5), as the runtime shows it; and on a removed
    // host, that its link is Astation's at most, never an r9 route. On a
    // link the relay routed before the removal, or before the list's own
    // state stopped remote access: nothing served on it.
    let suspended = status.suspended.as_deref();
    let routed_stopped = stopped.map(|why| format!("nothing served: {why}"));
    let routed_nothing = removed
        .then_some(crate::session_protocol::membership::HOST_REMOVED_ROUTED)
        .or(routed_stopped.as_deref());
    // Paired during the account's recovery (#234 item 2): never an r9 route
    // yet (or ever, once its held entries can't apply).
    let removed = removed
        .then_some(crate::session_protocol::membership::HOST_REMOVED_RELAY)
        .or_else(
            || match status.device_list.as_ref().map(|list| list.state.as_str()) {
                Some("waiting") => Some(RECOVERY_WAIT_RELAY),
                Some("unusable") => Some(RECOVERY_UNUSABLE_RELAY),
                _ => None,
            },
        );
    // The relay keeps refusing this host's route `unknown_host`: the
    // Station's list doesn't hold it, though this host's own list hasn't
    // caught up (Astation's note, #120 7908054663 item 2). Said only while
    // the host's own list says nothing of it: a removal it knows is shown
    // alone.
    let unknown = (status.unknown_host && removed.is_none())
        .then_some(crate::session_protocol::membership::HOST_UNKNOWN_TO_STATION);
    let note = |parts: &[Option<&str>]| {
        let parts: Vec<&str> = parts.iter().flatten().copied().collect();
        if parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", parts.join("; "))
        }
    };
    let relay = match (status.astation || status.reauthenticating, status.transport) {
        (false, Some(Transport::Relay)) if status.routed => format!(
            "routed via relay{}",
            note(&[
                status.relay.as_deref(),
                Some("no Astation"),
                suspended,
                routed_nothing
            ])
        ),
        (true, Some(Transport::Relay)) => format!(
            "connected via relay{}",
            note(&[status.relay.as_deref(), suspended, removed])
        ),
        (true, Some(Transport::Local)) => {
            format!("connected locally{}", note(&[suspended, removed]))
        }
        (true, None) => format!("connected{}", note(&[suspended, removed])),
        (false, _) if status.retrying => {
            format!(
                "not connected{}",
                note(&[suspended, removed, unknown, Some("retrying")])
            )
        }
        (false, _) => format!("not connected{}", note(&[suspended, removed, unknown])),
    };
    (
        Line::new(authorization),
        Line::new(relay),
        Line::new(local_agents(&status.sessions, status.adopting)),
    )
}

/// `2 running (claude ready, codex working)`, `none`, `1 running (…); 1 exited`.
fn local_agents(sessions: &[crate::runtime::protocol::SessionSummary], adopting: bool) -> String {
    let running: Vec<String> = sessions
        .iter()
        .filter(|s| s.state == "running")
        .map(|s| format!("{} {}", s.provider, s.status))
        .collect();
    let mut others: std::collections::BTreeMap<&str, usize> = Default::default();
    for s in sessions.iter().filter(|s| s.state != "running") {
        *others.entry(s.state.as_str()).or_default() += 1;
    }
    let mut text = if running.is_empty() {
        "none running".to_string()
    } else {
        format!("{} running ({})", running.len(), running.join(", "))
    };
    for (state, n) in others {
        text.push_str(&format!("; {n} {}", state.replace('_', " ")));
    }
    if adopting {
        text.push_str(" (still adopting sessions)");
    }
    text
}

/// The aligned block `atem status` prints.
pub fn render(report: &StatusReport) -> String {
    let rows = [
        ("Host:", &report.host),
        ("Agora:", &report.agora),
        ("Pairing:", &report.pairing),
        ("Verification:", &report.verification),
        ("Credentials:", &report.credentials),
        ("Authorization:", &report.authorization),
        ("Relay:", &report.relay),
        ("Local agents:", &report.local_agents),
    ];
    let mut out = String::new();
    for (label, line) in rows {
        out.push_str(&format!("{label:<16}{}\n", line.value));
    }
    if let Some(line) = &report.service {
        out.push_str(&format!("{:<16}{}\n", "Service:", line.value));
    }
    if let Some(line) = &report.device_list {
        out.push_str(&format!("{:<16}{}\n", "Device list:", line.value));
    }
    if let Some(line) = &report.custody {
        out.push_str(&format!("{:<16}{}\n", "Custody:", line.value));
    }
    if let Some(line) = &report.memory_key {
        out.push_str(&format!("{:<16}{}\n", "Memory key:", line.value));
    }
    if let Some(line) = &report.projects {
        out.push_str(&format!("{:<16}{}\n", "Projects:", line.value));
    }
    for (i, line) in report.memory.iter().enumerate() {
        let label = if i == 0 { "Memory:" } else { "" };
        out.push_str(&format!("{label:<16}{}\n", line.value));
    }
    if let Some(line) = &report.clock {
        out.push_str(&format!("{:<16}{}\n", "Clock:", line.value));
    }
    if let Some(line) = &report.feeds {
        out.push_str(&format!("{:<16}{}\n", "Control feeds:", line.value));
    }
    if let Some(line) = &report.delegated {
        out.push_str(&format!("{:<16}{}\n", "Delegated:", line.value));
    }
    if let Some(line) = &report.host_key {
        out.push_str(&format!("{:<16}{}\n", "Host key:", line.value));
    }
    if let Some(line) = &report.workspaces {
        out.push_str(&format!("{:<16}{}\n", "Workspaces:", line.value));
    }
    out.push_str(&format!("{:<16}{}\n", "Folders:", report.folders.value));
    for line in &report.config_problems {
        out.push_str(&format!("{:<16}{}\n", "runtime.toml:", line.value));
    }
    for note in &report.notes {
        out.push_str(note);
        out.push('\n');
    }
    out
}

/// `atem status` (blocking: may ask a running agent).
pub fn text(src: &Sources) -> String {
    render(&gather(src))
}

/// What `atem pair` prints on a paired and verified profile, connecting to
/// nothing: the status, then `ALREADY_PAIRED`.
pub fn already_paired(src: &Sources) -> String {
    format!("{}{ALREADY_PAIRED}\n", text(src))
}

/// What `atem pair` does, by the profile's state ([`pair_start`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairStart {
    /// No pairing (or a record without a current binding): pair and
    /// verify.
    Pair,
    /// Paired with this Astation, and the pairing isn't verified with its
    /// device list pinned: verify, in the next host trust generation (with
    /// fresh keys, as every verification: a device verified before device
    /// lists were pinned too).
    Verify { astation_id: String },
    /// Paired and verified: print this and connect to nothing.
    AlreadyPaired(String),
}

/// `atem pair`'s offline decision, made by the runtime's operation (and by
/// the CLI before it, for the answers that need no runtime). A pairing its
/// Astation verified is verified again only when that verification pinned
/// no device list (it was made before lists were pinned; owner decision
/// 2026-11-08, #128): a list that exists in any state is never verified
/// over. Refused here, before anything connects: a revoked device, a host
/// that froze on a list before (`FROZEN_RERUN`) and a trust state that
/// doesn't read.
pub fn pair_start(src: &Sources) -> Result<PairStart> {
    let Some(pairing) = pairing(src).filter(|pairing| bound(src, &pairing.astation_id)) else {
        return Ok(PairStart::Pair);
    };
    let astation_id = pairing.astation_id;
    match verification(&src.paths.cred, &astation_id) {
        Verification::Verified { .. } if has_device_list(src) => {
            Ok(PairStart::AlreadyPaired(already_paired(src)))
        }
        Verification::Verified { .. } if frozen_genesis_present(src) => Err(anyhow!(FROZEN_RERUN)),
        Verification::Verified { .. } | Verification::NotVerified => {
            Ok(PairStart::Verify { astation_id })
        }
        Verification::Revoked { by } => Err(anyhow!(revoked_message(&by))),
        Verification::Unknown(error) => Err(anyhow!(error)),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The `Folders:` line of a profile with no folder, which follows the
    /// lines above it.
    fn no_folders() -> String {
        format!("Folders:        {NO_FOLDERS}\n")
    }
    use crate::memory::cred_agent::{Reply, Request};
    use crate::memory::trust::AstationTrust;
    use crate::paths::ProfilePaths;
    use std::path::PathBuf;

    const ASTATION: &str = "astation-1";

    /// A running cred agent that answers `Status` as told.
    struct StubAgent {
        unlocked: bool,
        custodian_held: bool,
        build: String,
        open: Option<crate::memory::cred_agent::Opening>,
    }

    impl StubAgent {
        fn new(unlocked: bool) -> Self {
            Self {
                unlocked,
                custodian_held: true,
                build: crate::memory::cred_agent::build_id().to_string(),
                open: None,
            }
        }
    }

    impl CredAgentApi for StubAgent {
        fn call(&self, request: Request) -> Result<Reply> {
            match request {
                Request::Status => Ok(Reply::Status {
                    unlocked: self.unlocked,
                    open: self.open.clone(),
                    storage_kid: Some("0a1b2c3d".into()),
                    custodian_held: self.custodian_held,
                    build: self.build.clone(),
                    frames: None,
                    creds: None,
                    custody: None,
                }),
                _ => Err(anyhow!("not in this test")),
            }
        }
    }

    fn pin(code: &str) -> AstationTrust {
        AstationTrust {
            device_id: "device".into(),
            data_account: "account".into(),
            sign_gen: 1,
            astation_sign_pub: "s".into(),
            astation_enc_pub: "e".into(),
            recovery_sign_pub: "r".into(),
            device_pub: "d".into(),
            device_sign_pub: "ds".into(),
            unlock_auth_pub: "u".into(),
            safety_code: code.into(),
            transcript: String::new(),
        }
    }

    /// Writes `cred/state.json`: verified with `verified` (if any), revoked
    /// by `revoked` (if any), as a pairing since unlock custody's cutover
    /// leaves it (its custody state started at the pin; a host paired
    /// before custody: [`forget_custody`]).
    fn write_trust(dir: &Path, verified: Option<&str>, revoked: Option<&str>) {
        let mut astations = serde_json::Map::new();
        if let Some(id) = verified {
            astations.insert(
                id.into(),
                serde_json::to_value(pin("MN3H-A74N-FJE4")).unwrap(),
            );
        }
        let mut store = serde_json::json!({
            "version": 1,
            "home_astation": verified,
            "astations": astations,
            "custody": {"v": 1},
        });
        if let Some(id) = revoked {
            store["revoked"] = serde_json::json!({"astation_id": id, "at": 1_700_000_000u64});
        }
        crate::paths::write_test_file(
            &crate::paths::CredPaths::in_dir(dir).trust,
            store.to_string(),
        );
    }

    /// `cred/state.json` with no custody state: a host paired before unlock
    /// custody (the custody plan's row 13).
    fn forget_custody(dir: &Path) {
        let path = crate::paths::CredPaths::in_dir(dir).trust;
        let mut store: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        store.as_object_mut().unwrap().remove("custody");
        crate::paths::write_test_file(&path, store.to_string());
    }

    /// Paired and bound with `astation_id` (generation 1).
    fn write_paired(dir: &Path, astation_id: &str) {
        crate::pairing::tests::bound_profile(dir, astation_id);
    }

    /// A plain `device_keys` file: keys on disk that `key_file_problem`
    /// accepts (the agent seals it when it starts).
    fn write_device_keys(dir: &Path) {
        crate::paths::write_test_file(&crate::paths::CredPaths::in_dir(dir).device_keys, b"{}");
    }

    fn report(dir: &Path) -> StatusReport {
        gather_with(&Sources::in_dir(dir), None)
    }

    /// r9: the runtime's device list is its own line, pending recoveries
    /// with when they take effect; none without a list.
    #[test]
    fn the_device_list_line_says_what_to_do() {
        use crate::runtime::protocol::{DeviceListStatus, PendingRecoveryStatus, RuntimeStatus};
        let look = |list: Option<DeviceListStatus>| Look::Running {
            caller: None,
            status: Some(RuntimeStatus {
                device_list: list,
                ..Default::default()
            }),
            welcome: crate::runtime::client::Welcome {
                protocol: 1,
                build: "b".into(),
                pid: 1,
                astation: false,
                host_error: None,
                worker_protocol: None,
                device_list: None,
            },
        };
        assert_eq!(device_list_line(&look(None), |_| "?".into()), None);
        let held = DeviceListStatus {
            state: "held".into(),
            text: "held (a device-list write fault was recorded); remote access waits".into(),
            pending_recovery: vec![PendingRecoveryStatus {
                subject: "dev-new".into(),
                action: "recovery_add".into(),
                effective_at: 7,
            }],
            ..Default::default()
        };
        let line = device_list_line(&look(Some(held)), |ms| format!("@{ms}")).unwrap();
        assert_eq!(
            line.value,
            "held (a device-list write fault was recorded); remote access waits; recovery pending: dev-new (recovery_add) takes effect at @7 unless a managing device vetoes it"
        );
        let mut report = StatusReport {
            host: Line::new("h"),
            agora: Line::new("a"),
            pairing: Line::new("p"),
            verification: Line::new("v"),
            credentials: Line::new("c"),
            authorization: Line::new("au"),
            relay: Line::new("r"),
            local_agents: Line::new("l"),
            service: None,
            device_list: Some(line),
            clock: None,
            feeds: None,
            delegated: None,
            workspaces: None,
            host_key: None,
            custody: None,
            memory_key: None,
            projects: None,
            memory: Vec::new(),
            folders: Line::new(NO_FOLDERS),
            config_problems: Vec::new(),
            notes: Vec::new(),
        };
        assert!(render(&report).contains("\nDevice list:    held ("));
        let open = DeviceListStatus {
            state: "open".into(),
            text: "pinned at seq 4 (1 remote client)".into(),
            push_pending: 3,
            push_oldest_ms: Some(21_500),
            ..Default::default()
        };
        let line = device_list_line(&look(Some(open)), |_| "?".into()).unwrap();
        assert_eq!(
            line.value,
            "pinned at seq 4 (1 remote client); push: 3 waiting for the relay's acknowledgment, oldest 21 s"
        );
        report.device_list = None;
        assert!(!render(&report).contains("Device list"));
        assert_eq!(device_list_line(&Look::NotRunning, |_| "?".into()), None);
    }

    /// The runtime names its device-list verifier's version (R9.2 "How a
    /// verifier reports itself"): `verifier v3` after what the list is,
    /// before pending recoveries and push; a runtime that doesn't say
    /// (an older build) shows none.
    #[test]
    fn status_shows_the_verifier_version() {
        use crate::runtime::protocol::{DeviceListStatus, PendingRecoveryStatus, RuntimeStatus};
        let look = |list: DeviceListStatus| Look::Running {
            caller: None,
            status: Some(RuntimeStatus {
                device_list: Some(list),
                ..Default::default()
            }),
            welcome: crate::runtime::client::Welcome {
                protocol: 1,
                build: "b".into(),
                pid: 1,
                astation: false,
                host_error: None,
                worker_protocol: None,
                device_list: None,
            },
        };
        let open = DeviceListStatus {
            state: "open".into(),
            text: "pinned at seq 4 (1 remote client); 4/1024 entries, 2/256 members, 1/64 hosts"
                .into(),
            pending_recovery: vec![PendingRecoveryStatus {
                subject: "dev-new".into(),
                action: "recovery_add".into(),
                effective_at: 7,
            }],
            verifier_version: Some(3),
            ..Default::default()
        };
        let line = device_list_line(&look(open.clone()), |ms| format!("@{ms}")).unwrap();
        assert_eq!(
            line.value,
            "pinned at seq 4 (1 remote client); 4/1024 entries, 2/256 members, 1/64 hosts; verifier v3; recovery pending: dev-new (recovery_add) takes effect at @7 unless a managing device vetoes it"
        );
        let older = DeviceListStatus {
            verifier_version: None,
            ..open
        };
        let line = device_list_line(&look(older), |ms| format!("@{ms}")).unwrap();
        assert!(!line.value.contains("verifier"), "{}", line.value);
        // The runtime fills it with its own verifier's, whatever the
        // list's state.
        let now = crate::session_protocol::membership::host_now();
        let failed =
            crate::runtime::host_bridge::device_list_status_of(None, Some("x"), 0, &now).unwrap();
        assert_eq!(
            failed.verifier_version,
            Some(atem_client::membership::VERIFIER_VERSION)
        );
        // From the files (no runtime), this build's verifier:
        // `the_device_list_line_without_a_runtime_reads_the_files`.
    }

    /// With no runtime running, the device list is read from the files
    /// (read only): pinned with a pending recovery, held, failed.
    #[test]
    fn the_device_list_line_without_a_runtime_reads_the_files() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::membership::{HostPin, MembershipHost};
        let dir = tempfile::tempdir().unwrap();
        let src = Sources::in_dir(dir.path());
        assert_eq!(report(dir.path()).device_list, None);
        let mut log = TestLog::genesis("acct-s", &secret("s astation"));
        log.add_host("host-s", 1, &secret("s host"));
        log.recovery_add("dev-new");
        let journal = crate::runtime::state_dir(dir.path()).join("journal");
        crate::session_protocol::membership::store::private_dir(&journal).unwrap();
        let pin = HostPin {
            host_id: "host-s".into(),
            host_trust_gen: 1,
        };
        MembershipHost::pin(
            &src.paths.pairing,
            &journal,
            &pin,
            &log.log,
            &secret("s host"),
        )
        .unwrap();
        let line = report(dir.path()).device_list.unwrap().value;
        // Three entries; the mac and the pending dev-new count as members.
        // This build's verifier (the runtime it starts judges the list).
        assert!(line.starts_with("pinned at seq 3 (from disk; no runtime running); 3/1024 entries, 2/256 members, 1/64 hosts; verifier v3 (this build); recovery pending: dev-new (recovery_add) takes effect at "), "{line}");
        // An unfinished write after a plain crash: replayed at the next
        // start, no managing device asked for (Astation's review of
        // 66ea556).
        for file in [&src.paths.pairing.carriage, &src.paths.pairing.intent] {
            std::fs::write(file, b"{}").unwrap();
            let line = report(dir.path()).device_list.unwrap().value;
            assert!(
                line.starts_with(
                    "pinned at seq 3; an unfinished device-list write is replayed at the next start"
                ),
                "{line}"
            );
            assert!(!line.starts_with("held"), "{line}");
            std::fs::remove_file(file).unwrap();
        }
        // A recorded fault holds for a managing device, with or without an
        // unfinished write.
        std::fs::write(&src.paths.pairing.carriage, b"{}").unwrap();
        std::fs::write(&src.paths.pairing.fault, b"{}").unwrap();
        let line = report(dir.path()).device_list.unwrap().value;
        assert!(line.starts_with("held ("), "{line}");
        assert!(line.contains("managing device"), "{line}");
        std::fs::write(&src.paths.pairing.membership, b"{}").unwrap();
        let line = report(dir.path()).device_list.unwrap().value;
        assert!(line.starts_with("failed ("), "{line}");
        assert!(line.contains("atem unpair, then atem pair"), "{line}");
    }

    #[test]
    fn render_aligns_every_label() {
        let report = StatusReport {
            host: Line::new("Genie (the hostname; atem_id Genie-dc1649f-956631ec)"),
            agora: Line::new("Agora:dev (set for this host)"),
            pairing: Line::new("paired (astation-1)"),
            verification: Line::new("verified (safety code MN3H-A74N-FJE4)"),
            credentials: Line::new("locked"),
            authorization: Line::new(
                "r9 only (each client's channel is authorized by the device list)",
            ),
            relay: Line::new("connected locally"),
            local_agents: Line::new("2 running (claude ready, codex ready)"),
            service: None,
            device_list: None,
            clock: None,
            feeds: None,
            delegated: None,
            workspaces: None,
            host_key: None,
            custody: None,
            memory_key: None,
            projects: None,
            memory: Vec::new(),
            folders: Line::new(NO_FOLDERS),
            config_problems: Vec::new(),
            notes: Vec::new(),
        };
        assert_eq!(
            render(&report),
            "Host:           Genie (the hostname; atem_id Genie-dc1649f-956631ec)\n\
             Agora:          Agora:dev (set for this host)\n\
             Pairing:        paired (astation-1)\n\
             Verification:   verified (safety code MN3H-A74N-FJE4)\n\
             Credentials:    locked\n\
             Authorization:  r9 only (each client's channel is authorized by the device list)\n\
             Relay:          connected locally\n\
             Local agents:   2 running (claude ready, codex ready)\n\
             Folders:        none (nothing can be launched from outside: set `folders` in \
             runtime.toml)\n"
        );
    }

    #[test]
    fn an_empty_profile_is_unpaired_and_not_set_up() {
        let dir = tempfile::tempdir().unwrap();
        let report = report(dir.path());
        assert_eq!(report.agora.value, "none (not paired and verified)");
        assert_eq!(report.pairing.value, "not paired");
        assert!(
            report
                .host
                .value
                .ends_with("no atem_id yet: made when Atem's runtime starts)"),
            "{}",
            report.host.value
        );
        assert_eq!(report.verification.value, "—");
        assert_eq!(report.credentials.value, "not set up");
        // No runtime runs.
        assert_eq!(report.authorization, Line::new(NO_RUNTIME));
        assert_eq!(report.relay, Line::new(NO_RUNTIME));
        assert_eq!(report.local_agents, Line::new(NO_RUNTIME));
        assert_eq!(pairing(&Sources::in_dir(dir.path())), None);
    }

    /// `Host:` (designs/atem-identity.md): the display name, any script,
    /// and the `atem_id`; read only (status makes no id).
    #[test]
    fn the_host_line_names_the_display_name_and_the_atem_id() {
        let dir = tempfile::tempdir().unwrap();
        let config = ProfilePaths::in_dir(dir.path()).config;
        crate::paths::write_test_file(
            &config,
            "atem_id = \"Genie-dc1649f-956631ec\"\ndisplay_name = \"私のパソコン 🚀\"\n",
        );
        assert_eq!(
            report(dir.path()).host.value,
            "私のパソコン 🚀 (atem_id Genie-dc1649f-956631ec)"
        );
        assert!(render(&report(dir.path())).starts_with("Host:           私のパソコン 🚀 ("));
        // A stored id outside the rule (a non-ASCII one an older build
        // made) reads as none: the next load replaces it.
        crate::paths::write_test_file(&config, "atem_id = \"私のパソコン端末-e29b-550e8400\"\n");
        let host = report(dir.path()).host.value;
        assert!(
            host.ends_with("(the hostname; no atem_id yet: made when Atem's runtime starts)")
                || host.ends_with(
                    "(from the atem_id; no atem_id yet: made when Atem's runtime starts)"
                ),
            "{host}"
        );
        assert_eq!(
            std::fs::read_to_string(&config).unwrap(),
            "atem_id = \"私のパソコン端末-e29b-550e8400\"\n",
            "status writes nothing"
        );
    }

    #[test]
    fn paired_but_unverified() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        let report = report(dir.path());
        assert_eq!(report.agora.value, "none (not paired and verified)");
        assert_eq!(report.pairing.value, "paired (astation-1, trust gen 1)");
        assert_eq!(report.verification.value, "not verified");
        assert_eq!(report.credentials.value, "not set up");
    }

    /// The host clock's line, when the runtime reports one (it holds
    /// delegated deadlines back, host-work-v1 §11.6), after the others.
    #[test]
    fn the_clock_line_shows_what_the_runtime_reports() {
        let dir = tempfile::tempdir().unwrap();
        let src = Sources::in_dir(dir.path());
        let quiet = gather_full(&src, None, &running(RuntimeStatus::default()));
        assert_eq!(quiet.clock, None);
        assert!(!render(&quiet).contains("Clock:"));
        let text = crate::runtime::host_clock::AHEAD_ENABLE_SYNC;
        let held = gather_full(
            &src,
            None,
            &running(RuntimeStatus {
                clock: Some(text.into()),
                ..Default::default()
            }),
        );
        assert_eq!(held.clock, Some(Line::new(text)));
        assert!(
            render(&held).contains(&format!("\nClock:          {text}\n")),
            "{}",
            render(&held)
        );
        // No runtime, no line.
        assert_eq!(report(dir.path()).clock, None);
    }

    /// Unlock custody's line (the custody plan's row 9), when the runtime
    /// reports one (custody runs there): `Custody:`, custody pending until
    /// the first rotation completes (Astation's item 7), after the device
    /// list's line and before the clock's. None without it, and none without a
    /// runtime (the gate is the runtime's).
    #[test]
    fn the_custody_line_shows_what_the_runtime_reports() {
        let dir = tempfile::tempdir().unwrap();
        let src = Sources::in_dir(dir.path());
        let quiet = gather_full(&src, None, &running(RuntimeStatus::default()));
        assert_eq!(quiet.custody, None);
        assert!(!render(&quiet).contains("Custody:"));
        let text = crate::runtime::custody::driver::PENDING;
        let pending = gather_full(
            &src,
            None,
            &running(RuntimeStatus {
                custody: Some(text.into()),
                clock: Some("c".into()),
                ..Default::default()
            }),
        );
        assert_eq!(pending.custody, Some(Line::new(text)));
        let shown = render(&pending);
        assert!(
            shown.contains(&format!("\nCustody:        {text}\n")),
            "{shown}"
        );
        assert!(shown.find("Custody:") < shown.find("Clock:"), "{shown}");
        assert!(shown.contains("Custody:        pending"), "{shown}");
        assert_eq!(report(dir.path()).custody, None);
    }

    /// The control feeds' line (host-work-v1 §11.4, step 4's Decisions 12
    /// and 20), when the runtime reports one: after the clock's.
    #[test]
    fn the_control_feeds_line_shows_what_the_runtime_reports() {
        let dir = tempfile::tempdir().unwrap();
        let src = Sources::in_dir(dir.path());
        let quiet = gather_full(&src, None, &running(RuntimeStatus::default()));
        assert_eq!(quiet.feeds, None);
        assert!(!render(&quiet).contains("Control feeds:"));
        let text =
            "revocations not yet checked (Station refused feed access (forbidden); retrying)";
        let refused = gather_full(
            &src,
            None,
            &running(RuntimeStatus {
                clock: Some("c".into()),
                feeds: Some(text.into()),
                ..Default::default()
            }),
        );
        assert_eq!(refused.feeds, Some(Line::new(text)));
        assert!(
            render(&refused).contains(&format!("\nClock:          c\nControl feeds:  {text}\n")),
            "{}",
            render(&refused)
        );
        assert_eq!(report(dir.path()).feeds, None);
    }

    /// PR 11 (PR 7's `Delegated:` line and PR 10's `Control feeds:` line
    /// together): each appears only when the runtime sends it, and with
    /// both the order is Clock, Control feeds, Delegated: the host's own
    /// state (its clock, its Station's gate and control alerts), then its
    /// tasks' (the unresolved outcomes, PR 7's alerts).
    #[test]
    fn the_control_feeds_and_delegated_lines_come_in_order() {
        use crate::runtime::protocol::DelegatedStatus;
        let dir = tempfile::tempdir().unwrap();
        let src = Sources::in_dir(dir.path());
        let with = |feeds: Option<&str>, delegated: Option<u32>| {
            render(&gather_full(
                &src,
                None,
                &running(RuntimeStatus {
                    clock: Some("c".into()),
                    feeds: feeds.map(Into::into),
                    delegated: delegated.map(|unresolved| DelegatedStatus { unresolved }),
                    ..Default::default()
                }),
            ))
        };
        let clock = "\nClock:          c\n";
        let feeds = "Control feeds:  revocations checked\n";
        let delegated = "Delegated:      1 unresolved outcome (atem task list --unknown)\n";
        let folders = no_folders();
        let both = with(Some("revocations checked"), Some(1));
        assert!(
            both.ends_with(&format!("{clock}{feeds}{delegated}{folders}")),
            "{both}"
        );
        assert!(
            with(Some("revocations checked"), None).ends_with(&format!("{clock}{feeds}{folders}"))
        );
        assert!(with(None, Some(1)).ends_with(&format!("{clock}{delegated}{folders}")));
        assert!(with(None, None).ends_with(&format!("{clock}{folders}")));
    }

    /// Host-work-v1 §11.6 "On the host" ("`atem status` shows the number of
    /// unresolved outcomes"), design I.4.6: the runtime's `Delegated:` line,
    /// after the others, only when the runtime sends it
    /// (`HostBridge::delegated_status`); without it the block has no such
    /// line, the runtime running or not.
    #[test]
    fn status_shows_unresolved_outcomes() {
        use crate::runtime::protocol::DelegatedStatus;
        let dir = tempfile::tempdir().unwrap();
        let src = Sources::in_dir(dir.path());
        let with = |delegated: Option<DelegatedStatus>| {
            gather_full(
                &src,
                None,
                &running(RuntimeStatus {
                    delegated,
                    ..Default::default()
                }),
            )
        };
        // Nothing delegated: no line, and the block is exactly the one
        // before the line existed.
        let quiet = with(None);
        assert_eq!(quiet.delegated, None);
        let before_the_line = StatusReport {
            delegated: None,
            ..quiet.clone()
        };
        assert_eq!(render(&quiet), render(&before_the_line));
        assert!(!render(&quiet).contains("Delegated"));
        assert_eq!(report(dir.path()).delegated, None);
        for (unresolved, text) in [
            (0, "no unresolved outcomes"),
            (1, "1 unresolved outcome (atem task list --unknown)"),
            (2, "2 unresolved outcomes (atem task list --unknown)"),
        ] {
            let report = with(Some(DelegatedStatus { unresolved }));
            assert_eq!(report.delegated, Some(Line::new(text)));
            let rendered = render(&report);
            assert!(
                rendered.ends_with(&format!("\nDelegated:      {text}\n{}", no_folders())),
                "{rendered}"
            );
            // Only the line is added.
            assert_eq!(
                rendered.replace(&format!("Delegated:      {text}\n"), ""),
                { render(&quiet) }
            );
        }
    }

    /// `Projects:` is the running runtime's line, and none without one.
    #[test]
    fn status_shows_the_projects_this_host_is_in() {
        let dir = tempfile::tempdir().unwrap();
        let src = Sources::in_dir(dir.path());
        let text = "truck-genie (2 repos), web-shop (no repos: locked)";
        let report = gather_full(
            &src,
            None,
            &running(RuntimeStatus {
                projects: Some(text.into()),
                ..Default::default()
            }),
        );
        assert!(render(&report).contains(&format!("\nProjects:       {text}\n")));
        let quiet = gather_full(&src, None, &running(RuntimeStatus::default()));
        assert!(!render(&quiet).contains("Projects:"));
    }

    /// Agent workspaces §3, "Lifecycle": the runtime's `Workspaces:` line,
    /// its created workspaces counted with those not safe to remove and
    /// those due at the next expiry; only the total when neither; nothing
    /// without a created workspace (the runtime sends none then, and a zero
    /// total is no line either), the block as before the line existed.
    #[test]
    fn status_counts_created_workspaces() {
        use crate::runtime::protocol::WorkspacesStatus;
        let dir = tempfile::tempdir().unwrap();
        let src = Sources::in_dir(dir.path());
        let with = |workspaces: Option<WorkspacesStatus>| {
            gather_full(
                &src,
                None,
                &running(RuntimeStatus {
                    workspaces,
                    ..Default::default()
                }),
            )
        };
        let quiet = with(None);
        assert_eq!(quiet.workspaces, None);
        assert!(!render(&quiet).contains("Workspaces"));
        let none = WorkspacesStatus::default();
        assert_eq!(with(Some(none)).workspaces, None);
        for (status, text) in [
            ((3, 1, 1), "3 (1 with work to save, 1 expiring)"),
            ((12, 2, 0), "12 (2 with work to save)"),
            ((2, 0, 1), "2 (1 expiring)"),
            ((1, 0, 0), "1"),
        ] {
            let (total, unsafe_to_remove, expiring) = status;
            let report = with(Some(WorkspacesStatus {
                total,
                unsafe_to_remove,
                expiring,
            }));
            let rendered = render(&report);
            assert!(
                rendered.ends_with(&format!("\nWorkspaces:     {text}\n{}", no_folders())),
                "{rendered}"
            );
            assert_eq!(
                rendered.replace(&format!("Workspaces:     {text}\n"), ""),
                render(&quiet)
            );
        }
    }

    /// `Host key:` (the host encryption key and its routine rotation,
    /// host-work-v1 §11.5): only while a runtime runs with a pinned device
    /// list; then read from the key file, the
    /// current key's id, a pending one and the previous one with its
    /// deadline; no line without a key file, without a runtime, or from one
    /// with no list pinned, and only the line is added.
    #[test]
    fn the_host_key_line_reads_the_key_file() {
        use atem_client::encoding::b64u;
        let dir = tempfile::tempdir().unwrap();
        let quiet = report(dir.path());
        assert_eq!(quiet.host_key, None);
        assert!(!render(&quiet).contains("Host key"));
        let src = Sources::in_dir(dir.path());
        assert_eq!(host_key_line(&src, true), None);
        let secret = [7u8; 32];
        let public =
            *x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret)).as_bytes();
        let kid = atem_client::keys::enc_kid(
            &atem_client::PublicKey::new(atem_client::Alg::X25519, &public).unwrap(),
        )
        .unwrap();
        crate::paths::write_test_file(
            &src.paths.pairing.host_enc_key,
            serde_json::json!({"v": 1, "host_trust_gen": 1, "secret": b64u(&secret),
                "pub": b64u(&public)})
            .to_string(),
        );
        let text = format!("enc_kid {kid} (current)");
        // No runtime, or one with no list pinned: no line.
        assert_eq!(host_key_line(&src, false), None);
        assert_eq!(report(dir.path()).host_key, None);
        let off = gather_full(&src, None, &running(RuntimeStatus::default()));
        assert_eq!(off.host_key, None);
        let got = gather_full(
            &src,
            None,
            &running(RuntimeStatus {
                list_pinned: true,
                ..Default::default()
            }),
        );
        assert_eq!(got.host_key, Some(Line::new(text.clone())));
        let quiet = gather_full(&src, None, &running(RuntimeStatus::default()));
        let rendered = render(&got);
        assert!(
            rendered.ends_with(&format!("\nHost key:       {text}\n{}", no_folders())),
            "{rendered}"
        );
        assert_eq!(
            rendered.replace(&format!("Host key:       {text}\n"), ""),
            render(&quiet)
        );
    }

    #[test]
    fn paired_and_verified_shows_the_safety_code_and_lock_state() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        write_trust(dir.path(), Some(ASTATION), None);
        pin_list_for(dir.path(), "account", "device");
        write_device_keys(dir.path());
        let src = Sources::in_dir(dir.path());
        let report = gather_with(&src, None);
        assert_eq!(
            report.verification.value,
            "verified (safety code MN3H-A74N-FJE4)"
        );
        // No running agent holds the keys.
        assert_eq!(report.credentials.value, "locked");
        assert_eq!(
            gather_with(&src, Some(&StubAgent::new(false)))
                .credentials
                .value,
            "locked"
        );
        assert_eq!(
            gather_with(&src, Some(&StubAgent::new(true)))
                .credentials
                .value,
            "unlocked"
        );
    }

    /// designs/credentials.md "Lock states": since when and why, from the
    /// agent while the keys are open, else from the running runtime, else
    /// from the lock that outlives a restart.
    #[test]
    fn the_lock_state_says_since_when_and_why() {
        use crate::memory::cred_agent::Opening;
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        write_trust(dir.path(), Some(ASTATION), None);
        write_device_keys(dir.path());
        let src = Sources::in_dir(dir.path());
        let cred = &src.paths.cred;
        let at = |ms: u64| ms.to_string();
        let line = |agent: Option<&StubAgent>, runtime: &Look| {
            let agent = agent.map(|agent| agent.status().map_err(|e| e.to_string()));
            let line = credentials_line(cred, agent.as_ref(), runtime, false, at);
            line.0.value
        };
        let open = |sessions: Option<&[&str]>, by: Option<&str>| StubAgent {
            open: Some(Opening {
                since: 70,
                by: by.map(str::to_string),
                sessions: sessions.map(|ids| ids.iter().map(|id| id.to_string()).collect()),
            }),
            ..StubAgent::new(true)
        };
        assert_eq!(
            line(Some(&open(None, Some("dev-mac"))), &Look::NotRunning),
            "unlocked since 70, granted by dev-mac"
        );
        let paired_now = StubAgent {
            custodian_held: false,
            ..open(None, None)
        };
        assert_eq!(
            line(Some(&paired_now), &Look::NotRunning),
            "unlocked since 70 (storage key not yet held by custodians)"
        );
        assert_eq!(
            line(
                Some(&open(Some(&["ses-1", "ses-2"]), Some("dev-phone"))),
                &Look::NotRunning
            ),
            "locked, except for session ses-1, ses-2 since 70, granted by dev-phone"
        );

        let runtime = |cause: &str, by: Option<&str>| {
            running(RuntimeStatus {
                locked: Some(LockedStatus {
                    since: 90,
                    cause: cause.into(),
                    by: by.map(str::to_string),
                }),
                ..RuntimeStatus::default()
            })
        };
        assert_eq!(
            line(None, &runtime("start", None)),
            "locked since 90 (Atem's runtime started)"
        );
        assert_eq!(
            line(None, &runtime("manager", Some("dev-phone"))),
            "locked since 90 (by dev-phone)"
        );
        assert_eq!(line(None, &Look::NotRunning), "locked");
        let by_command = |kept: &mut crate::memory::host_lock::KeptLock| {
            kept.command_since = Some(80);
        };
        crate::memory::host_lock::update(cred, by_command).unwrap();
        assert_eq!(
            line(Some(&StubAgent::new(false)), &Look::NotRunning),
            "locked since 80 (atem cred lock)"
        );
        // A removed host deleted its key files.
        std::fs::remove_file(&cred.device_keys).unwrap();
        assert!(line(None, &runtime("start", None)).starts_with("broken"));
        assert_eq!(
            line(None, &runtime("removed", None)),
            "locked since 90 (removed, or refused by the Station)"
        );
    }

    /// Astation's 6b: `atem unpair`, then `atem pair` with the same
    /// Astation. The old verification stays in `cred/state.json` until the
    /// new ceremony's pin, so until then the Verification line says the
    /// pairing is in progress, never the old safety code; once the new
    /// list is pinned (the binding's trust generation, the device the
    /// verification names), verified with the new code. A pin of another
    /// device is no verification of this pairing either.
    #[test]
    fn a_new_pairing_shows_no_old_verification_until_its_pin() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        write_trust(dir.path(), Some(ASTATION), None);
        pin_list_for(dir.path(), "account", "device");
        assert_eq!(
            report(dir.path()).verification.value,
            "verified (safety code MN3H-A74N-FJE4)"
        );
        let src = Sources::in_dir(dir.path());
        crate::pairing::unpair(&src).unwrap();
        crate::pairing::tests::bound_profile(dir.path(), ASTATION);
        let generation = crate::pairing::load(&src)
            .unwrap()
            .binding
            .unwrap()
            .host_trust_gen;
        assert!(generation > 1, "the next trust generation");
        // The old entry is still there, and no pin yet.
        assert!(matches!(
            verification(&src.paths.cred, ASTATION),
            Verification::Verified { .. }
        ));
        assert_eq!(
            report(dir.path()).verification.value,
            "not verified (pairing in progress; if it stopped: atem pair)"
        );
        // Another device's pin, or one of an earlier trust generation: the
        // same.
        pin_list_at(dir.path(), "account", "another-device", generation, false);
        assert_eq!(report(dir.path()).verification.value, IN_PROGRESS);
        pin_list_at(dir.path(), "account", "device", generation - 1, false);
        assert_eq!(report(dir.path()).verification.value, IN_PROGRESS);
        // The new ceremony's pin and its safety code.
        let path = crate::paths::CredPaths::in_dir(dir.path()).trust;
        let mut store: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        store["astations"][ASTATION]["safety_code"] = serde_json::json!("NEWC-ODE2-XYZW");
        crate::paths::write_test_file(&path, store.to_string());
        pin_list_at(dir.path(), "account", "device", generation, false);
        assert_eq!(
            report(dir.path()).verification.value,
            "verified (safety code NEWC-ODE2-XYZW)"
        );
        // A revocation still wins.
        write_trust(dir.path(), Some(ASTATION), Some(ASTATION));
        assert_eq!(
            report(dir.path()).verification.value,
            "revoked by astation-1"
        );
    }

    /// #292's review: device-list files whose `membership.json` doesn't
    /// read (damaged, or left without it) are no pairing in progress. The
    /// Verification line shows the verification as it stands, as `atem
    /// pair` takes it (already verified), and points to the
    /// `Device list:` line, which names the damage.
    #[test]
    fn a_damaged_device_list_keeps_the_verification_and_points_to_the_list() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        write_trust(dir.path(), Some(ASTATION), None);
        pin_list_for(dir.path(), "account", "device");
        let pairing = ProfilePaths::in_dir(dir.path()).pairing;
        let verified = format!("verified (safety code MN3H-A74N-FJE4); {LIST_UNREAD}");
        let src = Sources::in_dir(dir.path());
        assert_eq!(
            report(dir.path()).verification.value,
            "verified (safety code MN3H-A74N-FJE4)"
        );
        // #296's review, finding 9: this pairing's pin reads, but its list
        // doesn't verify (here against another genesis).
        let mut stored: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&pairing.membership).unwrap()).unwrap();
        stored["genesis_hash"] = serde_json::json!("00".repeat(32));
        crate::paths::write_test_file(&pairing.membership, stored.to_string());
        assert!(crate::session_protocol::membership::peek_pin(&pairing).is_some());
        let unverified = report(dir.path());
        assert_eq!(unverified.verification.value, verified);
        let list = unverified.device_list.expect("a Device list line").value;
        assert!(list.starts_with("failed ("), "{list}");
        assert!(matches!(pair_start(&src), Ok(PairStart::AlreadyPaired(_))));
        // A damaged list.
        crate::paths::write_test_file(&pairing.membership, b"{damaged");
        let damaged = report(dir.path());
        assert_eq!(damaged.verification.value, verified);
        let list = damaged.device_list.expect("a Device list line").value;
        assert!(list.starts_with("failed ("), "{list}");
        assert!(matches!(pair_start(&src), Ok(PairStart::AlreadyPaired(_))));
        // List files without the list: the same.
        std::fs::remove_file(&pairing.membership).unwrap();
        assert!(crate::session_protocol::membership::has_device_list_files(
            &pairing
        ));
        let leftovers = report(dir.path());
        assert_eq!(leftovers.verification.value, verified);
        let list = leftovers.device_list.expect("a Device list line").value;
        assert!(
            list.starts_with("failed (device-list files without the list)"),
            "{list}"
        );
        assert!(matches!(pair_start(&src), Ok(PairStart::AlreadyPaired(_))));
    }

    #[test]
    fn revoked_is_shown_with_the_revoking_astation() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        write_trust(dir.path(), Some(ASTATION), Some(ASTATION));
        assert_eq!(
            report(dir.path()).verification.value,
            "revoked by astation-1"
        );
    }

    #[test]
    fn a_pairing_in_progress_is_a_pairing_without_a_binding() {
        let dir = tempfile::tempdir().unwrap();
        crate::pairing::tests::set_session(dir.path(), "astation-0", "s", "t");
        let src = Sources::in_dir(dir.path());
        assert_eq!(
            pairing(&src),
            Some(Pairing {
                astation_id: "astation-0".into(),
                session_expired: false,
            })
        );
        // Not a pairing: `atem pair` proceeds and replaces it.
        let report = report(dir.path());
        assert_eq!(
            report.pairing.value,
            "not paired (unfinished pairing with astation-0; run `atem pair`)"
        );
        assert_eq!(report.verification.value, "—");
        assert_eq!(pair_start(&src).unwrap(), PairStart::Pair);
    }

    #[test]
    fn an_unreadable_pairing_is_shown_as_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let paths = ProfilePaths::in_dir(dir.path());
        crate::paths::write_test_file(&paths.pairing.record, b"another machine's");
        let pairing = report(dir.path()).pairing.value;
        assert!(pairing.starts_with("unknown ("), "{pairing}");
        assert!(
            profile_paired(&Sources::in_dir(dir.path())),
            "unpair removes it"
        );
    }

    #[test]
    fn gathering_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        write_trust(dir.path(), Some(ASTATION), None);
        let before = snapshot(dir.path());
        let text = text(&Sources::in_dir(dir.path()));
        assert_eq!(snapshot(dir.path()), before);
        assert!(text.contains("paired (astation-1, trust gen 1)"), "{text}");
        assert!(
            text.contains("\nMemory:         nothing stored yet; never synced\n"),
            "{text}"
        );
    }

    /// The local store's facts, further lines under the first; none for an
    /// unpaired profile.
    #[test]
    fn the_memory_lines_read_the_local_store() {
        use crate::memory::store::{PendingOp, Store};
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("knowledge.db")).unwrap();
        store
            .enqueue(&PendingOp::DeleteMemory { id: "mem_x".into() })
            .unwrap();
        // A fact of no relay `seq` and no queued add: a second line.
        store
            .upsert_memory(&crate::memory::model::Memory {
                id: "mem_a".into(),
                content: "A".into(),
                ..Default::default()
            })
            .unwrap();
        drop(store);
        let src = Sources::in_dir(dir.path());
        assert!(!text(&src).contains("Memory:"));
        write_paired(dir.path(), ASTATION);
        let before = snapshot(dir.path());
        let text = text(&src);
        assert_eq!(snapshot(dir.path()), before);
        assert!(
            text.contains("\nMemory:         1 valid, 0 outdated (kept as history); 0 skill(s); 1 change(s) waiting to sync; never synced\n                local only: 1 "),
            "{text}"
        );
    }

    #[test]
    fn the_pairing_line_shows_the_trust_generation() {
        let dir = tempfile::tempdir().unwrap();
        let src = Sources::in_dir(dir.path());
        // Paired, unpaired, paired again: generation 3.
        let before = crate::pairing::capture(&src).unwrap();
        crate::pairing::bind_new(&src, &before, ASTATION).unwrap();
        crate::pairing::unpair(&src).unwrap();
        let before = crate::pairing::capture(&src).unwrap();
        crate::pairing::bind_new(&src, &before, ASTATION).unwrap();
        assert_eq!(
            report(dir.path()).pairing.value,
            "paired (astation-1, trust gen 3)"
        );
        // An unpair interrupted after its commit: the old binding is gone.
        crate::pairing::tests::interrupted_unpair(dir.path());
        assert_eq!(
            report(dir.path()).pairing.value,
            "not paired (unfinished pairing with astation-1; run `atem pair`)"
        );
        assert_eq!(pair_start(&src).unwrap(), PairStart::Pair);
    }

    #[test]
    fn a_binding_below_the_legacy_generation_is_an_unfinished_pairing() {
        let dir = tempfile::tempdir().unwrap();
        let src = Sources::in_dir(dir.path());
        // Upgraded across the move to `pairing/`: the legacy file says 6, the
        // new files restarted and were paired again at 3.
        std::fs::write(
            &src.paths.legacy_pairing,
            br#"{"version":1,"host_trust_gen":6,"binding_id":"b","astation_id":"astation-1","created_at":1}"#,
        )
        .unwrap();
        crate::pairing::tests::write_bound(dir.path(), ASTATION, 3, "binding-3", ("s", "t"));
        let before = snapshot(dir.path());
        assert_eq!(
            report(dir.path()).pairing.value,
            "not paired (unfinished pairing with astation-1; run `atem pair`)"
        );
        assert_eq!(snapshot(dir.path()), before, "status writes nothing");
        assert_eq!(pair_start(&src).unwrap(), PairStart::Pair);
        let before = crate::pairing::capture(&src).unwrap();
        crate::pairing::bind_new(&src, &before, ASTATION).unwrap();
        assert_eq!(
            report(dir.path()).pairing.value,
            "paired (astation-1, trust gen 7)"
        );
    }

    /// `atem pair`'s one decision, by the profile's state: no pairing (or a
    /// record without a current binding) pairs; a pairing this Astation
    /// didn't verify, or verified with no device list, verifies; a verified
    /// one prints the status and the next step; a revoked one is refused.
    #[test]
    fn pair_start_follows_the_profiles_state() {
        let dir = tempfile::tempdir().unwrap();
        let src = Sources::in_dir(dir.path());
        assert_eq!(pair_start(&src).unwrap(), PairStart::Pair);
        // A record without a current binding is no pairing.
        crate::pairing::tests::set_session(dir.path(), "astation-0", "s", "t");
        let src = Sources::in_dir(dir.path());
        assert_eq!(pair_start(&src).unwrap(), PairStart::Pair);
        // Paired, not verified.
        write_paired(dir.path(), ASTATION);
        let src = Sources::in_dir(dir.path());
        let verify = PairStart::Verify {
            astation_id: ASTATION.into(),
        };
        assert_eq!(pair_start(&src).unwrap(), verify);
        // Verified, with no device list: verified again.
        write_trust(dir.path(), Some(ASTATION), None);
        assert_eq!(pair_start(&src).unwrap(), verify);
        // Verified with its device list pinned: nothing to do. Read only.
        pin_list_for(dir.path(), "account", "device");
        let before = snapshot(dir.path());
        assert_eq!(
            pair_start(&src).unwrap(),
            PairStart::AlreadyPaired(format!("{}{ALREADY_PAIRED}\n", text(&src)))
        );
        assert_eq!(
            ALREADY_PAIRED,
            "Already paired. Replace the pairing: atem unpair, then atem pair"
        );
        assert_eq!(snapshot(dir.path()), before);
        // Revoked: refused, with the way out.
        write_trust(dir.path(), Some(ASTATION), Some(ASTATION));
        assert_eq!(
            pair_start(&src).unwrap_err().to_string(),
            "This device was revoked by Astation astation-1. Run atem unpair, then atem pair, to set it up again."
        );
    }

    /// A device list pinned for this host (`membership.json`, the host
    /// channel key and the applied head), as a verification leaves it.
    pub(crate) fn pin_list(dir: &Path) {
        pin_list_for(dir, "acct-s", "host-s");
    }

    /// `pin_list` of `account` for the host `host_id` (`write_trust`'s pins
    /// name `account` and `device`).
    fn pin_list_for(dir: &Path, account: &str, host_id: &str) {
        pin_list_with(dir, account, host_id, false);
    }

    /// [`pin_list_for`]; with `removed`, a later `remove_host` of the host
    /// (Astation's "Deny and revoke") at the list's head.
    fn pin_list_with(dir: &Path, account: &str, host_id: &str, removed: bool) {
        pin_list_at(dir, account, host_id, 1, removed);
    }

    /// [`pin_list_with`], the host added and pinned in trust generation
    /// `host_trust_gen`.
    fn pin_list_at(dir: &Path, account: &str, host_id: &str, host_trust_gen: u64, removed: bool) {
        use crate::session_protocol::membership::r9log::{MAC, TestLog, secret};
        use crate::session_protocol::membership::{HostPin, MembershipHost};
        let mut log = TestLog::genesis(account, &secret("s astation"));
        log.add_host(host_id, host_trust_gen, &secret("s host"));
        if removed {
            log.append(
                MAC,
                atem_client::membership::entry::Action::RemoveHost {
                    host_id: host_id.into(),
                },
            );
        }
        let journal = crate::runtime::state_dir(dir).join("journal");
        crate::session_protocol::membership::store::private_dir(&journal).unwrap();
        let pin = HostPin {
            host_id: host_id.into(),
            host_trust_gen,
        };
        let pairing = ProfilePaths::in_dir(dir).pairing;
        MembershipHost::pin(&pairing, &journal, &pin, &log.log, &secret("s host")).unwrap();
    }

    #[test]
    fn a_verified_pairing_is_not_verified_again() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        write_trust(dir.path(), Some(ASTATION), None);
        pin_list(dir.path());
        assert!(matches!(
            pair_start(&Sources::in_dir(dir.path())).unwrap(),
            PairStart::AlreadyPaired(_)
        ));
    }

    /// Owner decision 2026-11-08 (#128): a pairing verified before device
    /// lists were pinned (no device-list file at all) verifies again (with
    /// fresh keys, as every verification), so the ceremony pins one.
    #[test]
    fn a_verification_with_no_device_list_verifies_again() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        write_trust(dir.path(), Some(ASTATION), None);
        let src = Sources::in_dir(dir.path());
        assert_eq!(
            pair_start(&src).unwrap(),
            PairStart::Verify {
                astation_id: ASTATION.into(),
            }
        );
        // Read only: nothing is written to decide.
        let before = snapshot(dir.path());
        pair_start(&src).unwrap();
        assert_eq!(snapshot(dir.path()), before);
    }

    /// A host that froze on a device list before (`frozen_genesis`, or its
    /// mirror in the journal's directory, which `atem unpair` keeps) can't
    /// pin this account's list again: the rerun is refused offline with
    /// the frozen-list guidance (never after Touch ID), and `atem status`
    /// gives no hint.
    #[test]
    fn a_frozen_genesis_refuses_the_rerun_offline_and_gives_no_hint() {
        for mirror in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            write_paired(dir.path(), ASTATION);
            write_trust(dir.path(), Some(ASTATION), None);
            let pairing = ProfilePaths::in_dir(dir.path()).pairing;
            let frozen = if mirror {
                crate::session_protocol::membership::frozen_genesis_mirror(&pairing)
            } else {
                pairing.frozen_genesis.clone()
            };
            std::fs::create_dir_all(frozen.parent().unwrap()).unwrap();
            std::fs::write(&frozen, format!(r#"{{"genesis":["{}"]}}"#, "ab".repeat(32))).unwrap();
            let src = Sources::in_dir(dir.path());
            let error = pair_start(&src).unwrap_err();
            assert_eq!(error.to_string(), FROZEN_RERUN, "mirror {mirror}");
            assert!(
                FROZEN_RERUN.contains("pair from a new device list")
                    && FROZEN_RERUN.contains(
                        "remove pairing/frozen_genesis and runtime/journal/frozen_genesis"
                    ),
                "{FROZEN_RERUN}"
            );
            let shown = gather_with(&src, Some(&StubAgent::new(true)));
            assert!(
                !shown.notes.iter().any(|n| n.contains("atem pair")),
                "mirror {mirror}: {:?}",
                shown.notes
            );
            // A first verification isn't refused for it (its ceremony
            // checks the account's genesis against the list).
            write_trust(dir.path(), Some("astation-9"), None);
            assert!(matches!(
                pair_start(&src).unwrap(),
                PairStart::Verify { .. }
            ));
        }
    }

    /// A device list that exists in any state is never verified over: a
    /// frozen, held or damaged list, or list files without the list (one in
    /// the journal's directory too), stay already verified.
    #[test]
    fn a_device_list_in_any_state_is_not_verified_over() {
        // Each case's profile change.
        type Make = fn(&Path);
        let cases: [(&str, Make); 5] = [
            ("frozen", |dir| {
                pin_list(dir);
                std::fs::write(ProfilePaths::in_dir(dir).pairing.freeze, b"{}").unwrap();
            }),
            ("held", |dir| {
                pin_list(dir);
                std::fs::write(ProfilePaths::in_dir(dir).pairing.fault, b"{}").unwrap();
            }),
            ("unreadable", |dir| {
                crate::paths::write_test_file(
                    &ProfilePaths::in_dir(dir).pairing.membership,
                    b"{not json",
                );
            }),
            ("a key without its list", |dir| {
                crate::paths::write_test_file(
                    &ProfilePaths::in_dir(dir).pairing.host_channel_key,
                    b"{}",
                );
            }),
            ("a fault mirror without its list", |dir| {
                let journal = crate::runtime::state_dir(dir).join("journal");
                std::fs::create_dir_all(&journal).unwrap();
                std::fs::write(journal.join("membership_fault"), b"{}").unwrap();
            }),
        ];
        for (case, make) in cases {
            let dir = tempfile::tempdir().unwrap();
            write_paired(dir.path(), ASTATION);
            write_trust(dir.path(), Some(ASTATION), None);
            make(dir.path());
            let src = Sources::in_dir(dir.path());
            assert!(
                crate::session_protocol::membership::passive_status(&src.paths.pairing).is_some(),
                "{case}: a device list as `atem status` reads it"
            );
            assert!(
                matches!(pair_start(&src).unwrap(), PairStart::AlreadyPaired(_)),
                "{case}"
            );
            assert!(
                !report(dir.path())
                    .notes
                    .iter()
                    .any(|n| n.contains("to pin a device list")),
                "{case}"
            );
        }
    }

    #[test]
    fn a_revoked_device_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        // Revoked wins over its pin, device list or none.
        write_trust(dir.path(), Some(ASTATION), Some(ASTATION));
        let error = pair_start(&Sources::in_dir(dir.path())).unwrap_err();
        assert_eq!(
            error.to_string(),
            "This device was revoked by Astation astation-1. Run atem unpair, then atem pair, to set it up again."
        );
    }

    #[test]
    fn a_device_the_paired_astation_did_not_verify_is_verified() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        // Verified with another Astation only: a first verification (no
        // note), with or without a device list.
        write_trust(dir.path(), Some("astation-9"), None);
        let first = PairStart::Verify {
            astation_id: ASTATION.into(),
        };
        assert_eq!(pair_start(&Sources::in_dir(dir.path())).unwrap(), first);
        pin_list(dir.path());
        assert_eq!(pair_start(&Sources::in_dir(dir.path())).unwrap(), first);
    }

    #[test]
    fn an_expired_session_is_shown_and_advises_unpair_then_pair() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        crate::pairing::tests::edit(dir.path(), |record| {
            record.session.as_mut().unwrap().last_activity = 0;
        });
        let src = Sources::in_dir(dir.path());
        assert_eq!(
            report(dir.path()).pairing.value,
            "paired (astation-1, trust gen 1, session expired)"
        );
        assert!(profile_paired(&src));
        assert_eq!(
            pairing_advice(true, "run `atem pair`"),
            "The saved Astation session expired or was refused. Run `atem unpair`, then `atem pair`."
        );
        assert_eq!(pairing_advice(false, "run `atem pair`"), "run `atem pair`");
        assert_eq!(
            crate::auth::pairing_gate_message_for("Vault", profile_paired(&src)),
            format!("Vault can't use your Astation pairing. {SESSION_GONE}")
        );
        assert_eq!(
            crate::auth::pairing_gate_message_for("Vault", false),
            crate::auth::pairing_gate_message("Vault")
        );
        assert!(!profile_paired(&Sources::in_dir(
            tempfile::tempdir().unwrap().path()
        )));
    }

    #[test]
    fn a_revocation_by_another_astation_is_not_this_pairings() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        write_trust(dir.path(), Some(ASTATION), Some("astation-9"));
        pin_list_for(dir.path(), "account", "device");
        let src = Sources::in_dir(dir.path());
        assert_eq!(
            report(dir.path()).verification.value,
            "verified (safety code MN3H-A74N-FJE4)"
        );
        assert!(matches!(
            pair_start(&src).unwrap(),
            PairStart::AlreadyPaired(_)
        ));
    }

    #[test]
    fn broken_key_files_are_shown_with_the_reset_steps() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        // Verified with a home Astation, but no key files at all.
        write_trust(dir.path(), Some(ASTATION), None);
        let report = report(dir.path());
        assert_eq!(report.credentials.value, "broken (no sealed keys on disk)");
        let text = render(&report);
        assert!(
            text.ends_with(&format!(
                "Local agents:   no runtime running\nMemory:         nothing stored yet; never synced\n{}{}\n",
                no_folders(),
                crate::memory::cred_agent::RESET
            )),
            "{text}"
        );
    }

    /// A host paired before unlock custody (the custody plan's row 13:
    /// keys on disk and a verified Astation's pins, no custody state) is
    /// told to pair again on its `Custody:` line, with no runtime running,
    /// a device list pinned or not, whatever the agent says; a pairing
    /// since the cutover (its custody state started at the pin) is custody
    /// pending until its first rotation; nothing for a device that isn't
    /// verified, or a profile that isn't paired.
    #[test]
    fn a_host_paired_before_custody_is_told_to_pair_again() {
        let before = crate::memory::custody::BEFORE_CUSTODY_LINE;
        assert_eq!(
            before,
            "not set up on this host (paired before custody): let running work finish, then `atem unpair`, then `atem pair`"
        );
        assert_eq!(
            crate::memory::custody::BEFORE_CUSTODY_TEXT,
            format!("custody: {before}")
        );
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        write_trust(dir.path(), Some(ASTATION), None);
        forget_custody(dir.path());
        write_device_keys(dir.path());
        write_unlock_auth_key(dir.path());
        let src = Sources::in_dir(dir.path());
        for report in [
            report(dir.path()),
            gather_with(&src, Some(&StubAgent::new(false))),
            gather_with(&src, Some(&StubAgent::new(true))),
        ] {
            assert_eq!(report.custody, Some(Line::new(before)));
            let text = render(&report);
            assert!(
                text.contains(&format!("\nCustody:        {before}\n")),
                "{text}"
            );
            assert!(
                !report
                    .notes
                    .iter()
                    .any(|n| n.contains("to pin a device list")),
                "{:?}",
                report.notes
            );
        }
        pin_list_for(dir.path(), "account", "device");
        assert_eq!(report(dir.path()).custody, Some(Line::new(before)));
        // Only the advice to pair again (review M7): no "atem cred lock,
        // then atem cred unlock" for another build's agent, which would end
        // at the same refusal, and no reset note for broken key files.
        let older = StubAgent {
            build: "other".into(),
            ..StubAgent::new(true)
        };
        let report_older = gather_with(&src, Some(&older));
        assert_eq!(report_older.custody, Some(Line::new(before)));
        assert!(
            !report_older.credentials.value.contains("atem cred"),
            "{}",
            report_older.credentials.value
        );
        assert!(
            !report_older.notes.iter().any(|n| n.contains("atem cred")),
            "{:?}",
            report_older.notes
        );
        let cred = crate::paths::CredPaths::in_dir(dir.path());
        std::fs::remove_file(&cred.device_keys).unwrap();
        crate::paths::write_test_file(&cred.device_keys_sealed, b"{");
        let broken = report(dir.path());
        assert!(
            broken.credentials.value.starts_with("broken ("),
            "{}",
            broken.credentials.value
        );
        assert!(
            !broken
                .notes
                .iter()
                .any(|n| n == crate::memory::cred_agent::RESET),
            "{:?}",
            broken.notes
        );
        std::fs::remove_file(&cred.device_keys_sealed).unwrap();
        write_device_keys(dir.path());
        // Since the cutover a pairing starts its custody state: custody
        // pending until its first rotation (the plain keys on disk).
        crate::memory::fake_astation::start_custody(&crate::paths::CredPaths::in_dir(dir.path()));
        assert_eq!(
            report(dir.path()).custody,
            Some(Line::new(crate::runtime::custody::driver::PENDING))
        );

        // Not verified, or not paired: no Custody line.
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        write_trust(dir.path(), None, None);
        write_device_keys(dir.path());
        assert_eq!(report(dir.path()).custody, None);
        let dir = tempfile::tempdir().unwrap();
        write_trust(dir.path(), Some(ASTATION), None);
        write_device_keys(dir.path());
        assert_eq!(report(dir.path()).custody, None);
    }

    /// `unlock_auth_key` on disk, as a verification leaves it.
    fn write_unlock_auth_key(dir: &Path) {
        let paths = crate::paths::CredPaths::in_dir(dir);
        crate::memory::device_keys::DeviceKeys::generate()
            .unlock_auth_key()
            .save_to(&paths.unlock_auth_key)
            .unwrap();
    }

    #[test]
    fn the_running_agent_adds_what_to_do() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        write_trust(dir.path(), Some(ASTATION), None);
        write_device_keys(dir.path());
        pin_list(dir.path());
        let src = Sources::in_dir(dir.path());
        let older = StubAgent {
            build: "other".into(),
            ..StubAgent::new(false)
        };
        assert_eq!(
            gather_with(&src, Some(&older)).credentials.value,
            "locked (started by another atem build; run atem cred lock, then atem cred unlock)"
        );
        // Another build's custody isn't known (review R1: its status is
        // read for its build only): no "not yet held" for it.
        let older_unlocked = StubAgent {
            build: "other".into(),
            custodian_held: false,
            ..StubAgent::new(true)
        };
        assert_eq!(
            gather_with(&src, Some(&older_unlocked)).credentials.value,
            "unlocked (started by another atem build; run atem cred lock, then atem cred unlock)"
        );
        let waiting = StubAgent {
            custodian_held: false,
            ..StubAgent::new(true)
        };
        assert_eq!(
            gather_with(&src, Some(&waiting)).credentials.value,
            "unlocked (storage key not yet held by custodians)"
        );
        // Unlocked keys need no reset note.
        assert!(
            gather_with(&src, Some(&StubAgent::new(true)))
                .notes
                .is_empty()
        );
    }

    /// Every file under `dir` with its contents (to prove nothing changed).
    pub(crate) fn snapshot(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut files = Vec::new();
        let mut pending = vec![dir.to_path_buf()];
        while let Some(next) = pending.pop() {
            for entry in std::fs::read_dir(&next).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    let contents = std::fs::read(&path).unwrap();
                    files.push((path, contents));
                }
            }
        }
        files.sort();
        files
    }

    // ── The runtime's lines ──

    use crate::runtime::client::{Locator, Welcome, look};
    use crate::runtime::protocol::{RuntimeMsg, RuntimeStatus, SessionSummary, Transport};

    fn welcome(build: &str) -> Welcome {
        Welcome {
            protocol: crate::runtime::protocol::PROTOCOL,
            build: build.into(),
            pid: 42,
            astation: true,
            host_error: None,
            worker_protocol: Some(1),
            device_list: None,
        }
    }

    fn running(status: RuntimeStatus) -> Look {
        Look::Running {
            welcome: welcome(crate::memory::cred_agent::build_id()),
            status: Some(status),
            caller: None,
        }
    }

    fn session(provider: &str, state: &str, status: &str) -> SessionSummary {
        SessionSummary {
            id: "ses-aaaaaaaaaaaa".into(),
            provider: provider.into(),
            cwd: "/w".into(),
            created_at_ms: 1,
            state: state.into(),
            status: status.into(),
            attached: false,
            remote_controlled: false,
            exited: None,
            rows: 24,
            cols: 80,
            generation: "g".into(),
            worker_build: None,
        }
    }

    /// The three lines' values for `look`.
    fn lines(look: &Look) -> [String; 3] {
        let (a, r, l) = runtime_lines(look);
        [a.value, r.value, l.value]
    }

    fn connected(transport: Transport) -> RuntimeStatus {
        RuntimeStatus {
            astation: true,
            transport: Some(transport),
            relay: (transport == Transport::Relay)
                .then(|| "station.agora.build as Genie-dc1649f-956631ec".into()),
            ..Default::default()
        }
    }

    const NO_PIN: &str = "not authorized (no device list pinned; Atem serves remote sessions only over r9: run atem pair)";
    const PINNED: &str = "r9 only (each client's channel is authorized by the device list)";
    const LIST_FAILED: &str = "not authorized (the device list failed to open; see Device list)";

    #[test]
    fn an_unpinned_host_says_r9_only_and_how_to_pin() {
        let status = RuntimeStatus {
            sessions: vec![
                session("claude", "running", "ready"),
                session("codex", "running", "working"),
                session("codex", "exited", "unknown"),
            ],
            ..connected(Transport::Relay)
        };
        assert_eq!(
            lines(&running(status)),
            [
                NO_PIN,
                "connected via relay (station.agora.build as Genie-dc1649f-956631ec)",
                "2 running (claude ready, codex working); 1 exited",
            ]
        );
        assert_eq!(lines(&running(connected(Transport::Local)))[0], NO_PIN);
    }

    #[test]
    fn a_pinned_host_says_its_clients_are_authorized_by_the_list() {
        let status = RuntimeStatus {
            list_pinned: true,
            ..connected(Transport::Local)
        };
        let [authorization, relay, agents] = lines(&running(status));
        assert_eq!(authorization, PINNED);
        assert_eq!(relay, "connected locally");
        assert_eq!(agents, "none running");
    }

    /// A reply from an older runtime has no `list_pinned`: its `device_list`
    /// decides, as `HostBridge::list_pinned` would.
    #[test]
    fn an_older_runtimes_reply_still_shows_a_pinned_list_as_r9_only() {
        use crate::runtime::protocol::DeviceListStatus;
        let with = |state: &str| RuntimeStatus {
            device_list: Some(DeviceListStatus {
                state: state.into(),
                ..Default::default()
            }),
            ..connected(Transport::Local)
        };
        assert_eq!(lines(&running(with("open")))[0], PINNED);
        // A list whose own state stops remote access is pinned too: never
        // `NO_PIN`, its state named (#296's review, finding 7).
        for state in ["held", "frozen", "paused"] {
            assert_eq!(
                lines(&running(with(state)))[0],
                format!("not authorized (the device list is {state}; see Device list)"),
            );
        }
        assert_eq!(lines(&running(with("failed")))[0], LIST_FAILED);
        assert_eq!(lines(&running(connected(Transport::Local)))[0], NO_PIN);
    }

    /// A device list that failed to open is no missing pin: the runtime
    /// refuses an r8 `hello` naming a device list, and `atem pair`
    /// doesn't verify over one, so the line points to `Device list:`
    /// instead (this build's reply: not pinned, the list `failed`). The
    /// earlier lines keep their precedence over it.
    #[test]
    fn a_list_that_failed_to_open_points_to_the_device_list_line() {
        use crate::runtime::protocol::DeviceListStatus;
        let failed = |status: RuntimeStatus| RuntimeStatus {
            list_pinned: false,
            device_list: Some(DeviceListStatus {
                state: "failed".into(),
                text: "failed (unreadable); remote access is off".into(),
                ..Default::default()
            }),
            ..status
        };
        for transport in [Transport::Local, Transport::Relay] {
            assert_eq!(
                lines(&running(failed(connected(transport))))[0],
                LIST_FAILED
            );
        }
        let offline = failed(RuntimeStatus::default());
        assert_eq!(
            lines(&running(offline))[0],
            "not authorized (Astation not connected)"
        );
        let halted = failed(RuntimeStatus {
            journal_halted: true,
            ..connected(Transport::Local)
        });
        assert_eq!(
            lines(&running(halted))[0],
            "paused (journal halted; run atem runtime restart)"
        );
    }

    /// The earlier lines keep their precedence over the pin text.
    #[test]
    fn the_earlier_authorization_lines_keep_their_precedence() {
        let pinned = |status: RuntimeStatus| RuntimeStatus {
            list_pinned: true,
            ..status
        };
        let halted = pinned(RuntimeStatus {
            journal_halted: true,
            ..connected(Transport::Local)
        });
        assert_eq!(
            lines(&running(halted))[0],
            "paused (journal halted; run atem runtime restart)"
        );
        let down = pinned(RuntimeStatus::default());
        assert_eq!(
            lines(&running(down))[0],
            "not authorized (Astation not connected)"
        );
        let reauth = pinned(RuntimeStatus {
            reauthenticating: true,
            ..connected(Transport::Local)
        });
        assert_eq!(
            lines(&running(reauth))[0],
            "not authorized (Astation is authenticating the link again)"
        );
    }

    /// Astation's note (#120 7908054663 item 2): while the relay keeps
    /// refusing this host's route `unknown_host`, the Relay line says the
    /// Station doesn't hold this host and how to pair again.
    #[test]
    fn a_host_the_station_doesnt_know_says_so_on_its_relay_line() {
        let refused = RuntimeStatus {
            list_pinned: true,
            retrying: true,
            unknown_host: true,
            ..Default::default()
        };
        assert_eq!(
            lines(&running(refused.clone()))[1],
            "not connected (the Station says this host isn't on the device list, perhaps removed; re-pair: atem unpair, then atem pair; retrying)"
        );
        // The host's own list knows it was removed: that alone.
        let removed = RuntimeStatus {
            device_list: Some(crate::runtime::protocol::DeviceListStatus {
                state: "removed".into(),
                ..Default::default()
            }),
            ..refused
        };
        assert_eq!(
            lines(&running(removed))[1],
            "not connected (Astation only; no r9 route: removed from the device list; retrying)"
        );
    }

    /// Astation's 6a (the cutover's follow-up): a host its device list
    /// removed (`removed`: a committed `remove_host` of it) is never
    /// authorized, whatever the link (a halted journal keeps its
    /// precedence), and the Relay line keeps its connection and adds that
    /// the link is Astation's only, never an r9 route.
    #[test]
    fn a_removed_host_is_not_authorized_and_its_relay_is_astations_only() {
        use crate::runtime::protocol::DeviceListStatus;
        const REMOVED: &str = "not authorized (this host was removed from the device list)";
        let removed = |status: RuntimeStatus| RuntimeStatus {
            list_pinned: true,
            device_list: Some(DeviceListStatus {
                state: "removed".into(),
                ..Default::default()
            }),
            ..status
        };
        assert_eq!(
            lines(&running(removed(connected(Transport::Relay))))[..2],
            [
                REMOVED,
                "connected via relay (station.agora.build as Genie-dc1649f-956631ec; Astation only; no r9 route: removed from the device list)"
            ]
        );
        let retrying = removed(RuntimeStatus {
            retrying: true,
            ..Default::default()
        });
        assert_eq!(
            lines(&running(retrying))[..2],
            [
                REMOVED,
                "not connected (Astation only; no r9 route: removed from the device list; retrying)"
            ]
        );
        let reauth = removed(RuntimeStatus {
            reauthenticating: true,
            ..connected(Transport::Relay)
        });
        assert_eq!(lines(&running(reauth))[0], REMOVED);
        let halted = removed(RuntimeStatus {
            journal_halted: true,
            ..connected(Transport::Relay)
        });
        assert_eq!(
            lines(&running(halted))[0],
            "paused (journal halted; run atem runtime restart)"
        );
    }

    /// Astation's 6a with no runtime running: the files say the host was
    /// removed (`Device list:`, with the entry and how to re-pair), and the
    /// `Custody:` line says custody stopped and to pair again, not the last
    /// "sealed for N custodians".
    #[test]
    fn a_removed_host_says_so_from_the_files() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        write_trust(dir.path(), Some(ASTATION), None);
        write_device_keys(dir.path());
        pin_list_with(dir.path(), "account", "device", true);
        crate::memory::fake_astation::start_custody(&crate::paths::CredPaths::in_dir(dir.path()));
        let report = report(dir.path());
        let list = report.device_list.expect("a Device list line").value;
        assert!(
            list.starts_with(
                "this host was removed from the device list (remove_host at seq 3); remote access is off; re-pair: atem unpair, then atem pair (from disk; no runtime running)"
            ),
            "{list}"
        );
        assert_eq!(
            report.custody,
            Some(Line::new(
                "this host was removed from the device list: custody stopped; pair again (atem unpair, then atem pair)"
            ))
        );
        // #292's review: frozen as well, the list's state comes first, on
        // both lines (the custody line no longer claims the removal).
        let pairing = ProfilePaths::in_dir(dir.path()).pairing;
        crate::paths::write_test_file(&pairing.freeze, b"{damaged");
        let frozen = self::report(dir.path());
        let list = frozen.device_list.expect("a Device list line").value;
        assert!(list.starts_with("frozen ("), "{list}");
        assert_ne!(
            frozen.custody.map(|line| line.value).as_deref(),
            Some(crate::session_protocol::membership::HOST_REMOVED_CUSTODY)
        );
    }

    /// #292's review: a link the relay routed (no Astation) before this
    /// host was removed from its list: the relay holds it, nothing is
    /// served on it; never "Astation only" beside "no Astation".
    #[test]
    fn a_routed_link_of_a_removed_host_says_nothing_is_served() {
        use crate::runtime::protocol::DeviceListStatus;
        let routed = RuntimeStatus {
            astation: false,
            routed: true,
            list_pinned: true,
            device_list: Some(DeviceListStatus {
                state: "removed".into(),
                ..Default::default()
            }),
            ..connected(Transport::Relay)
        };
        let [authorization, relay, _] = lines(&running(routed));
        assert_eq!(
            authorization,
            "not authorized (this host was removed from the device list)"
        );
        assert_eq!(
            relay,
            "routed via relay (station.agora.build as Genie-dc1649f-956631ec; no Astation; nothing served: removed from the device list)"
        );
        assert!(!relay.contains("Astation only"), "{relay}");
    }

    /// #296's review, finding 7: a link the relay routed (no Astation)
    /// before the list froze, was held, or paused on a write fault (with a
    /// removal or not: the list's own state comes first): nothing is served
    /// on it, as on a removed host's, never "r9 routed". The same
    /// Authorization on Astation's link.
    #[test]
    fn a_routed_link_of_a_stopped_list_says_nothing_is_served() {
        use crate::runtime::protocol::DeviceListStatus;
        for state in ["frozen", "held", "paused"] {
            let routed = RuntimeStatus {
                astation: false,
                routed: true,
                list_pinned: true,
                device_list: Some(DeviceListStatus {
                    state: state.into(),
                    ..Default::default()
                }),
                ..connected(Transport::Relay)
            };
            let not_authorized =
                format!("not authorized (the device list is {state}; see Device list)");
            let [authorization, relay, _] = lines(&running(routed.clone()));
            assert_eq!(authorization, not_authorized);
            assert_eq!(
                relay,
                format!(
                    "routed via relay (station.agora.build as Genie-dc1649f-956631ec; no Astation; nothing served: the device list is {state})"
                )
            );
            let astation = RuntimeStatus {
                astation: true,
                routed: false,
                ..routed
            };
            let [authorization, relay, _] = lines(&running(astation));
            assert_eq!(authorization, not_authorized);
            assert_eq!(
                relay,
                "connected via relay (station.agora.build as Genie-dc1649f-956631ec)"
            );
        }
    }

    /// §R9.7b: a relay link routed for r9 only, no Astation.
    #[test]
    fn a_routed_link_says_so() {
        let routed = RuntimeStatus {
            astation: false,
            routed: true,
            ..connected(Transport::Relay)
        };
        assert_eq!(
            lines(&running(routed))[..2],
            [
                "r9 routed (no Astation)",
                "routed via relay (station.agora.build as Genie-dc1649f-956631ec; no Astation)"
            ]
        );
    }

    /// The delegated host-work design III.5 (Atem's proposal, #120 7207832274,
    /// agreed with Astation, #120 7212501350 and 7213560895): the Station's
    /// suspension of this host's service on the Relay line, its text as the
    /// Station sent it; Authorization keeps its rules.
    #[test]
    fn a_suspended_service_is_shown_on_the_relay_line() {
        const TEXT: &str = "service suspended: account disabled at Agora.Build";
        let retrying = RuntimeStatus {
            retrying: true,
            suspended: Some(TEXT.into()),
            ..Default::default()
        };
        assert_eq!(
            lines(&running(retrying))[..2],
            [
                "not authorized (Astation not connected)",
                "not connected (service suspended: account disabled at Agora.Build; retrying)"
            ]
        );
        let idle = RuntimeStatus {
            suspended: Some(TEXT.into()),
            ..Default::default()
        };
        assert_eq!(
            lines(&running(idle))[1],
            "not connected (service suspended: account disabled at Agora.Build)"
        );
        // Astation's local link, which the suspension keeps.
        let local = RuntimeStatus {
            suspended: Some(TEXT.into()),
            ..connected(Transport::Local)
        };
        assert_eq!(
            lines(&running(local))[1],
            "connected locally (service suspended: account disabled at Agora.Build)"
        );
        // A relay or routed link the Station hasn't closed yet.
        let relay = RuntimeStatus {
            suspended: Some(TEXT.into()),
            ..connected(Transport::Relay)
        };
        assert_eq!(
            lines(&running(relay))[1],
            "connected via relay (station.agora.build as Genie-dc1649f-956631ec; service suspended: account disabled at Agora.Build)"
        );
        let routed = RuntimeStatus {
            astation: false,
            routed: true,
            suspended: Some(TEXT.into()),
            ..connected(Transport::Relay)
        };
        assert_eq!(
            lines(&running(routed))[1],
            "routed via relay (station.agora.build as Genie-dc1649f-956631ec; no Astation; service suspended: account disabled at Agora.Build)"
        );
    }

    #[test]
    fn a_disconnected_link_and_a_halted_journal() {
        let retrying = RuntimeStatus {
            retrying: true,
            ..Default::default()
        };
        assert_eq!(
            lines(&running(retrying))[..2],
            [
                "not authorized (Astation not connected)",
                "not connected (retrying)"
            ]
        );
        assert_eq!(
            lines(&running(RuntimeStatus::default()))[1],
            "not connected"
        );
        let halted = RuntimeStatus {
            journal_halted: true,
            ..connected(Transport::Local)
        };
        assert_eq!(
            lines(&running(halted))[0],
            "paused (journal halted; run atem runtime restart)"
        );
        let disabled = RuntimeStatus {
            host_error: Some("remote sessions disabled: x".into()),
            ..connected(Transport::Local)
        };
        assert_eq!(
            lines(&running(disabled))[0],
            "unavailable (remote sessions disabled: x)"
        );
    }

    #[test]
    fn without_a_runtime_every_line_says_so() {
        assert_eq!(lines(&Look::NotRunning), [NO_RUNTIME; 3].map(String::from));
        let old = Look::Running {
            welcome: welcome("0.7.1+1"),
            status: None,
            caller: None,
        };
        assert!(
            lines(&old)[0].contains("run atem runtime restart"),
            "{:?}",
            lines(&old)
        );
        assert!(lines(&Look::Unreachable("x".into()))[1].contains("didn't answer: x"));
    }

    /// A fake runtime on `socket`: answers one client's `hello` with a
    /// welcome of `build`, then its `status` with `status` (`None`: an
    /// unknown-op error, as a runtime from before `status`).
    fn fake_runtime(socket: &Path, build: &str, status: Option<RuntimeStatus>) {
        use crate::runtime::protocol::{ClientMsg, decode_client, encode_runtime};
        use std::io::{BufRead, BufReader, Write};
        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        let build = build.to_string();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                let reply = match decode_client(&line) {
                    Ok(ClientMsg::Hello { passive, .. }) => {
                        assert!(passive, "status is a passive client");
                        RuntimeMsg::Welcome {
                            protocol: crate::runtime::protocol::PROTOCOL,
                            build: build.clone(),
                            pid: 42,
                            astation: true,
                            host_error: None,
                            worker_protocol: Some(1),
                            device_list: None,
                        }
                    }
                    Ok(ClientMsg::Status) => match status.clone() {
                        Some(status) => RuntimeMsg::Status { status },
                        None => RuntimeMsg::error("unknown variant `status`", None),
                    },
                    other => panic!("status sent {other:?}"),
                };
                writer.write_all(encode_runtime(&reply).as_bytes()).unwrap();
                line.clear();
            }
        });
    }

    #[test]
    fn status_asks_a_running_runtime_passively() {
        let dir = tempfile::tempdir().unwrap();
        let locator = Locator::in_dir(dir.path());
        let status = RuntimeStatus {
            sessions: vec![session("claude", "running", "ready")],
            ..connected(Transport::Local)
        };
        fake_runtime(
            &locator.socket,
            crate::memory::cred_agent::build_id(),
            Some(status),
        );
        let mut src = Sources::in_dir(dir.path());
        src.runtime = Some(locator);
        let report = gather(&src);
        assert_eq!(report.authorization.value, NO_PIN);
        assert_eq!(report.relay.value, "connected locally");
        assert_eq!(report.local_agents.value, "1 running (claude ready)");
    }

    #[test]
    fn a_runtime_from_before_status_is_named_with_its_fix() {
        let dir = tempfile::tempdir().unwrap();
        let locator = Locator::in_dir(dir.path());
        fake_runtime(&locator.socket, "0.7.1+1", None);
        let found = look(&locator, crate::runtime::client::LOOK_TIMEOUT);
        assert!(
            matches!(&found, Look::Running { welcome, status: None, .. } if welcome.build == "0.7.1+1"),
            "{found:?}"
        );
        assert!(lines(&found)[0].contains("Atem's runtime is build 0.7.1+1"));
    }

    #[test]
    fn status_starts_nothing_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let locator = Locator::in_dir(dir.path());
        let mut src = Sources::in_dir(dir.path());
        src.runtime = Some(locator.clone());
        let started = std::time::Instant::now();
        let report = gather(&src);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(report.authorization.value, NO_RUNTIME);
        assert!(!locator.socket.exists(), "no runtime was started");
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "nothing written"
        );
        // A socket that accepts but never answers costs at most the timeout.
        let _silent = std::os::unix::net::UnixListener::bind(&locator.socket).unwrap();
        let started = std::time::Instant::now();
        let report = gather(&src);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert!(
            report
                .authorization
                .value
                .starts_with("unknown (the runtime didn't answer")
        );
    }

    #[test]
    fn another_build_of_runtime_and_agent_points_to_the_runtime_restart() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION);
        write_trust(dir.path(), Some(ASTATION), None);
        write_device_keys(dir.path());
        let src = Sources::in_dir(dir.path());
        let older = StubAgent {
            build: "other".into(),
            ..StubAgent::new(true)
        };
        let agent = older.status().map_err(|e| e.to_string());
        let runtime = Look::Running {
            welcome: welcome("other"),
            status: Some(RuntimeStatus::default()),
            caller: None,
        };
        assert_eq!(
            gather_full(&src, Some(&agent), &runtime).credentials.value,
            "unlocked (started by another atem build, and Atem's runtime is another build too; run atem runtime restart, then atem cred lock and atem cred unlock)"
        );
        // Only the agent differs: the lock/unlock advice.
        assert_eq!(
            gather_full(&src, Some(&agent), &running(RuntimeStatus::default()))
                .credentials
                .value,
            "unlocked (started by another atem build; run atem cred lock, then atem cred unlock)"
        );
    }

    /// `Folders:` shows the folders in use, or that there is none; each
    /// problem of `runtime.toml` is a `runtime.toml:` line, at most 8 and
    /// then a count. What the running runtime says it uses is shown; with
    /// none (or one that doesn't say), this command's own reading.
    #[test]
    fn the_folders_and_runtime_toml_lines_show_the_file_as_it_is_used() {
        use crate::runtime::protocol::HostConfigStatus;
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        // No file: no folder, no problem.
        let none = report(&base);
        assert_eq!(none.folders.value, NO_FOLDERS);
        assert!(none.config_problems.is_empty());
        let text = render(&none);
        assert!(
            text.contains("\nFolders:        none (nothing can be launched from outside: "),
            "{text}"
        );
        assert!(!text.contains("runtime.toml:"), "{text}");
        let file = base.join(crate::runtime::host_work::CONFIG_FILE);
        let write = |text: &str| {
            std::fs::write(&file, text).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        let (work, other, missing) = (base.join("work"), base.join("other"), base.join("gone"));
        std::fs::create_dir(&work).unwrap();
        std::fs::create_dir(&other).unwrap();
        write(&format!(
            "folders = [{work:?}, {other:?}, {missing:?}]\nenabled = true\n"
        ));
        let got = report(&base);
        assert_eq!(
            got.folders.value,
            format!("{}, {}", work.display(), other.display())
        );
        let mut rendered = got.clone();
        rendered.notes.clear();
        let text = render(&rendered);
        assert!(
            text.contains(&format!(
                "\nFolders:        {}, {}\n",
                work.display(),
                other.display()
            )),
            "{text}"
        );
        assert!(
            text.contains("\nruntime.toml:   `enabled` skipped: unknown key\n"),
            "{text}"
        );
        assert!(
            text.contains(&format!("\nruntime.toml:   folders: {missing:?} skipped: ")),
            "{text}"
        );
        assert_eq!(got.config_problems.len(), 2);
        assert!(text.ends_with('\n') && text.lines().last().unwrap().starts_with("runtime.toml:"));
        // At most 8 lines, then a count of the rest.
        let keys = |n: usize| {
            (0..n)
                .map(|i| format!("key{i:02} = 1\n"))
                .collect::<String>()
        };
        write(&keys(8));
        let got = report(&base);
        assert_eq!(got.config_problems.len(), 8);
        assert_eq!(got.folders.value, NO_FOLDERS);
        write(&keys(9));
        let got = report(&base);
        assert_eq!(got.config_problems.len(), 9);
        assert_eq!(got.config_problems[8].value, "1 more problem");
        write(&keys(11));
        let got = report(&base);
        assert_eq!(got.config_problems.len(), 9);
        assert_eq!(got.config_problems[7].value, "`key07` skipped: unknown key");
        assert_eq!(got.config_problems[8].value, "3 more problems");
        assert_eq!(render(&got).matches("\nruntime.toml:   ").count(), 9);
        // The running runtime's own reading is the one shown.
        let src = Sources::in_dir(&base);
        let told = HostConfigStatus {
            folders: vec!["/srv/agents".into()],
            problems: vec![
                "line 3: not TOML: invalid table header; what was last loaded stays in use".into(),
            ],
        };
        let runtime = running(RuntimeStatus {
            host_config: Some(told.clone()),
            ..Default::default()
        });
        let got = gather_full(&src, None, &runtime);
        assert_eq!(got.folders.value, "/srv/agents");
        assert_eq!(got.config_problems, [Line::new(told.problems[0].clone())]);
        // A runtime that doesn't say: this command's reading of the file.
        let got = gather_full(&src, None, &running(RuntimeStatus::default()));
        assert_eq!(got.folders.value, NO_FOLDERS);
        assert_eq!(got.config_problems.len(), 9);
        // The status round-trips the local protocol; an older runtime's
        // status (no `host_config`) still reads.
        let status = RuntimeStatus {
            host_config: Some(told),
            ..Default::default()
        };
        let json = serde_json::to_string(&status).unwrap();
        assert_eq!(
            serde_json::from_str::<RuntimeStatus>(&json).unwrap(),
            status
        );
        let old: RuntimeStatus = serde_json::from_str(r#"{"astation":false}"#).unwrap();
        assert_eq!(old.host_config, None);
    }
}
