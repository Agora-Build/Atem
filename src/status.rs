//! `atem status`: one read-only report of the account, the pairing, this
//! device's verification and its credentials, and — from an `atem runtime`
//! that is already running, asked as a passive client within 500 ms — the
//! Astation link, its session authorization and the local agents. It never
//! connects to the network, never starts the cred agent or the runtime (it
//! asks only ones already running) and never writes a file.
//!
//! The same facts decide `atem pair` (a no-op once paired), `atem pair
//! verify` (only for an existing pairing, never after a revocation) and the
//! `atem cred unlock` gate.
use anyhow::{Result, anyhow};
#[cfg(test)]
use std::path::Path;

use crate::memory::cred_agent::AgentStatus;
#[cfg(test)]
use crate::memory::cred_agent::CredAgentApi;
use crate::memory::trust::TrustStore;
use crate::paths::CredPaths;
use crate::profile::Sources;
use crate::records::Login;
use crate::records::PairingRecord;
use crate::runtime::client::Look;

/// `atem pair` on a profile that is already paired (after the status).
pub const ALREADY_PAIRED: &str = "Already paired. Verify this device: atem pair verify · Replace the pairing: atem unpair, then atem pair";
/// `atem pair verify` without a pairing.
pub const NOT_PAIRED: &str = "Not paired. Run atem pair first.";
/// `atem cred unlock` on a device no Astation verified.
pub const UNVERIFIED_UNLOCK: &str = "This device isn't verified. Run atem pair verify first.";
/// What to do when a paired profile can't authenticate: `atem pair` alone
/// would only print the status.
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
const NO_PIN_LINE: &str = "not authorized (no device list pinned; Atem serves remote sessions only over r9: run atem pair verify)";
/// The Authorization line of a host whose device list failed to open: the
/// `Device list:` line says why. No missing pin: the runtime's refusal names
/// a device list, and `atem pair verify` never verifies over one.
const LIST_FAILED_LINE: &str = "not authorized (the device list failed to open; see Device list)";

/// `atem pair verify` on a device the Astation revoked.
pub fn revoked_message(astation_id: &str) -> String {
    format!(
        "This device was revoked by Astation {astation_id}. Run atem unpair, then atem pair, to set it up again."
    )
}

/// After the block on a verified pairing with no device list pinned, its
/// keys unlocked (`verification::rerun_keys`).
pub const PIN_LIST_HINT: &str =
    "Run `atem pair verify` to pin a device list (needed for remote sessions over r9).";
/// The same while its sealed keys are locked: the rerun needs them first.
pub const PIN_LIST_UNLOCK_HINT: &str = "Run `atem cred unlock`, then `atem pair verify`, to pin a device list (needed for remote sessions over r9).";
/// `atem pair verify` on a verified pairing with no device list, on a host
/// that froze on a device list before (`frozen_genesis`, kept by `atem
/// unpair`): the ceremony would refuse that list only after Touch ID.
pub const FROZEN_RERUN: &str = "This host froze on a device list before, so verifying again can't pin one here: pair from a new device list, or remove pairing/frozen_genesis and runtime/journal/frozen_genesis in Atem's config directory (~/.config/atem by default) to forget every frozen device list.";

/// `atem pair verify` when the paired Astation already verified this device.
pub fn already_verified_message(safety_code: &str) -> String {
    format!("Already verified (safety code {safety_code}).")
}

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
    pub account: Line,
    pub pairing: Line,
    pub verification: Line,
    pub credentials: Line,
    pub authorization: Line,
    pub relay: Line,
    pub local_agents: Line,
    /// The runtime's r9 device list, when it has one (`Device list:`).
    pub device_list: Option<Line>,
    /// This device's home Astation (`Home Astation:`, e2e-encryption.md
    /// "Unlock custody (#234)", "The cutover"): whether it is the paired
    /// Astation and its standing at the committed head, the check before
    /// the custody upgrade. Only while a home is recorded.
    pub home: Option<Line>,
    /// The runtime's delegated clock (`Clock:`, host-work-v1 §11.6): while
    /// it holds deadlines back, while its record is damaged, and for a day
    /// after a repair or a lowering.
    pub clock: Option<Line>,
    /// The runtime's control feeds (`Control feeds:`, host-work-v1 §11.4;
    /// step 4's Decisions 12 and 20), with the control feeds on (opted in,
    /// or controls only) or a
    /// control state that doesn't read: the host's own Station's gate and
    /// why it is closed, a refusal included.
    pub feeds: Option<Line>,
    /// The runtime's delegated tasks (`Delegated:`, host-work-v1 §11.6 "On
    /// the host"): only while something is delegated.
    pub delegated: Option<Line>,
    /// The runtime's host senders (`Host senders:`, host-work-v1 §11): only
    /// on a host that keeps the control feeds without having opted in,
    /// what it keeps and what ends it.
    pub host_senders: Option<Line>,
    /// The runtime's created workspaces (`Workspaces:`,
    /// designs/agent-workspaces.md §3, "Lifecycle"): how many, how many
    /// aren't safe to remove and how many expire at the next daily expiry;
    /// only with hosting on and a created workspace.
    pub workspaces: Option<Line>,
    /// The host encryption key (`Host key:`, host-work-v1 §11.5): from the
    /// key file, the current key's id, a pending one and the previous one
    /// with its deadline on the delegated clock. Only while the running
    /// runtime reports its machinery on (`host.senders` or
    /// `host.native_mail`: the opt-ins, or the debug hook) and the file
    /// exists.
    pub host_key: Option<Line>,
    /// Unlock custody (`Custody:`, e2e-encryption.md "Unlock custody
    /// (#234)"; the custody plan's row 9): what the running runtime's
    /// rotation driver reports, only while custody runs there (its gate,
    /// debug-only until the cutover, and a pinned list): `pending …` until
    /// the first rotation completes (Astation's item 7), who holds the key,
    /// a rotation under way or what one waits for, an alarm (let running
    /// work finish, then `atem unpair`, then `atem pair`), no custodian.
    pub custody: Option<Line>,
    /// `Agent hosting:` only while `runtime.toml` exists and doesn't load:
    /// why, as the runtime says it when it turns hosting off
    /// (designs/agent-workspaces.md §8: a version 1 file, a profile's
    /// `cwd`, …).
    pub hosting: Option<Line>,
    /// Printed after the block (e.g. the reset steps for broken key files).
    pub notes: Vec<String>,
}

/// The Astation this profile is paired with; `session_expired` when its
/// saved session expired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pairing {
    pub astation_id: String,
    pub session_expired: bool,
    /// The host policy keeps Atem off the local link (§R9.8a: relay only,
    /// a write of it still uncertain, or a policy that can't be read).
    pub relay_only: bool,
}

/// The pairing, if this profile has one (an unreadable record reads as
/// none here; `atem status` shows why).
pub fn pairing(src: &Sources) -> Option<Pairing> {
    let record = PairingRecord::load(&src.paths.pairing).ok()??;
    Some(Pairing {
        session_expired: record.session_expired(),
        relay_only: !crate::session_protocol::r9::host_policy::local_allowed(&src.paths.pairing),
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
/// it is paired (`atem pair` would only print the status), else `fallback`.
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

/// The Account line: the user's own login, else the login Astation shares.
fn account_line(src: &Sources, now: u64) -> Line {
    let expired = |login: &Login| {
        if login.tokens.expires_at > now {
            ""
        } else {
            " (expired)"
        }
    };
    match Login::load(&src.paths.login) {
        Ok(Some(login)) => return Line::new(format!("signed in{}", expired(&login))),
        Ok(None) => {}
        Err(error) => return Line::new(format!("unknown ({error:#})")),
    }
    let shared = PairingRecord::load(&src.paths.pairing)
        .ok()
        .flatten()
        .and_then(|record| record.shared);
    Line::new(match shared {
        Some(login) => format!("signed in through Astation{}", expired(&login)),
        None => "signed out".into(),
    })
}

/// The credentials line, and the notes printed after the block;
/// `runtime_differs`: Atem's runtime is another build than this atem.
fn credentials_line(
    keys: &CredPaths,
    agent: Option<&Result<AgentStatus, String>>,
    runtime_differs: bool,
) -> (Line, Vec<String>) {
    let status = match agent {
        None => None,
        Some(Ok(status)) => Some(status),
        Some(Err(error)) => {
            let line = format!("unknown (cred agent not answering: {error})");
            return (Line::new(line), Vec::new());
        }
    };
    let older = match status.as_ref().is_some_and(|status| status.older_build) {
        true if runtime_differs => OLDER_RUNTIME_NOTE,
        true => OLDER_BUILD_NOTE,
        false => "",
    };
    let value = match &status {
        Some(status) if status.unlocked && !status.escrowed => {
            "unlocked (storage key not yet held by Astation; run atem cred unlock)"
        }
        Some(status) if status.unlocked => "unlocked",
        _ => {
            let problem = TrustStore::load_from(&keys.trust)
                .ok()
                .and_then(|trust| crate::memory::unlock::key_file_problem(keys, &trust));
            if let Some(problem) = problem {
                let line = format!("broken ({problem}){older}");
                let reset = crate::memory::cred_agent::RESET.to_string();
                return (Line::new(line), vec![reset]);
            }
            if crate::memory::verification::has_device_keys(keys) {
                // No running agent holds them unlocked: locked.
                "locked"
            } else {
                "not set up"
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
        Verification::Verified { safety_code } => format!("verified (safety code {safety_code})"),
        Verification::NotVerified => "not verified".into(),
        Verification::Revoked { by } => format!("revoked by {by}"),
        Verification::Unknown(error) => format!("unknown ({error})"),
    };
    let relay_only = if pairing.relay_only {
        "; relay only (host policy)"
    } else {
        ""
    };
    (
        Line::new(format!(
            "paired ({astation_id}{trust}{expired}){relay_only}"
        )),
        Line::new(verification),
    )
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

/// After the block while relay only is set and Astation isn't connected.
pub const RELAY_ONLY_NOTE: &str = "A manager set relay only (or the host policy can't be read): Atem reaches Astation only through the relay. It clears when a manager turns it off, or with `atem unpair`.";

/// The status from `src`, with `agent` the already running cred agent (if
/// any) and no runtime running.
#[cfg(test)]
pub fn gather_with(src: &Sources, agent: Option<&dyn CredAgentApi>) -> StatusReport {
    let agent = agent.map(|agent| agent.status().map_err(|error| format!("{error:#}")));
    gather_full(src, agent.as_ref(), &Look::NotRunning)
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
/// one runs) and what a passive look at the runtime found.
pub fn gather_full(
    src: &Sources,
    agent: Option<&Result<AgentStatus, String>>,
    runtime: &Look,
) -> StatusReport {
    let paired = pairing(src);
    let (pairing_line, verification_line) = pairing_lines(src, paired.as_ref());
    let runtime_differs = matches!(runtime, Look::Running { welcome, .. }
        if welcome.build != crate::memory::cred_agent::build_id());
    let (credentials, mut notes) = credentials_line(&src.paths.cred, agent, runtime_differs);
    let unlocked = matches!(agent, Some(Ok(status)) if status.unlocked);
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
    let host_senders = match runtime {
        Look::Running {
            status: Some(status),
            ..
        } => status.host_senders.clone().map(Line::new),
        _ => None,
    };
    let workspaces = match runtime {
        Look::Running {
            status: Some(status),
            ..
        } => status.workspaces.as_ref().and_then(workspaces_line),
        _ => None,
    };
    let custody = match runtime {
        Look::Running {
            status: Some(status),
            ..
        } => status.custody.clone().map(Line::new),
        _ => None,
    };
    // What the running runtime runs, never this process's own environment.
    let host_key = matches!(
        runtime,
        Look::Running {
            status: Some(status),
            ..
        } if status.host_key
    );
    let connected =
        matches!(runtime, Look::Running { status: Some(status), .. } if status.astation);
    if paired.as_ref().is_some_and(|p| p.relay_only) && !connected {
        notes.push(RELAY_ONLY_NOTE.into());
    }
    // Verified before device lists were pinned: `atem pair verify` pins one,
    // with what it needs first, the rerun's own rule (`rerun_keys`). The
    // reset's steps (`atem unpair`, then `atem pair`) pin one too.
    let unpinned = paired.as_ref().is_some_and(|p| {
        bound(src, &p.astation_id)
            && matches!(
                verification(&src.paths.cred, &p.astation_id),
                Verification::Verified { .. }
            )
    }) && !has_device_list(src)
        && !frozen_genesis_present(src);
    if unpinned {
        use crate::memory::verification::{RerunKeys, rerun_keys};
        let reset = crate::memory::cred_agent::RESET;
        match rerun_keys(&src.paths.cred, unlocked) {
            RerunKeys::Ready => notes.push(PIN_LIST_HINT.into()),
            RerunKeys::Unlock => notes.push(PIN_LIST_UNLOCK_HINT.into()),
            RerunKeys::Reset(_) if notes.iter().any(|n| n == reset) => {}
            RerunKeys::Reset(_) => notes.push(reset.into()),
        }
    }
    StatusReport {
        host: Line::new(crate::identity::host_line(&src.config)),
        account: account_line(src, crate::credentials::now_secs()),
        pairing: pairing_line,
        verification: verification_line,
        credentials,
        authorization,
        relay,
        local_agents,
        device_list,
        home: home_line(src, paired.as_ref()),
        clock,
        feeds,
        delegated,
        host_senders,
        workspaces,
        host_key: host_key_line(src, host_key),
        custody,
        hosting: hosting_line(src),
        notes,
    }
}

/// `Agent hosting:`: why `runtime.toml` doesn't load, when it exists and
/// doesn't, in the runtime's own words (`host_work::refused_text`). Read
/// only.
fn hosting_line(src: &Sources) -> Option<Line> {
    let dir = src.paths.config.parent()?;
    dir.join(crate::runtime::host_work::CONFIG_FILE)
        .symlink_metadata()
        .ok()?;
    crate::runtime::host_work::Config::load(dir)
        .err()
        .map(|error| Line::new(crate::runtime::host_work::refused_text(&error)))
}

/// `Host key:` (host-work-v1 §11.5): only while the running runtime reports
/// the host encryption key's machinery on (`running`: `host.senders` or
/// `host.native_mail`, designs/offline-tasks.md §3.1: the `[delegated]` or
/// `[host_senders]` opt-in, or the debug hook, as its start decided them;
/// only such a runtime keeps the key file reconciled with the device list,
/// so without one a line could name a key the list voided), from the key
/// file, whichever build made it. No runtime running: no line.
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
/// device-list verifier version (`verifier v2`, R9.2), each pending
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

/// What a home with an Ed25519 key means after the custody upgrade (the
/// host accepts `atem-unlock-grant-v2` by the signer's standing at its
/// committed head): no later list changes a member's key.
const HOME_REFUSED: &str = "its v2 grant would be refused; this host would need the reset";
/// The same for a standing a later list can change (a home added, given
/// `manage` again, or added again under another id): the host's committed
/// list may be behind (the design's `signer_unknown`: "the host's list may
/// be behind; it catches up through a device that connects or its own
/// fetch"). A device of the account that connects to this host carries the
/// newer list; a host opted in to delegated tasks also fetches it from its
/// Station. Only a list that caught up makes the reset the answer.
const HOME_MAYBE_BEHIND: &str = "its v2 grant would be refused, unless this host's list is behind: let it catch up (Atem's runtime running, a managing device connected to this host), then check again; only if this still says so would this host need the reset";
/// What a custodian home that isn't the paired Astation adds: the home
/// releases the key it holds today (its first v2 grant, "the home
/// Astation's branch") only to an `unlockRequest` on the paired
/// Astation's link (plan ruling O26); later unlocks reach every custodian
/// through the hints. With a list pinned this is Atem's reading, for
/// Astation's confirmation: the design doesn't say whether a home answers
/// a hint's `unlock_get` with the key it holds today.
const HOME_UNPAIRED: &str = ", the first time only as the paired Astation";
/// The same with no device list pinned, where every unlock goes through
/// the home's branch until the first one pins a list.
const HOME_UNPAIRED_NO_LIST: &str = ", but the home answers it only as the paired Astation";

/// `Home Astation:` (e2e-encryption.md "Unlock custody (#234)", "The
/// cutover": "Before the upgrade, `atem status` names the host's home
/// Astation and whether it is a custodian at the host's committed head. A
/// home that isn't a P-256 custodian there would have its v2 grant
/// refused, and the host would need the reset"): the home as recorded
/// (`TrustStore::recorded_home`), whether it is `paired`, the Astation
/// this profile is paired with (bound: an unfinished pairing is none),
/// and its standing at the committed head (`membership.json`, read as
/// `committed_list` reads it). The home's member is the one whose
/// `auth_key` has the bytes of the home's pinned `astation_sign_pub`
/// ("the Mac's device-list `auth_key`"), judged by
/// `atem_client::custody::standing`. With no list pinned, the unlock after
/// the upgrade goes through the home's branch, then pins one, unless the
/// host can't pin one: it froze on a list before, or its `atem_id` is
/// outside the device list's id rule (a non-ASCII host name,
/// designs/atem-identity.md; `atem_id` is frozen, so a reset keeps it).
/// That id check runs only with no list: a pinned list holds this host's
/// `add_host`, whose id passed the rule, and a host with a recorded home
/// has a stored `atem_id` (pairing connects first). `None` without a
/// home. Read only.
fn home_line(src: &Sources, paired: Option<&Pairing>) -> Option<Line> {
    use atem_client::custody::Standing;
    let trust = match TrustStore::load_from(&src.paths.cred.trust) {
        Ok(trust) => trust,
        Err(error) => return Some(Line::new(format!("unknown ({error:#})"))),
    };
    let home = trust.recorded_home()?;
    let paired = paired
        .map(|pairing| pairing.astation_id.as_str())
        .filter(|id| bound(src, id));
    let is_paired = paired == Some(home);
    let relation = match paired {
        Some(_) if is_paired => "the paired Astation".to_string(),
        Some(id) => format!("not the paired Astation, {id}"),
        None => "no Astation paired".to_string(),
    };
    let unpaired = |suffix| if is_paired { "" } else { suffix };
    let line = |seq: Option<u64>, standing: &str| {
        let at = seq.map(|seq| format!("; at seq {seq}")).unwrap_or_default();
        Some(Line::new(format!("{home} ({relation}{at}): {standing}")))
    };
    if trust
        .revoked()
        .is_some_and(|revoked| revoked.astation_id == home)
    {
        return line(None, "revoked this device, so its keys can't be unlocked");
    }
    let Some(pinned) = trust.verified(home) else {
        return line(
            None,
            "no longer verifies this device, so its keys can't be unlocked",
        );
    };
    if !has_device_list(src) {
        let atem_id = src.config.atem_id.as_deref();
        if let Some(id) = atem_id.filter(|id| !atem_client::membership::entry::id_ok(id)) {
            return line(
                None,
                &format!(
                    "no device list pinned, and this host's id {id} is outside the device list's id rule (1–128 bytes of [A-Za-z0-9._:-]), so under that rule it can't pin a list or join custody; setting the host up again keeps the same id. How to support such a host is an open question for the owner (#234)"
                ),
            );
        }
        if frozen_genesis_present(src) {
            return line(
                None,
                "no device list pinned, and this host froze on a device list before, so the unlock after the upgrade can't pin one here (atem pair verify says what to do)",
            );
        }
        return line(
            None,
            &format!(
                "no device list pinned: the unlock after the upgrade pins one{}",
                unpaired(HOME_UNPAIRED_NO_LIST)
            ),
        );
    }
    let list = match crate::session_protocol::membership::committed_list(&src.paths.pairing) {
        Ok(list) => list,
        Err(refused) if refused.state == "not_pinned" => {
            return line(
                None,
                "unknown (device-list files without the list; re-pair this host: atem unpair, then atem pair)",
            );
        }
        Err(refused) => return line(None, &format!("unknown ({})", refused.text)),
    };
    use base64::Engine as _;
    let Ok(key) = base64::engine::general_purpose::STANDARD.decode(&pinned.astation_sign_pub)
    else {
        return line(None, "unknown (its pinned signing key doesn't read)");
    };
    let behind = |what: &str| format!("{what}: {HOME_MAYBE_BEHIND}");
    let standing = match home_standing(&list, &key) {
        Standing::Custodian => {
            format!(
                "a custodian: it can unlock this host after the custody upgrade{}",
                unpaired(HOME_UNPAIRED)
            )
        }
        Standing::NotP256 => format!("a manager with an Ed25519 key: {HOME_REFUSED}"),
        Standing::NotManager => behind("not a manager"),
        Standing::Service => behind("a service, not a manager"),
        Standing::Pending => {
            "a recovery still pending, not yet a custodian: its v2 grant would be refused until it takes effect, which Atem's runtime records; check again then".into()
        }
        Standing::Cancelled => behind("a cancelled recovery, never a member"),
        Standing::Removed => behind("removed"),
        Standing::Absent => behind("not in the list"),
    };
    line(Some(list.head().seq), &standing)
}

/// The standing at `list`'s head of the member whose `auth_key` has the
/// bytes `key` (from its `genesis`, `add` or `recovery_add`, whatever
/// happened since; keys are compared as bytes, so a key of another
/// algorithm matches nothing). Ids are never reused and no entry changes a
/// member's key, but two ids may carry the same key: the best standing
/// counts. [`Standing::Absent`] when no member has it.
fn home_standing(
    list: &atem_client::membership::Membership,
    key: &[u8],
) -> atem_client::custody::Standing {
    use atem_client::custody::{Standing, standing};
    use atem_client::membership::entry::Action;
    let rank = |s: &Standing| match s {
        Standing::Custodian => 0,
        Standing::NotP256 => 1,
        Standing::NotManager => 2,
        Standing::Service => 3,
        Standing::Pending => 4,
        Standing::Removed => 5,
        Standing::Cancelled => 6,
        Standing::Absent => 7,
    };
    list.entries()
        .iter()
        .filter_map(|entry| match &entry.action {
            Action::Genesis { member, .. }
            | Action::Add { member }
            | Action::RecoveryAdd { member }
                if member.auth_key.as_bytes() == key =>
            {
                Some(standing(list, &member.device_id))
            }
            _ => None,
        })
        .min_by_key(rank)
        .unwrap_or(Standing::Absent)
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
    let runtime = match &src.runtime {
        Some(locator) => {
            crate::runtime::client::look(locator, crate::runtime::client::LOOK_TIMEOUT)
        }
        None => Look::NotRunning,
    };
    gather_full(src, agent.as_ref(), &runtime)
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
    let authorization = if let Some(error) = &status.host_error {
        format!("unavailable ({error})")
    } else if status.journal_halted {
        "paused (journal halted; run atem runtime restart)".into()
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
    // host-work design III.5), as the runtime shows it.
    let suspended = status.suspended.as_deref();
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
            note(&[status.relay.as_deref(), Some("no Astation"), suspended])
        ),
        (true, Some(Transport::Relay)) => format!(
            "connected via relay{}",
            note(&[status.relay.as_deref(), suspended])
        ),
        (true, Some(Transport::Local)) => format!("connected locally{}", note(&[suspended])),
        (true, None) => format!("connected{}", note(&[suspended])),
        (false, _) if status.retrying => {
            format!("not connected{}", note(&[suspended, Some("retrying")]))
        }
        (false, _) => format!("not connected{}", note(&[suspended])),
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
        ("Account:", &report.account),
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
    if let Some(line) = &report.device_list {
        out.push_str(&format!("{:<16}{}\n", "Device list:", line.value));
    }
    if let Some(line) = &report.home {
        out.push_str(&format!("{:<16}{}\n", "Home Astation:", line.value));
    }
    if let Some(line) = &report.custody {
        out.push_str(&format!("{:<16}{}\n", "Custody:", line.value));
    }
    if let Some(line) = &report.host_senders {
        out.push_str(&format!("{:<16}{}\n", "Host senders:", line.value));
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
    if let Some(line) = &report.hosting {
        out.push_str(&format!("{:<16}{}\n", "Agent hosting:", line.value));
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

/// `atem pair`: when the profile is already paired, what to print instead
/// of pairing (the status, then `ALREADY_PAIRED`).
pub fn already_paired(src: &Sources) -> Option<String> {
    let pairing = pairing(src)?;
    if !bound(src, &pairing.astation_id) {
        return None;
    }
    Some(format!("{}{ALREADY_PAIRED}\n", text(src)))
}

/// What `atem pair verify` does before connecting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyStart {
    /// Nothing to do: print this.
    AlreadyVerified(String),
    /// Run the verification with this Astation; `rerun`: a device already
    /// verified verifies again to pin a device list (warned and confirmed
    /// first, `pair_verify::RERUN_NOTE`).
    Verify { astation_id: String, rerun: bool },
}

/// `atem pair verify`'s offline checks: an existing pairing, not revoked,
/// not already verified with the paired Astation, unless that verification
/// pinned no device list (it was made before lists were pinned): then it
/// verifies again, and the ceremony pins one (owner decision 2026-11-08,
/// #128), except on a host that froze on a list before (`FROZEN_RERUN`).
/// A list that exists in any state is never verified over.
pub fn verify_start(src: &Sources) -> Result<VerifyStart> {
    let pairing = pairing(src)
        .filter(|pairing| bound(src, &pairing.astation_id))
        .ok_or_else(|| anyhow!(NOT_PAIRED))?;
    let astation_id = pairing.astation_id;
    match verification(&src.paths.cred, &astation_id) {
        Verification::Verified { .. } if !has_device_list(src) => {
            if frozen_genesis_present(src) {
                return Err(anyhow!(FROZEN_RERUN));
            }
            Ok(VerifyStart::Verify {
                astation_id,
                rerun: true,
            })
        }
        Verification::Verified { safety_code } => Ok(VerifyStart::AlreadyVerified(
            already_verified_message(&safety_code),
        )),
        Verification::Revoked { by } => Err(anyhow!(revoked_message(&by))),
        Verification::Unknown(error) => Err(anyhow!(error)),
        Verification::NotVerified => Ok(VerifyStart::Verify {
            astation_id,
            rerun: false,
        }),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::memory::cred_agent::{Reply, Request};
    use crate::memory::trust::AstationTrust;
    use crate::paths::ProfilePaths;
    use std::path::PathBuf;

    const ASTATION: &str = "astation-1";
    /// The `Home Astation:` line of a profile verified with `ASTATION`, paired
    /// with it, with no device list pinned.
    const NO_LIST_HOME: &str = "Home Astation:  astation-1 (the paired Astation): no device list pinned: the unlock after the upgrade pins one";
    /// What a standing a later list can change adds (`HOME_MAYBE_BEHIND`).
    const BEHIND: &str = "its v2 grant would be refused, unless this host's list is behind: let it catch up (Atem's runtime running, a managing device connected to this host), then check again; only if this still says so would this host need the reset";

    /// A running cred agent that answers `Status` as told.
    struct StubAgent {
        unlocked: bool,
        escrowed: bool,
        build: String,
    }

    impl StubAgent {
        fn new(unlocked: bool) -> Self {
            Self {
                unlocked,
                escrowed: true,
                build: crate::memory::cred_agent::build_id().to_string(),
            }
        }
    }

    impl CredAgentApi for StubAgent {
        fn call(&self, request: Request) -> Result<Reply> {
            match request {
                Request::Status => Ok(Reply::Status {
                    unlocked: self.unlocked,
                    storage_kid: Some("0a1b2c3d".into()),
                    escrowed: self.escrowed,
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
            epoch_floor: 0,
            account_state: None,
            account_epoch: 0,
        }
    }

    /// Writes `cred/state.json`: verified with `verified` (if any), revoked
    /// by `revoked` (if any).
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
        });
        if let Some(id) = revoked {
            store["revoked"] = serde_json::json!({"astation_id": id, "at": 1_700_000_000u64});
        }
        crate::paths::write_test_file(
            &crate::paths::CredPaths::in_dir(dir).trust,
            store.to_string(),
        );
    }

    /// Paired and bound with `astation_id` (generation 1); the login it
    /// shares expires at `expires_at`.
    fn write_paired(dir: &Path, astation_id: &str, expires_at: u64) {
        crate::pairing::tests::bound_profile(dir, astation_id);
        crate::pairing::tests::edit(dir, |record| {
            record.shared.as_mut().unwrap().tokens.expires_at = expires_at;
        });
    }

    /// A plain `device_keys` file: keys on disk that `key_file_problem`
    /// accepts (the agent seals it when it starts).
    fn write_device_keys(dir: &Path) {
        crate::paths::write_test_file(&crate::paths::CredPaths::in_dir(dir).device_keys, b"{}");
    }

    fn later() -> u64 {
        crate::credentials::now_secs() + 3600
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
            account: Line::new("a"),
            pairing: Line::new("p"),
            verification: Line::new("v"),
            credentials: Line::new("c"),
            authorization: Line::new("au"),
            relay: Line::new("r"),
            local_agents: Line::new("l"),
            device_list: Some(line),
            home: None,
            clock: None,
            feeds: None,
            delegated: None,
            host_senders: None,
            workspaces: None,
            host_key: None,
            custody: None,
            hosting: None,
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
    /// verifier reports itself"): `verifier v2` after what the list is,
    /// before pending recoveries and push; a runtime that doesn't say
    /// (an older build) shows none.
    #[test]
    fn status_shows_the_verifier_version() {
        use crate::runtime::protocol::{DeviceListStatus, PendingRecoveryStatus, RuntimeStatus};
        let look = |list: DeviceListStatus| Look::Running {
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
            verifier_version: Some(2),
            ..Default::default()
        };
        let line = device_list_line(&look(open.clone()), |ms| format!("@{ms}")).unwrap();
        assert_eq!(
            line.value,
            "pinned at seq 4 (1 remote client); 4/1024 entries, 2/256 members, 1/64 hosts; verifier v2; recovery pending: dev-new (recovery_add) takes effect at @7 unless a managing device vetoes it"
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
        assert!(line.starts_with("pinned at seq 3 (from disk; no runtime running); 3/1024 entries, 2/256 members, 1/64 hosts; verifier v2 (this build); recovery pending: dev-new (recovery_add) takes effect at "), "{line}");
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
            account: Line::new("signed in"),
            pairing: Line::new("paired (astation-1)"),
            verification: Line::new("verified (safety code MN3H-A74N-FJE4)"),
            credentials: Line::new("locked"),
            authorization: Line::new(
                "r9 only (each client's channel is authorized by the device list)",
            ),
            relay: Line::new("connected locally"),
            local_agents: Line::new("2 running (claude ready, codex ready)"),
            device_list: None,
            home: None,
            clock: None,
            feeds: None,
            delegated: None,
            host_senders: None,
            workspaces: None,
            host_key: None,
            custody: None,
            hosting: None,
            notes: Vec::new(),
        };
        assert_eq!(
            render(&report),
            "Host:           Genie (the hostname; atem_id Genie-dc1649f-956631ec)\n\
             Account:        signed in\n\
             Pairing:        paired (astation-1)\n\
             Verification:   verified (safety code MN3H-A74N-FJE4)\n\
             Credentials:    locked\n\
             Authorization:  r9 only (each client's channel is authorized by the device list)\n\
             Relay:          connected locally\n\
             Local agents:   2 running (claude ready, codex ready)\n"
        );
    }

    #[test]
    fn an_empty_profile_is_signed_out_unpaired_and_not_set_up() {
        let dir = tempfile::tempdir().unwrap();
        let report = report(dir.path());
        assert_eq!(report.account.value, "signed out");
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
        write_paired(dir.path(), ASTATION, later());
        let report = report(dir.path());
        assert_eq!(report.account.value, "signed in through Astation");
        assert_eq!(report.pairing.value, "paired (astation-1, trust gen 1)");
        assert_eq!(report.verification.value, "not verified");
        assert_eq!(report.credentials.value, "not set up");
    }

    #[test]
    fn relay_only_set_by_a_manager_is_shown_on_the_pairing_line() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        let paths = crate::paths::ProfilePaths::in_dir(dir.path()).pairing;
        crate::session_protocol::r9::host_policy::write_for_test(&paths, true);
        let report = report(dir.path());
        assert_eq!(
            report.pairing.value,
            "paired (astation-1, trust gen 1); relay only (host policy)"
        );
        // No runtime, so Astation isn't connected: the hint says why.
        assert!(report.notes.iter().any(|note| note == RELAY_ONLY_NOTE));
        // Connected (through the relay): no hint.
        let src = Sources::in_dir(dir.path());
        let online = gather_full(&src, None, &running(connected(Transport::Relay)));
        assert!(!online.notes.iter().any(|note| note == RELAY_ONLY_NOTE));
        let offline = gather_full(&src, None, &running(RuntimeStatus::default()));
        assert!(offline.notes.iter().any(|note| note == RELAY_ONLY_NOTE));
        // A manager turned it off: no hint.
        crate::session_protocol::r9::host_policy::write_for_test(&paths, false);
        let report = super::tests::report(dir.path());
        assert!(!report.notes.iter().any(|note| note == RELAY_ONLY_NOTE));
        assert_eq!(report.pairing.value, "paired (astation-1, trust gen 1)");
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
    /// the first rotation completes (Astation's item 7), after the home's
    /// line and before the clock's. None without it, and none without a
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

    /// The host senders' line (host-work-v1 §11; #227 review I2), when the
    /// runtime reports one (opted out with something kept): after the
    /// device list's, before the clock's. Never without a runtime.
    #[test]
    fn the_host_senders_line_shows_what_the_runtime_reports() {
        let dir = tempfile::tempdir().unwrap();
        let src = Sources::in_dir(dir.path());
        let quiet = gather_full(&src, None, &running(RuntimeStatus::default()));
        assert_eq!(quiet.host_senders, None);
        assert!(!render(&quiet).contains("Host senders:"));
        let text = "disabled; kept: control-feed enforcement for 1 revoked/held service, 0 delegated tasks finishing";
        let kept = gather_full(
            &src,
            None,
            &running(RuntimeStatus {
                host_senders: Some(text.into()),
                clock: Some("c".into()),
                ..Default::default()
            }),
        );
        assert_eq!(kept.host_senders, Some(Line::new(text)));
        assert!(
            render(&kept).contains(&format!("\nHost senders:   {text}\nClock:          c\n")),
            "{}",
            render(&kept)
        );
        assert_eq!(report(dir.path()).host_senders, None);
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
        let both = with(Some("revocations checked"), Some(1));
        assert!(
            both.ends_with(&format!("{clock}{feeds}{delegated}")),
            "{both}"
        );
        assert!(with(Some("revocations checked"), None).ends_with(&format!("{clock}{feeds}")));
        assert!(with(None, Some(1)).ends_with(&format!("{clock}{delegated}")));
        assert!(with(None, None).ends_with(clock));
    }

    /// Host-work-v1 §11.6 "On the host" ("`atem status` shows the number of
    /// unresolved outcomes"), design I.4.6: the runtime's `Delegated:` line,
    /// after the others, only while something is delegated (the runtime
    /// sends it then: `HostBridge::delegated_status`). Without it the block
    /// is byte for byte what it was before the line existed, the runtime
    /// running or not.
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
                rendered.ends_with(&format!("\nDelegated:      {text}\n")),
                "{rendered}"
            );
            // Only the line is added.
            assert_eq!(
                rendered.replace(&format!("Delegated:      {text}\n"), ""),
                { render(&quiet) }
            );
        }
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
                rendered.ends_with(&format!("\nWorkspaces:     {text}\n")),
                "{rendered}"
            );
            assert_eq!(
                rendered.replace(&format!("Workspaces:     {text}\n"), ""),
                render(&quiet)
            );
        }
    }

    /// `Host key:` (the host encryption key and its routine rotation,
    /// host-work-v1 §11.5): only while the running runtime reports the key's
    /// machinery on (`host.senders` or `host.native_mail`, opted in with
    /// `[delegated]` or `[host_senders]`, or the debug hook, in any build;
    /// designs/offline-tasks.md §3.1); then read from the key file, the
    /// current key's id, a pending one and the previous one with its
    /// deadline; no line without a key file, without a runtime, or from a
    /// runtime that runs neither (whatever this process's own hook says),
    /// and only the line is added.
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
        // No runtime, or one that runs neither: no line.
        assert_eq!(host_key_line(&src, false), None);
        assert_eq!(report(dir.path()).host_key, None);
        let off = gather_full(&src, None, &running(RuntimeStatus::default()));
        assert_eq!(off.host_key, None);
        // A runtime that runs it (an opted-in release host too: with
        // `[delegated]` alone too).
        let got = gather_full(
            &src,
            None,
            &running(RuntimeStatus {
                host_key: true,
                ..Default::default()
            }),
        );
        assert_eq!(got.host_key, Some(Line::new(text.clone())));
        let quiet = gather_full(&src, None, &running(RuntimeStatus::default()));
        let rendered = render(&got);
        assert!(
            rendered.ends_with(&format!("\nHost key:       {text}\n")),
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
        write_paired(dir.path(), ASTATION, later());
        write_trust(dir.path(), Some(ASTATION), None);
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

    #[test]
    fn revoked_is_shown_with_the_revoking_astation() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        write_trust(dir.path(), Some(ASTATION), Some(ASTATION));
        assert_eq!(
            report(dir.path()).verification.value,
            "revoked by astation-1"
        );
    }

    #[test]
    fn expired_credentials_still_count_as_signed_in() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, 1);
        assert_eq!(
            report(dir.path()).account.value,
            "signed in through Astation (expired)"
        );
        // The user's own login comes first.
        let login = Login::from_sso(
            "https://sso2.agora.io",
            Some("me".into()),
            crate::records::Tokens {
                access_token: "a".into(),
                refresh_token: "r".into(),
                expires_at: later(),
            },
        );
        login.save(&ProfilePaths::in_dir(dir.path()).login).unwrap();
        assert_eq!(report(dir.path()).account.value, "signed in");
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
                relay_only: false,
            })
        );
        // Not a pairing: `atem pair` proceeds and replaces it.
        let report = report(dir.path());
        assert_eq!(
            report.pairing.value,
            "not paired (unfinished pairing with astation-0; run `atem pair`)"
        );
        assert_eq!(report.verification.value, "—");
        assert_eq!(already_paired(&src), None);
        assert_eq!(verify_start(&src).unwrap_err().to_string(), NOT_PAIRED);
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
        write_paired(dir.path(), ASTATION, later());
        write_trust(dir.path(), Some(ASTATION), None);
        let before = snapshot(dir.path());
        let text = text(&Sources::in_dir(dir.path()));
        assert_eq!(snapshot(dir.path()), before);
        assert!(text.contains("paired (astation-1, trust gen 1)"), "{text}");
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
        assert_eq!(already_paired(&src), None);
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
        assert_eq!(already_paired(&src), None, "`atem pair` proceeds");
        let before = crate::pairing::capture(&src).unwrap();
        crate::pairing::bind_new(&src, &before, ASTATION).unwrap();
        assert_eq!(
            report(dir.path()).pairing.value,
            "paired (astation-1, trust gen 7)"
        );
    }

    #[test]
    fn already_paired_prints_the_status_and_the_next_steps() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(already_paired(&Sources::in_dir(dir.path())), None);
        write_paired(dir.path(), ASTATION, later());
        let src = Sources::in_dir(dir.path());
        assert_eq!(
            already_paired(&src).unwrap(),
            format!("{}{ALREADY_PAIRED}\n", text(&src))
        );
    }

    #[test]
    fn pair_verify_needs_a_pairing() {
        let dir = tempfile::tempdir().unwrap();
        let error = verify_start(&Sources::in_dir(dir.path())).unwrap_err();
        assert_eq!(error.to_string(), "Not paired. Run atem pair first.");
    }

    /// A device list pinned for this host (`membership.json`, the host
    /// channel key and the applied head), as a verification leaves it.
    pub(crate) fn pin_list(dir: &Path) {
        pin_log(dir, &home_log());
    }

    #[test]
    fn pair_verify_does_nothing_when_already_verified() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        write_trust(dir.path(), Some(ASTATION), None);
        pin_list(dir.path());
        assert_eq!(
            verify_start(&Sources::in_dir(dir.path())).unwrap(),
            VerifyStart::AlreadyVerified("Already verified (safety code MN3H-A74N-FJE4).".into())
        );
    }

    /// Owner decision 2026-11-08 (#128): a pairing verified before device
    /// lists were pinned (no device-list file at all) verifies again (a
    /// rerun), so the ceremony pins one.
    #[test]
    fn pair_verify_verifies_again_to_pin_a_device_list() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        write_trust(dir.path(), Some(ASTATION), None);
        let src = Sources::in_dir(dir.path());
        assert_eq!(
            verify_start(&src).unwrap(),
            VerifyStart::Verify {
                astation_id: ASTATION.into(),
                rerun: true,
            }
        );
        // Read only: nothing is written to decide.
        let before = snapshot(dir.path());
        verify_start(&src).unwrap();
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
            write_paired(dir.path(), ASTATION, later());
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
            let error = verify_start(&src).unwrap_err();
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
                !shown.notes.iter().any(|n| n.contains("atem pair verify")),
                "mirror {mirror}: {:?}",
                shown.notes
            );
            // A first verification isn't refused for it (its ceremony
            // checks the account's genesis against the list).
            write_trust(dir.path(), Some("astation-9"), None);
            assert!(matches!(
                verify_start(&src).unwrap(),
                VerifyStart::Verify { rerun: false, .. }
            ));
        }
    }

    /// A device list that exists in any state is never verified over: a
    /// frozen, held or damaged list, or list files without the list (one in
    /// the journal's directory too), keep `Already verified`.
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
            write_paired(dir.path(), ASTATION, later());
            write_trust(dir.path(), Some(ASTATION), None);
            make(dir.path());
            let src = Sources::in_dir(dir.path());
            assert!(
                crate::session_protocol::membership::passive_status(&src.paths.pairing).is_some(),
                "{case}: a device list as `atem status` reads it"
            );
            assert_eq!(
                verify_start(&src).unwrap(),
                VerifyStart::AlreadyVerified(
                    "Already verified (safety code MN3H-A74N-FJE4).".into()
                ),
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
    fn pair_verify_refuses_a_revoked_device() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        // Revoked wins over its pin, device list or none.
        write_trust(dir.path(), Some(ASTATION), Some(ASTATION));
        let error = verify_start(&Sources::in_dir(dir.path())).unwrap_err();
        assert_eq!(
            error.to_string(),
            "This device was revoked by Astation astation-1. Run atem unpair, then atem pair, to set it up again."
        );
    }

    #[test]
    fn pair_verify_verifies_the_paired_astation() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        // Verified with another Astation only: a first verification (no
        // note), with or without a device list.
        write_trust(dir.path(), Some("astation-9"), None);
        let first = VerifyStart::Verify {
            astation_id: ASTATION.into(),
            rerun: false,
        };
        assert_eq!(verify_start(&Sources::in_dir(dir.path())).unwrap(), first);
        pin_list(dir.path());
        assert_eq!(verify_start(&Sources::in_dir(dir.path())).unwrap(), first);
    }

    #[test]
    fn an_expired_session_is_shown_and_advises_unpair_then_pair() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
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
        write_paired(dir.path(), ASTATION, later());
        write_trust(dir.path(), Some(ASTATION), Some("astation-9"));
        pin_list(dir.path());
        let src = Sources::in_dir(dir.path());
        assert_eq!(
            report(dir.path()).verification.value,
            "verified (safety code MN3H-A74N-FJE4)"
        );
        assert!(matches!(
            verify_start(&src).unwrap(),
            VerifyStart::AlreadyVerified(_)
        ));
    }

    #[test]
    fn broken_key_files_are_shown_with_the_reset_steps() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        // Verified with a home Astation, but no key files at all.
        write_trust(dir.path(), Some(ASTATION), None);
        let report = report(dir.path());
        assert_eq!(report.credentials.value, "broken (no sealed keys on disk)");
        let text = render(&report);
        assert!(
            text.ends_with(&format!(
                "Local agents:   no runtime running\n{NO_LIST_HOME}\n{}\n",
                crate::memory::cred_agent::RESET
            )),
            "{text}"
        );
    }

    /// A verified pairing with no device list (verified before lists were
    /// pinned) is told how to pin one, after the block; a pinned list, an
    /// unverified or revoked pairing, or key files that need the reset
    /// (whose steps pin one too) get no such hint.
    #[test]
    fn a_verified_pairing_without_a_device_list_is_told_to_pin_one() {
        assert_eq!(
            PIN_LIST_HINT,
            "Run `atem pair verify` to pin a device list (needed for remote sessions over r9)."
        );
        assert_eq!(
            PIN_LIST_UNLOCK_HINT,
            "Run `atem cred unlock`, then `atem pair verify`, to pin a device list (needed for remote sessions over r9)."
        );
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        write_trust(dir.path(), Some(ASTATION), None);
        write_device_keys(dir.path());
        write_unlock_auth_key(dir.path());
        let src = Sources::in_dir(dir.path());
        // Locked (or no agent running): what the rerun needs first.
        let locked = gather_with(&src, Some(&StubAgent::new(false)));
        assert_eq!(locked.notes, vec![PIN_LIST_UNLOCK_HINT.to_string()]);
        assert_eq!(report(dir.path()).notes, locked.notes);
        let shown = gather_with(&src, Some(&StubAgent::new(true)));
        assert_eq!(shown.notes, vec![PIN_LIST_HINT.to_string()]);
        let text = render(&shown);
        assert!(
            text.ends_with(&format!(
                "Local agents:   no runtime running\n{NO_LIST_HOME}\n{PIN_LIST_HINT}\n"
            )),
            "{text}"
        );
        // Pinned: nothing to say.
        pin_list(dir.path());
        assert!(
            gather_with(&src, Some(&StubAgent::new(true)))
                .notes
                .is_empty()
        );

        // Not verified, or revoked: no hint.
        for (verified, revoked) in [(None, None), (Some(ASTATION), Some(ASTATION))] {
            let dir = tempfile::tempdir().unwrap();
            write_paired(dir.path(), ASTATION, later());
            write_trust(dir.path(), verified, revoked);
            write_device_keys(dir.path());
            let notes = report(dir.path()).notes;
            assert!(
                !notes.iter().any(|n| n.contains("to pin a device list")),
                "{notes:?}"
            );
        }
        // Where the rerun refuses with the reset (`rerun_keys`), the
        // reset steps only, once, whatever the agent says: broken key
        // files, none on disk (no home recorded either, as an old store),
        // or an unlocked agent with no key files or unlock-auth key.
        let reset = vec![crate::memory::cred_agent::RESET.to_string()];
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        write_trust(dir.path(), Some(ASTATION), None);
        let src = Sources::in_dir(dir.path());
        assert_eq!(report(dir.path()).notes, reset, "no key files");
        assert_eq!(
            gather_with(&src, Some(&StubAgent::new(true))).notes,
            reset,
            "unlocked, no key files"
        );
        forget_home(dir.path());
        assert_eq!(report(dir.path()).notes, reset, "no home, no key files");
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        write_trust(dir.path(), Some(ASTATION), None);
        write_device_keys(dir.path());
        let src = Sources::in_dir(dir.path());
        assert_eq!(
            gather_with(&src, Some(&StubAgent::new(true))).notes,
            reset,
            "unlocked, no unlock-auth key"
        );
    }

    /// `unlock_auth_key` on disk, as a verification leaves it.
    fn write_unlock_auth_key(dir: &Path) {
        let paths = crate::paths::CredPaths::in_dir(dir);
        crate::memory::device_keys::DeviceKeys::generate()
            .unlock_auth_key()
            .save_to(&paths.unlock_auth_key)
            .unwrap();
    }

    /// `cred/state.json` with no home recorded (a store from before homes).
    fn forget_home(dir: &Path) {
        let path = crate::paths::CredPaths::in_dir(dir).trust;
        let mut trust: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        trust.as_object_mut().unwrap().remove("home_astation");
        crate::paths::write_test_file(&path, trust.to_string());
    }

    #[test]
    fn the_running_agent_adds_what_to_do() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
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
        let waiting = StubAgent {
            escrowed: false,
            ..StubAgent::new(true)
        };
        assert_eq!(
            gather_with(&src, Some(&waiting)).credentials.value,
            "unlocked (storage key not yet held by Astation; run atem cred unlock)"
        );
        // Unlocked keys need no reset note.
        assert!(
            gather_with(&src, Some(&StubAgent::new(true)))
                .notes
                .is_empty()
        );
    }

    // ── The home Astation before the custody upgrade ──

    use crate::session_protocol::membership::r9log::{MAC, TestLog};

    /// `cred/state.json` verified with `home`, this device's home Astation,
    /// pinned with `sign_pub` (its `astation_sign_pub`).
    fn write_home(dir: &Path, home: &str, sign_pub: &[u8]) {
        use base64::Engine as _;
        let pinned = AstationTrust {
            astation_sign_pub: base64::engine::general_purpose::STANDARD.encode(sign_pub),
            ..pin("MN3H-A74N-FJE4")
        };
        let store = serde_json::json!({
            "version": 1,
            "home_astation": home,
            "astations": {home: pinned},
        });
        crate::paths::write_test_file(&CredPaths::in_dir(dir).trust, store.to_string());
    }

    /// A list whose genesis is the Mac (P-256), with this host's
    /// `add_host` (`host-s`, generation 1): seq 2.
    fn home_log() -> TestLog {
        use crate::session_protocol::membership::r9log::secret;
        let mut log = TestLog::genesis("acct-s", &secret("s astation"));
        log.add_host("host-s", 1, &secret("s host"));
        log
    }

    /// `log` pinned for this host, as a verification leaves it.
    fn pin_log(dir: &Path, log: &TestLog) {
        use crate::session_protocol::membership::r9log::secret;
        use crate::session_protocol::membership::{HostPin, MembershipHost};
        let journal = crate::runtime::state_dir(dir).join("journal");
        crate::session_protocol::membership::store::private_dir(&journal).unwrap();
        let pin = HostPin {
            host_id: "host-s".into(),
            host_trust_gen: 1,
        };
        let pairing = ProfilePaths::in_dir(dir).pairing;
        MembershipHost::pin(&pairing, &journal, &pin, &log.log, &secret("s host")).unwrap();
    }

    /// `device`'s `auth_key` in `log`, its bytes.
    fn auth_key(log: &TestLog, device: &str) -> Vec<u8> {
        log.log
            .member(device)
            .unwrap()
            .member
            .auth_key
            .as_bytes()
            .to_vec()
    }

    fn home_value(dir: &Path) -> String {
        report(dir).home.expect("a Home Astation line").value
    }

    /// e2e-encryption.md "Unlock custody (#234)", "The cutover": before the
    /// upgrade `atem status` names the host's home Astation, whether it is
    /// the paired one, and its standing at the committed head. A P-256
    /// custodian there can unlock the host after the upgrade. The line
    /// comes after `Device list:`.
    #[test]
    fn the_home_line_names_a_p256_custodian_home() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        let log = home_log();
        write_home(dir.path(), ASTATION, &auth_key(&log, MAC));
        pin_log(dir.path(), &log);
        let report = report(dir.path());
        let line = "astation-1 (the paired Astation; at seq 2): a custodian: it can unlock this host after the custody upgrade";
        assert_eq!(report.home.as_ref().unwrap().value, line);
        let text = render(&report);
        let device_list = text.find("\nDevice list:    pinned at seq 2").unwrap();
        let home = text.find(&format!("\nHome Astation:  {line}\n")).unwrap();
        assert!(device_list < home, "{text}");
        // The home need not be the list's genesis: any P-256 manager in
        // effect is a custodian.
        let mut log = home_log();
        log.add_native("dev-phone", &["control", "manage", "view"]);
        write_home(dir.path(), ASTATION, &auth_key(&log, "dev-phone"));
        pin_log(dir.path(), &log);
        assert_eq!(
            home_value(dir.path()),
            "astation-1 (the paired Astation; at seq 3): a custodian: it can unlock this host after the custody upgrade"
        );
    }

    /// A home pinned with an Ed25519 key that is a manager in the list
    /// is no custodian: only P-256 managers are. The pinned key is set to
    /// an Ed25519 one here: every verification today pins a P-256 key
    /// (`verify_astation`), so a real home's key matches only a P-256
    /// member, and a home whose device-list key isn't its ceremony key
    /// shows `not in the list` instead. No later list changes a key: no
    /// "behind" hint.
    #[test]
    fn an_ed25519_home_would_need_the_reset() {
        use crate::session_protocol::membership::r9log::secret;
        use atem_client::membership::entry::{Action, Member, MemberKind, Role};
        use atem_client::{Alg, KeyId, KeyProvider, PublicKey};
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        let mut log = home_log();
        let desk = ed25519_dalek::SigningKey::from_bytes(&secret("desk auth"))
            .verifying_key()
            .to_bytes();
        log.keys
            .insert_x25519(KeyId::new("desk enc"), &secret("desk enc"));
        let enc_key = log.keys.public_key(&KeyId::new("desk enc")).unwrap();
        log.append(
            MAC,
            Action::Add {
                member: Member {
                    device_id: "dev-desk".into(),
                    auth_key: PublicKey::new(Alg::Ed25519, &desk).unwrap(),
                    kind: MemberKind::Native {
                        enc_key,
                        roles: [Role::Control, Role::Manage, Role::View].into(),
                    },
                },
            },
        );
        write_home(dir.path(), ASTATION, &desk);
        pin_log(dir.path(), &log);
        assert_eq!(
            home_value(dir.path()),
            "astation-1 (the paired Astation; at seq 3): a manager with an Ed25519 key: its v2 grant would be refused; this host would need the reset"
        );
    }

    /// A home demoted (no `manage`) or removed at the committed head is no
    /// custodian; nor is one whose key no member has. The committed list
    /// may be behind: the line says to let it catch up first, and that only
    /// a list that caught up makes the reset the answer.
    #[test]
    fn a_demoted_removed_or_absent_home_would_need_the_reset() {
        for (case, standing) in [
            ("demoted", "not a manager"),
            ("removed", "removed"),
            ("absent", "not in the list"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            write_paired(dir.path(), ASTATION, later());
            let mut log = home_log();
            log.add_native("dev-phone", &["control", "manage", "view"]);
            let mut home = auth_key(&log, "dev-phone");
            match case {
                "demoted" => {
                    log.set_native_roles("dev-phone", &["control", "view"]);
                }
                "removed" => {
                    log.remove("dev-phone");
                }
                _ => {
                    use crate::session_protocol::membership::r9log::secret;
                    let elsewhere = TestLog::genesis("acct-x", &secret("elsewhere"));
                    home = auth_key(&elsewhere, MAC);
                }
            }
            write_home(dir.path(), ASTATION, &home);
            pin_log(dir.path(), &log);
            let seq = log.log.head().seq;
            assert_eq!(
                home_value(dir.path()),
                format!("astation-1 (the paired Astation; at seq {seq}): {standing}: {BEHIND}"),
                "{case}"
            );
        }
    }

    /// The standings no Astation should have, named all the same: a
    /// service, a `recovery_add` still pending at the committed head (it
    /// takes effect only once Atem's runtime records it), and a vetoed one.
    #[test]
    fn a_service_pending_or_cancelled_home_is_no_custodian() {
        let expires = (crate::credentials::now_secs() + 86_400) * 1000;
        let service = format!("a service, not a manager: {BEHIND}");
        let cancelled = format!("a cancelled recovery, never a member: {BEHIND}");
        for (case, standing, seq) in [
            ("service", service.as_str(), 3),
            (
                "pending",
                "a recovery still pending, not yet a custodian: its v2 grant would be refused until it takes effect, which Atem's runtime records; check again then",
                3,
            ),
            ("cancelled", cancelled.as_str(), 4),
        ] {
            let dir = tempfile::tempdir().unwrap();
            write_paired(dir.path(), ASTATION, later());
            let mut log = home_log();
            let device = match case {
                "service" => {
                    log.add_service("svc-1", &["host-s"], None, &["view"], expires);
                    "svc-1"
                }
                _ => {
                    log.recovery_add("dev-new");
                    "dev-new"
                }
            };
            let key = auth_key(&log, device);
            if case == "cancelled" {
                use atem_client::membership::entry::Action;
                let target = log.entries.last().unwrap().hash();
                log.append(MAC, Action::RecoveryVeto { target });
            }
            write_home(dir.path(), ASTATION, &key);
            pin_log(dir.path(), &log);
            assert_eq!(
                home_value(dir.path()),
                format!("astation-1 (the paired Astation; at seq {seq}): {standing}"),
                "{case}"
            );
        }
    }

    /// No device list pinned: the unlock after the upgrade goes through
    /// the home's branch, then pins one; on a host that froze on a list
    /// before, that pin is refused.
    #[test]
    fn a_home_with_no_device_list_pinned() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        write_home(dir.path(), ASTATION, &auth_key(&home_log(), MAC));
        assert_eq!(
            home_value(dir.path()),
            "astation-1 (the paired Astation): no device list pinned: the unlock after the upgrade pins one"
        );
        let pairing = ProfilePaths::in_dir(dir.path()).pairing;
        std::fs::write(
            &pairing.frozen_genesis,
            format!(r#"{{"genesis":["{}"]}}"#, "ab".repeat(32)),
        )
        .unwrap();
        assert_eq!(
            home_value(dir.path()),
            "astation-1 (the paired Astation): no device list pinned, and this host froze on a device list before, so the unlock after the upgrade can't pin one here (atem pair verify says what to do)"
        );
    }

    /// The home's first unlock after the upgrade goes on the paired
    /// Astation's link (the home's branch): a home that isn't the paired
    /// Astation is named so.
    #[test]
    fn a_home_that_isnt_the_paired_astation_is_named_so() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), "astation-2", later());
        let log = home_log();
        write_home(dir.path(), ASTATION, &auth_key(&log, MAC));
        assert_eq!(
            home_value(dir.path()),
            "astation-1 (not the paired Astation, astation-2): no device list pinned: the unlock after the upgrade pins one, but the home answers it only as the paired Astation"
        );
        pin_log(dir.path(), &log);
        assert_eq!(
            home_value(dir.path()),
            "astation-1 (not the paired Astation, astation-2; at seq 2): a custodian: it can unlock this host after the custody upgrade, the first time only as the paired Astation"
        );
        // Not a custodian: nothing more to say.
        let mut log = home_log();
        log.add_native("dev-phone", &["view"]);
        write_home(dir.path(), ASTATION, &auth_key(&log, "dev-phone"));
        pin_log(dir.path(), &log);
        assert_eq!(
            home_value(dir.path()),
            format!(
                "astation-1 (not the paired Astation, astation-2; at seq 3): not a manager: {BEHIND}"
            )
        );
        // No pairing at all (an unfinished one is none).
        let dir = tempfile::tempdir().unwrap();
        crate::pairing::tests::set_session(dir.path(), ASTATION, "s", "t");
        write_home(dir.path(), ASTATION, &auth_key(&home_log(), MAC));
        assert_eq!(
            home_value(dir.path()),
            "astation-1 (no Astation paired): no device list pinned: the unlock after the upgrade pins one, but the home answers it only as the paired Astation"
        );
    }

    /// plan-fixes, rows 6 and 10: a host whose `atem_id` is outside the
    /// device list's id rule (a non-ASCII host name, atem-identity.md)
    /// can't pin a list or join custody under that rule, and a reset keeps
    /// the same id (`atem_id` is frozen in config.toml). Said as a fact,
    /// with no way out offered: how to support such a host is the owner's
    /// open question (#234).
    #[test]
    fn a_non_ascii_atem_id_can_never_pin_a_list() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        write_home(dir.path(), ASTATION, &auth_key(&home_log(), MAC));
        let config = ProfilePaths::in_dir(dir.path()).config;
        crate::paths::write_test_file(&config, "atem_id = \"私のパソコン端末-e29b-550e8400\"\n");
        assert_eq!(
            home_value(dir.path()),
            "astation-1 (the paired Astation): no device list pinned, and this host's id 私のパソコン端末-e29b-550e8400 is outside the device list's id rule (1–128 bytes of [A-Za-z0-9._:-]), so under that rule it can't pin a list or join custody; setting the host up again keeps the same id. How to support such a host is an open question for the owner (#234)"
        );
        // An id inside the rule (an older id with no separator too).
        crate::paths::write_test_file(&config, "atem_id = \"Geniedc1649f-956631ec\"\n");
        assert_eq!(
            home_value(dir.path()),
            "astation-1 (the paired Astation): no device list pinned: the unlock after the upgrade pins one"
        );
    }

    /// No home recorded (unverified): no line. A list that can't judge (held,
    /// frozen, damaged, or files without the list) leaves the standing
    /// unknown, saying why; a home that revoked this device, or no longer
    /// verifies it, unlocks nothing. Read only.
    #[test]
    fn the_home_line_needs_a_home_and_a_list_that_reads() {
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        assert_eq!(report(dir.path()).home, None);
        write_trust(dir.path(), None, None);
        assert_eq!(report(dir.path()).home, None);
        assert!(!render(&report(dir.path())).contains("Home Astation"));

        let log = home_log();
        write_home(dir.path(), ASTATION, &auth_key(&log, MAC));
        pin_log(dir.path(), &log);
        let pairing = ProfilePaths::in_dir(dir.path()).pairing;
        std::fs::write(&pairing.fault, b"{}").unwrap();
        assert_eq!(
            home_value(dir.path()),
            "astation-1 (the paired Astation): unknown (the device list is held (a device-list write fault is recorded); a managing device reconciles it when it connects)"
        );
        std::fs::remove_file(&pairing.fault).unwrap();
        std::fs::write(&pairing.freeze, b"{}").unwrap();
        let value = home_value(dir.path());
        assert!(
            value.starts_with(
                "astation-1 (the paired Astation): unknown (the device list is frozen"
            ),
            "{value}"
        );
        std::fs::remove_file(&pairing.freeze).unwrap();
        std::fs::remove_file(&pairing.membership).unwrap();
        assert_eq!(
            home_value(dir.path()),
            "astation-1 (the paired Astation): unknown (device-list files without the list; re-pair this host: atem unpair, then atem pair)"
        );
        crate::paths::write_test_file(&pairing.membership, b"{not json");
        let value = home_value(dir.path());
        assert!(
            value.starts_with(
                "astation-1 (the paired Astation): unknown (the device list failed to open ("
            ),
            "{value}"
        );

        // A pinned key that doesn't read.
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        write_trust(dir.path(), Some(ASTATION), None);
        pin_log(dir.path(), &log);
        assert_eq!(
            home_value(dir.path()),
            "astation-1 (the paired Astation): unknown (its pinned signing key doesn't read)"
        );

        // Revoked by the home; a home no longer verified.
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        write_trust(dir.path(), Some(ASTATION), Some(ASTATION));
        assert_eq!(
            home_value(dir.path()),
            "astation-1 (the paired Astation): revoked this device, so its keys can't be unlocked"
        );
        let state = serde_json::json!({"version": 1, "home_astation": ASTATION});
        crate::paths::write_test_file(&CredPaths::in_dir(dir.path()).trust, state.to_string());
        assert_eq!(
            home_value(dir.path()),
            "astation-1 (the paired Astation): no longer verifies this device, so its keys can't be unlocked"
        );

        // Read only.
        let dir = tempfile::tempdir().unwrap();
        write_paired(dir.path(), ASTATION, later());
        write_home(dir.path(), ASTATION, &auth_key(&log, MAC));
        pin_log(dir.path(), &log);
        let before = snapshot(dir.path());
        assert!(text(&Sources::in_dir(dir.path())).contains("Home Astation:  astation-1 ("));
        assert_eq!(snapshot(dir.path()), before);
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
            self_tags: vec![],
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

    const NO_PIN: &str = "not authorized (no device list pinned; Atem serves remote sessions only over r9: run atem pair verify)";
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
        for state in ["open", "held", "frozen", "paused"] {
            assert_eq!(lines(&running(with(state)))[0], PINNED, "{state}");
        }
        assert_eq!(lines(&running(with("failed")))[0], LIST_FAILED);
        assert_eq!(lines(&running(connected(Transport::Local)))[0], NO_PIN);
    }

    /// A device list that failed to open is no missing pin: the runtime
    /// refuses an r8 `hello` naming a device list, and `atem pair verify`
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
            matches!(&found, Look::Running { welcome, status: None } if welcome.build == "0.7.1+1"),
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
        write_paired(dir.path(), ASTATION, later());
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

    /// Review M7: `Agent hosting:` says why `runtime.toml` doesn't load, in
    /// the runtime's own words; nothing without the file or once it loads.
    #[test]
    fn the_hosting_line_says_why_runtime_toml_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(report(dir.path()).hosting, None, "no file");
        let file = dir.path().join(crate::runtime::host_work::CONFIG_FILE);
        std::fs::write(&file, "version = 1\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let line = report(dir.path()).hosting.unwrap();
        let Err(error) = crate::runtime::host_work::Config::load(dir.path()) else {
            panic!("version 1 loads");
        };
        assert_eq!(line.value, crate::runtime::host_work::refused_text(&error));
        assert!(
            line.value
                .starts_with("runtime.toml version 1 isn't supported"),
            "{}",
            line.value
        );
        assert!(
            line.value
                .ends_with("agent hosting is off until it is fixed (`atem runtime check`)")
        );
        let mut rendered = gather_with(&Sources::in_dir(dir.path()), None);
        rendered.notes.clear();
        assert!(render(&rendered).contains("\nAgent hosting:  runtime.toml version 1 "));
        std::fs::write(
            &file,
            format!(
                "version = {}\n[workspaces]\nroots = [\"~\"]\n",
                crate::runtime::host_work::CONFIG_VERSION
            ),
        )
        .unwrap();
        assert_eq!(report(dir.path()).hosting, None, "it loads");
    }
}
