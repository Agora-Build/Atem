//! `atem cred get` and `atem cred list` (e2e-encryption.md "Commands";
//! tier 2), and the `credentials` launch mode's entry
//! ([`resolve_anthropic`], [`preview_anthropic`], and [`refresh_key_at`]
//! for a launch and its session's refreshes, Claude Code's Anthropic
//! credential or Codex's OpenAI key).
//!
//! Step 1 of "Reading" is local ([`local`]): a pairing, this device
//! verified with the paired Astation (`cred/state.json`), and the pinned
//! device list as committed (`pairing/membership.json`; held, frozen or
//! faulted fails closed): any of them missing is exit 5. Then the cred
//! agent: running, of a build that serves the credential ops (`"creds":
//! 1`; an older one is exit 1), and unlocked. Locked or not running, `get`
//! asks for an unlock only from a terminal outside any agent session (stdin
//! and stdout terminals, and the runtime's check that no agent is in the
//! caller's process ancestry, the one `atem task` gets); anywhere else it
//! exits 4 at once, asking nothing. `list` and the launch mode never ask.
//!
//! The value goes to stdout only (a newline after it only when stdout is a
//! terminal); every message to stderr. Nothing here logs a value or keeps
//! it on disk. The Station is reached first: `GET device` is taken before
//! the agent is asked, so a read that can't fetch asks for no unlock.
use std::io::{IsTerminal, Write};
use std::path::Path;
use std::sync::Arc;

use atem_client::credentials::verify::Device;
use atem_client::credentials::{RefKind, Reference, RefusalClass, Scope};
use atem_client::membership::Membership;
use base64::{Engine, engine::general_purpose::STANDARD};

use super::Exit;
use super::read::{
    Failure, KeptRows, KeyFamily, LaunchRefusal, Previewed, Reader, Resolved, scope_words,
};
use super::station::{CredStation, DeviceView, HttpStation, NameView, RowView, StationError};
use crate::memory::cred_agent::CredAgentApi;
use crate::memory::cred_keys::CRED_LOCKED;
use crate::memory::statements::SignedWire;
use crate::memory::trust::TrustStore;

/// Which scopes a command reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    /// The current repository's project (its `origin` remote), then global.
    Current,
    /// `--project <key|short-name>`: that project, then global.
    Project(String),
    /// `--global`: global only.
    Global,
}

/// What a read needs from this host, all local (step 1 of "Reading").
pub struct Local {
    pub list: Membership,
    pub device: Device,
    /// The cred directory: the floor (`cred/cred_floors.json`, under
    /// `state.lock`) and the project keys this host can name
    /// (`cred/project_names.json`).
    pub cred: crate::paths::CredPaths,
}

fn not_ready(detail: impl Into<String>) -> Failure {
    Failure::new(5, "cred_unavailable", detail)
}

/// The pairing and its valid session (exit 5 without one).
fn paired(src: &crate::profile::Sources) -> Result<crate::auth::PairedSession, Failure> {
    crate::auth::pairing_session_in(src).map_err(|_| {
        not_ready(crate::auth::pairing_gate_message_for(
            "atem cred",
            crate::records::PairingRecord::load(&src.paths.pairing)
                .ok()
                .flatten()
                .is_some(),
        ))
    })
}

/// Step 1: the pairing, this device verified with the paired Astation, and
/// the committed device list (exit 5, naming what is missing).
pub fn local(src: &crate::profile::Sources) -> Result<Local, Failure> {
    let paired = paired(src)?;
    let trust = TrustStore::load_from(&src.paths.cred.trust)
        .map_err(|e| not_ready(format!("this device's verification can't be read: {e:#}")))?;
    if let Some(revoked) = trust.revoked()
        && revoked.astation_id == paired.astation_id
    {
        return Err(not_ready(format!(
            "this device was revoked by Astation {}; run `atem unpair`, then `atem pair`",
            revoked.astation_id
        )));
    }
    let entry = trust
        .verified(&paired.astation_id)
        .ok_or_else(|| not_ready("this device isn't verified (run `atem pair verify`)"))?;
    let list = crate::session_protocol::membership::committed_list(&src.paths.pairing)
        .map_err(|refused| not_ready(refused.text))?;
    if list.account_id() != entry.data_account {
        return Err(not_ready(
            "the pinned device list is another account's than this device's verification; run `atem pair verify`",
        ));
    }
    let device_pub: [u8; 32] = STANDARD
        .decode(&entry.device_pub)
        .ok()
        .and_then(|k| k.try_into().ok())
        .ok_or_else(|| not_ready("this device's verified device key can't be read"))?;
    Ok(Local {
        list,
        device: Device {
            device_id: entry.device_id.clone(),
            device_pub,
        },
        cred: src.paths.cred.clone(),
    })
}

/// A usage error: exit 1, nothing read.
fn usage(detail: impl Into<String>) -> Failure {
    Failure::new(1, "usage", detail)
}

/// The project key `--project` names: a `local:` key (no repo scope),
/// a remote (`git@…`, `https://…`), a key (`host/owner/repo`, matched
/// case-insensitively: only its lowercase canonical form is ever hashed),
/// or a short name (`dialf`) that exactly one project this host knows ends
/// with (`cred/project_names.json`'s, and the current repository's).
pub fn project_key(raw: &str, local: &Local, cwd: Option<&Path>) -> Result<String, Failure> {
    let raw = raw.trim();
    if raw.starts_with("local:") {
        return Ok(raw.into());
    }
    if let Some(key) = atem_client::project::project_key_of_remote(raw) {
        return Ok(key);
    }
    if raw.contains('/') {
        return crate::memory::credential_projects::canonical_project(raw)
            .ok_or_else(|| usage(format!("{raw:?} isn't a project key (host/owner/repo)")));
    }
    let names = crate::memory::project_names::ProjectNames::load_from(&local.cred.project_names)
        .map(|n| n.projects(local.list.account_id()))
        .unwrap_or_default();
    let mut known: Vec<String> = names
        .into_iter()
        .chain(
            cwd.and_then(crate::memory::project::detect_repo)
                .map(|r| r.key),
        )
        .filter(|key| !key.starts_with("local:"))
        .filter(|key| crate::memory::project::display_name(key).eq_ignore_ascii_case(raw))
        .collect();
    known.sort();
    known.dedup();
    match known.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err(usage(format!(
            "no project named {raw} is known here; pass its key (host/owner/repo)"
        ))),
        several => Err(usage(format!(
            "several projects are named {raw} ({}); pass the key",
            several.join(", ")
        ))),
    }
}

/// The scopes `choice` reads, in order (`Scope::read_order`).
pub fn order(choice: &Choice, local: &Local, cwd: Option<&Path>) -> Result<Vec<Scope>, Failure> {
    let project = match choice {
        Choice::Global => return Ok(vec![Scope::Global]),
        Choice::Current => cwd
            .and_then(crate::memory::project::detect_repo)
            .map(|repo| repo.key),
        Choice::Project(raw) => Some(project_key(raw, local, cwd)?),
    };
    Scope::read_order(project.as_deref(), None, None).map_err(|r| usage(r.reason))
}

/// This user's running cred agent (none is started: a locked or absent one
/// is exit 4), checked against this build on every new connection.
fn running_agent() -> Option<Arc<dyn CredAgentApi>> {
    #[cfg(test)]
    {
        Some(crate::test_profile::agent())
    }
    #[cfg(all(unix, not(test)))]
    {
        let client = crate::memory::agent_socket::shared(
            crate::memory::agent_socket::CredAgentClient::existing_checked(),
        );
        let answers = client.answers();
        answers.then_some(client as Arc<dyn CredAgentApi>)
    }
    #[cfg(all(not(unix), not(test)))]
    {
        None
    }
}

fn locked(detail: &str) -> Failure {
    Failure::new(4, CRED_LOCKED, format!("{detail}; run `atem cred unlock`"))
}

/// The agent a read uses: running (else exit 4), answering (else exit 1),
/// serving the credential ops (an older build: exit 1, with what to do) and
/// unlocked (else exit 4).
pub fn ready(agent: Option<Arc<dyn CredAgentApi>>) -> Result<Arc<dyn CredAgentApi>, Failure> {
    let Some(agent) = agent else {
        return Err(locked(
            "the cred agent isn't running, so this device's keys are locked",
        ));
    };
    let status = match agent.status() {
        Ok(status) => status,
        // Gone meanwhile (a locked agent of another build the build check
        // stopped): not running.
        Err(_) if running_agent().is_none() => {
            return Err(locked(
                "the cred agent isn't running, so this device's keys are locked",
            ));
        }
        Err(error) => {
            return Err(Failure::unavailable(format!(
                "the cred agent didn't answer: {error:#}"
            )));
        }
    };
    if !status.unlocked {
        return Err(locked("this device's keys are locked"));
    }
    if !status.creds {
        return Err(Failure::unavailable(format!(
            "the running cred agent doesn't serve credentials. {}",
            crate::memory::cred_agent::OLDER_BUILD
        )));
    }
    Ok(agent)
}

/// The Station a read asks: the selected Station over HTTP
/// (`HttpStation`), at the origin the Station link uses
/// (`station_route::destination`: a saved selection, else
/// `astation_relay_url`), on the pairing's session, as this device
/// (`?id=`, its verified `atem_device_id`). In debug builds its stand-in
/// instead when `ATEM_TEST_CRED_STATION` names one. Blocking (it reads the
/// profile's files).
fn station(
    src: &crate::profile::Sources,
    local: &Local,
) -> Result<Box<dyn CredStation + Send>, Failure> {
    #[cfg(debug_assertions)]
    if let Some(path) = crate::runtime::test_hooks::cred_station() {
        return super::station::FileStation::open(&path)
            .map(|s| Box::new(s) as Box<dyn CredStation + Send>)
            .map_err(Failure::station);
    }
    let (base, session) = http_target(src)?;
    HttpStation::new(&base, &local.device.device_id, &session)
        .map(|s| Box::new(s) as Box<dyn CredStation + Send>)
        .map_err(Failure::station)
}

/// The selected Station's origin and the pairing's session.
fn http_target(
    src: &crate::profile::Sources,
) -> Result<(String, zeroize::Zeroizing<String>), Failure> {
    let paired = paired(src)?;
    // The relay `atem_id` the selection was made for (none stored: no
    // selection can be this host's, so `astation_relay_url`).
    let atem_id = src.config.atem_id.clone().unwrap_or_default();
    let base = crate::station_route::destination(src, &atem_id).map_err(|e| {
        Failure::station(StationError::new(format!(
            "the selected Station can't be read ({e:#})"
        )))
    })?;
    Ok((base, zeroize::Zeroizing::new(paired.session_id)))
}

/// One `HttpStation` kept across a runtime's `credentials` refreshes (its
/// runtime and its client's pooled TLS connection), made again when the
/// Station's origin, this device or the pairing's session changed. One
/// read at a time uses it (the reads of every session wait their turn).
#[derive(Default)]
pub struct StationCache(std::sync::Mutex<Option<CachedStation>>);

pub struct CachedStation {
    base: String,
    device_id: String,
    session: zeroize::Zeroizing<String>,
    station: HttpStation,
}

/// A Station whose first `GET device` was taken before the cred agent was
/// asked (`prepare`): the read's own first `GET device` is that answer,
/// every later request the Station's.
struct Probed {
    station: Box<dyn CredStation + Send>,
    first: std::sync::Mutex<Option<DeviceView>>,
}

impl CredStation for Probed {
    fn device(&self) -> Result<DeviceView, StationError> {
        if let Some(first) = self.first.lock().ok().and_then(|mut f| f.take()) {
            return Ok(first);
        }
        self.station.device()
    }

    fn manifests(
        &self,
        scopes: &[atem_client::encoding::Hash32],
    ) -> Result<std::collections::BTreeMap<[u8; 32], SignedWire>, StationError> {
        self.station.manifests(scopes)
    }

    fn row(
        &self,
        scope: &atem_client::encoding::Hash32,
        name: &atem_client::encoding::Hash32,
    ) -> Result<Option<RowView>, StationError> {
        self.station.row(scope, name)
    }

    fn names(
        &self,
        scope: &atem_client::encoding::Hash32,
        names: &[atem_client::encoding::Hash32],
    ) -> Result<std::collections::BTreeMap<[u8; 32], NameView>, StationError> {
        self.station.names(scope, names)
    }
}

/// Whether `get` may ask for an unlock here: stdin and stdout are
/// terminals (the runtime then refuses it inside an agent session).
fn may_ask_unlock() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// The unlock `get` asks from the owner's terminal: `atem cred unlock`'s
/// offline checks, then the unlock in `atem runtime`, refused there inside
/// an agent session; everything it prints goes to stderr.
async fn unlock(src: &crate::profile::Sources) -> Result<(), Failure> {
    let failed = |e: anyhow::Error| locked(&format!("the unlock didn't complete ({e:#})"));
    crate::memory::unlock::unlock_home(src).map_err(failed)?;
    crate::runtime::op_client::run_on_stderr(
        crate::runtime::protocol::OpKind::CredUnlock,
        crate::runtime::protocol::OpOptions {
            owner_only: true,
            ..Default::default()
        },
    )
    .await
    .map_err(failed)
}

async fn off_runtime<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, Failure> + Send + 'static,
) -> Result<T, Failure> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| Failure::unavailable(format!("the read didn't finish: {e}")))?
}

/// What `get` and `list` say on stderr for `failure`.
pub fn message(failure: &Failure, name: Option<&str>) -> String {
    let at = failure
        .scope
        .as_ref()
        .map(|s| format!("{}: ", scope_words(s)))
        .unwrap_or_default();
    match failure.exit {
        2 => format!(
            "{} not found in this repo or global",
            name.unwrap_or("the credential")
        ),
        3 => format!("no grant: {at}{}", failure.detail),
        6 => format!(
            "integrity failure ({}): {at}{}",
            failure.code, failure.detail
        ),
        _ => format!("{at}{}", failure.detail),
    }
}

fn exit(failure: Failure, name: Option<&str>) -> anyhow::Error {
    let message = format!("atem cred: {}", message(&failure, name));
    Exit {
        code: failure.exit,
        message,
    }
    .into()
}

/// Steps 1 and the agent, for `get` (which may ask for an unlock) and
/// `list` (which doesn't).
/// What a command's read needs: the local context, the scopes, the Station
/// and the agent.
type Prepared = (
    Local,
    Vec<Scope>,
    Box<dyn CredStation + Send>,
    Arc<dyn CredAgentApi>,
);

async fn prepare(choice: Choice, ask_unlock: bool) -> Result<Prepared, Failure> {
    let src = crate::profile::Sources::current()
        .map_err(|e| not_ready(format!("the atem config can't be read: {e:#}")))?;
    let (local, order, station) = {
        let src = src.clone();
        off_runtime(move || {
            let local = local(&src)?;
            let cwd = std::env::current_dir().ok();
            let order = order(&choice, &local, cwd.as_deref())?;
            // The Station before the agent: its `GET device` now, so a read
            // that can't fetch (no answer, a refusal) never asks for an
            // unlock (exit 1, nothing asked).
            let station = station(&src, &local)?;
            let first = station.device().map_err(Failure::station)?;
            let station: Box<dyn CredStation + Send> = Box::new(Probed {
                station,
                first: std::sync::Mutex::new(Some(first)),
            });
            Ok((local, order, station))
        })
        .await?
    };
    let agent = match off_runtime(|| ready(running_agent())).await {
        Err(failure) if failure.exit == 4 && ask_unlock && may_ask_unlock() => {
            unlock(&src).await?;
            off_runtime(|| ready(running_agent())).await?
        }
        other => other?,
    };
    Ok((local, order, station, agent))
}

/// `atem cred get NAME [--project …|--global]`: the value on stdout, or
/// the design's exit code with the reason on stderr.
pub async fn get(name: String, choice: Choice) -> anyhow::Result<()> {
    // A named value's name only: a connection and the list of names hold
    // no value to print.
    if !Reference::parse(&name).is_ok_and(|r| r.kind() == RefKind::Value) {
        return Err(exit(
            usage(format!(
                "{name:?} isn't a credential name ([A-Za-z0-9][A-Za-z0-9._-]{{0,63}})"
            )),
            Some(&name),
        ));
    }
    let read = {
        let name = name.clone();
        async move {
            let (local, order, station, agent) = prepare(choice, true).await?;
            off_runtime(move || {
                Reader {
                    list: &local.list,
                    device: &local.device,
                    cred: &local.cred,
                    station: station.as_ref(),
                    agent: agent.as_ref(),
                }
                .get(&order, &name)
            })
            .await
        }
    };
    let found = read.await.map_err(|f| exit(f, Some(&name)))?;
    // The value exactly; a newline after it only on a terminal, so `> file`
    // and a pipe get its very bytes.
    let terminal = std::io::stdout().is_terminal();
    let mut out = std::io::stdout().lock();
    out.write_all(found.value.as_bytes())
        .and_then(|()| {
            if terminal {
                out.write_all(b"\n")
            } else {
                Ok(())
            }
        })
        .and_then(|()| out.flush())
        .map_err(|e| {
            anyhow::Error::new(Exit {
                code: 1,
                message: format!("atem cred: the value couldn't be written to stdout: {e}"),
            })
        })?;
    Ok(())
}

/// `atem cred list [--all]`: each credential's name, scope and version;
/// never a value.
pub async fn list(all: bool) -> anyhow::Result<()> {
    let read = async move {
        let (local, order, station, agent) = prepare(Choice::Current, false).await?;
        off_runtime(move || {
            let reader = Reader {
                list: &local.list,
                device: &local.device,
                cred: &local.cred,
                station: station.as_ref(),
                agent: agent.as_ref(),
            };
            if !all {
                return reader.list(&order);
            }
            let mut known = vec![Scope::Global];
            let names =
                crate::memory::project_names::ProjectNames::load_from(&local.cred.project_names)
                    .map(|n| n.projects(local.list.account_id()))
                    .unwrap_or_default();
            for key in order.iter().filter_map(repo_of).chain(names) {
                if let Ok(scope) = Scope::repo(&key)
                    && !known.contains(&scope)
                {
                    known.push(scope);
                }
            }
            reader.list_all(&known)
        })
        .await
    };
    let scopes = read.await.map_err(|f| exit(f, None))?;
    let mut rows = Vec::new();
    for listed in &scopes {
        let scope = match &listed.scope {
            Some(scope) => scope.id().unwrap_or("global").to_string(),
            None => format!(
                "(a scope not known here: {}…)",
                &listed.scope_hmac.to_hex()[..8]
            ),
        };
        match &listed.names {
            None => eprintln!("atem cred: {scope}: not granted to this device"),
            Some(names) => {
                for entry in names {
                    rows.push((entry.name.clone(), scope.clone(), entry.version));
                }
            }
        }
    }
    if rows.is_empty() {
        eprintln!("atem cred: no credentials");
        return Ok(());
    }
    let width = rows.iter().map(|r| r.0.len()).max().unwrap_or(0).max(4);
    let scope_width = rows.iter().map(|r| r.1.len()).max().unwrap_or(0).max(5);
    println!("{:<width$}  {:<scope_width$}  VERSION", "NAME", "SCOPE");
    for (name, scope, version) in rows {
        println!("{name:<width$}  {scope:<scope_width$}  {version}");
    }
    Ok(())
}

fn repo_of(scope: &Scope) -> Option<String> {
    match scope {
        Scope::Repo(key) => Some(key.clone()),
        _ => None,
    }
}

/// The launch's read (blocking): step 1 for this profile, the agent
/// (never an unlock: a locked or absent one is `cred_locked` at once,
/// #236 question 5), the scopes of `project_key` (the launch's project, as
/// `atem_client::project` makes it: a `local:` key or none reads global
/// only).
fn launch_reader<T>(
    src: &crate::profile::Sources,
    project_key: Option<&str>,
    read: impl FnOnce(&Reader<'_>, &[Scope]) -> Result<T, LaunchRefusal>,
) -> Result<T, LaunchRefusal> {
    let local = local(src)?;
    let order = Scope::read_order(project_key, None, None).map_err(|r| {
        LaunchRefusal::from(Failure::new(
            1,
            RefusalClass::Malformed.code(),
            format!("the launch's project key: {}", r.reason),
        ))
    })?;
    let station = station(src, &local)?;
    let agent = ready(running_agent())?;
    read(
        &Reader {
            list: &local.list,
            device: &local.device,
            cred: &local.cred,
            station: station.as_ref(),
            agent: agent.as_ref(),
        },
        &order,
    )
}

/// The `credentials` launch mode's credential for a launch in `project_key`
/// ("The `credentials` launch mode"; `Reader::resolve_anthropic`), for the
/// launch to call before its spawn (blocking; never asks for an unlock).
/// The launch mode itself calls [`refresh_key_at`], which keeps the rows
/// for its session's refreshes.
#[allow(
    dead_code,
    reason = "the read path's entry for a caller that keeps no rows"
)]
pub fn resolve_anthropic(
    src: &crate::profile::Sources,
    project_key: Option<&str>,
) -> Result<Resolved, LaunchRefusal> {
    launch_reader(src, project_key, |reader, order| {
        reader.resolve_anthropic(order)
    })
}

/// The `credentials` launch mode's resolution of `family`'s key with the
/// rows `kept` kept (`Reader::refresh_key`: Claude Code's Anthropic
/// credential, or Codex's OpenAI key): the launch's first one (`kept`
/// empty) and each refresh of its session (blocking; never asks for an
/// unlock), step 1 (`local`) taken by the caller, the Station from `cache`
/// (in debug builds `ATEM_TEST_CRED_STATION`'s stand-in instead,
/// uncached).
#[cfg_attr(test, allow(dead_code))]
pub fn refresh_key_at(
    src: &crate::profile::Sources,
    local: &Local,
    family: KeyFamily,
    project_key: Option<&str>,
    kept: &mut KeptRows,
    cache: &StationCache,
) -> Result<Resolved, LaunchRefusal> {
    let order = Scope::read_order(project_key, None, None).map_err(|r| {
        LaunchRefusal::from(Failure::new(
            1,
            RefusalClass::Malformed.code(),
            format!("the launch's project key: {}", r.reason),
        ))
    })?;
    // The cred agent first: a locked or stopped one is `cred_locked` before
    // anything else is set up (a refresh that failed on the Station's
    // address first would only answer `cred_unavailable`).
    let agent = ready(running_agent())?;
    let read =
        |station: &dyn CredStation, kept: &mut KeptRows| -> Result<Resolved, LaunchRefusal> {
            Reader {
                list: &local.list,
                device: &local.device,
                cred: &local.cred,
                station,
                agent: agent.as_ref(),
            }
            .refresh_key(family, &order, kept)
        };
    #[cfg(debug_assertions)]
    if crate::runtime::test_hooks::cred_station().is_some() {
        let station = station(src, local)?;
        return read(station.as_ref(), kept);
    }
    let (base, session) = http_target(src)?;
    let mut slot = cache.0.lock().unwrap_or_else(|e| e.into_inner());
    let current = slot.as_ref().is_some_and(|c| {
        c.base == base && c.device_id == local.device.device_id && *c.session == *session
    });
    if !current {
        let station =
            HttpStation::new(&base, &local.device.device_id, &session).map_err(Failure::station)?;
        *slot = Some(CachedStation {
            base,
            device_id: local.device.device_id.clone(),
            session,
            station,
        });
    }
    let cached = slot.as_ref().expect("made above");
    read(&cached.station, kept)
}

/// The launch sheet's preview (`Reader::preview_anthropic`): manifests
/// only, no value read. Not asked over the wire yet (Astation's launch
/// sheets may: agent-auth.md §3).
#[allow(
    dead_code,
    reason = "no op asks for the preview yet (designs/agent-auth.md §3)"
)]
pub fn preview_anthropic(
    src: &crate::profile::Sources,
    project_key: Option<&str>,
) -> Result<Previewed, LaunchRefusal> {
    launch_reader(src, project_key, |reader, order| {
        reader.preview_anthropic(order)
    })
}
