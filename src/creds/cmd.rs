//! `atem cred get`, `atem cred list`, `atem cred default` and `atem cred
//! request` (designs/credentials.md "Lookup", "What an agent may do",
//! "Requests"), the reads of
//! `atem token` and `atem serv` ([`Lookups`]), and the `credentials` launch
//! mode's entry ([`refresh_key_at`], for a launch and its session's
//! refreshes: Claude Code's Anthropic credential or Codex's OpenAI key).
//! All need a pairing.
//!
//! Step 1 of "Reading" (e2e-encryption.md) is local ([`local`]): a pairing,
//! this device verified with the paired Astation (`cred/state.json`), and
//! the pinned device list as committed (`pairing/membership.json`; held,
//! frozen or faulted fails closed): any of them missing is exit 5. Then
//! where the command looks from (`place`: its session's place, else the
//! current folder's), and the cred agent: running, of a build that serves
//! the credential ops (an older one is exit 1), and open for the session the
//! command is in, or for everyone. Locked, or not running, `get` asks for an
//! unlock and waits for it: in an agent session for that session alone, from
//! a terminal outside any (stdin and stdout terminals) for the whole host
//! (the runtime tells which, by the caller's process ancestry); anywhere
//! else it exits 4 at once, asking nothing. The tokens' reads ask from a
//! terminal only; `list`, `default`, `request` and the launch mode never: the
//! first three use the list of names as this host last read it.
//!
//! The value goes to stdout only (a newline after it only when stdout is a
//! terminal); every message to stderr. Nothing here logs a value or keeps
//! it on disk. For `get` the Station is reached first: `GET device` is
//! taken before the agent is asked, so a read that can't fetch asks for no
//! unlock.
use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atem_client::account_key::SignedStatement;
use atem_client::credentials::list::Entry;
use atem_client::credentials::mcp;
use atem_client::credentials::request::why_ok;
use atem_client::credentials::verify::Device;
use atem_client::credentials::{CredRequest, NamesList, Reference, Scope};
use atem_client::membership::Membership;
use base64::{Engine, engine::general_purpose::STANDARD};
use zeroize::Zeroizing;

use super::Exit;
use super::names::{self, HostDefault, Level, Target};
use super::place::{self, Lookup, Told, UNTOLD, Words};
use super::read::{
    DENIED, Failure, Found, KeptRows, KeyFamily, LaunchRefusal, Reader, Resolved, Server, Take,
    Usable, is_denied, meant, servers_for,
};
use super::station::{CredStation, DeviceView, HttpStation, RowView, StationError};
use crate::memory::cred_agent::CredAgentApi;
use crate::memory::cred_keys::{CRED_LOCKED, OpenedContent, is_agora};
use crate::memory::repo_names::labels_here;
use crate::memory::statements::SignedWire;
use crate::memory::trust::TrustStore;
use crate::runtime::client::{Look, RuntimeClient};
use crate::runtime::session_group::{Caller, Place};

/// What a read needs from this host, all local (step 1 of "Reading").
pub struct Local {
    pub list: Membership,
    pub device: Device,
    /// The cred directory: the floor (`cred/cred_floors.json`) and what
    /// this host keeps of the names (`names`), under `state.lock`.
    pub cred: crate::paths::CredPaths,
}

impl Local {
    /// A read's inputs, from `place`.
    pub(super) fn reader<'a>(
        &'a self,
        station: &'a dyn CredStation,
        agent: &'a dyn CredAgentApi,
        place: &'a Place,
    ) -> Reader<'a> {
        Reader {
            list: &self.list,
            device: &self.device,
            cred: &self.cred,
            station,
            agent,
            place,
            denied: &[],
        }
    }

    pub(super) fn words<'a>(&'a self, place: &'a Place) -> Words<'a> {
        Words {
            list: &self.list,
            host_id: &self.device.device_id,
            place,
            labels: labels_here(&self.cred, &self.list, &self.device.device_id),
        }
    }

    /// The runtime's state directory in this profile.
    fn runtime_state(&self) -> PathBuf {
        crate::runtime::state_dir(self.cred.profile_dir())
    }

    /// Whether session `sid` runs: it is gone once its worker's record is.
    fn runs(&self, sid: &str) -> bool {
        crate::runtime::worker::record_path(&self.runtime_state(), sid).exists()
    }
}

fn not_ready(detail: impl Into<String>) -> Failure {
    Failure::new(5, "cred_unavailable", detail)
}

/// The pairing and its valid session (exit 5 without one).
fn paired(src: &crate::profile::Sources) -> Result<crate::auth::PairedSession, Failure> {
    crate::auth::pairing_session_in(src).map_err(|_| {
        not_ready(crate::auth::pairing_gate_message_for(
            "A credential",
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
        .ok_or_else(|| not_ready("this device isn't verified (run `atem pair`)"))?;
    let list = crate::session_protocol::membership::committed_list(&src.paths.pairing)
        .map_err(|refused| not_ready(refused.text))?;
    if list.account_id() != entry.data_account {
        return Err(not_ready(
            "the pinned device list is another account's than this device's verification; run `atem unpair`, then `atem pair`",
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

/// This user's running cred agent (none is started: a locked or absent one
/// is exit 4), checked against this build on every new connection.
fn running_agent() -> Option<Arc<dyn CredAgentApi>> {
    #[cfg(test)]
    {
        Some(crate::test_profile::agent())
    }
    #[cfg(not(test))]
    {
        let client = crate::memory::agent_socket::shared(
            crate::memory::agent_socket::CredAgentClient::existing_checked(),
        );
        let answers = client.answers();
        answers.then_some(client as Arc<dyn CredAgentApi>)
    }
}

fn locked(detail: &str) -> Failure {
    Failure::new(4, CRED_LOCKED, format!("{detail}; run `atem cred unlock`"))
}

/// The agent a read uses: running (else exit 4), answering (else exit 1),
/// of this build (another's: exit 1, with what to do) and
/// open for `session`, the one the command is in (else exit 4).
pub fn ready(
    agent: Option<Arc<dyn CredAgentApi>>,
    session: Option<&str>,
) -> Result<Arc<dyn CredAgentApi>, Failure> {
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
    if status.older_build {
        return Err(Failure::unavailable(format!(
            "the running cred agent doesn't serve credentials. {}",
            crate::memory::cred_agent::OLDER_BUILD
        )));
    }
    if !status.serves(session) {
        return Err(locked(
            "this device's keys are open for other sessions only",
        ));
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

/// This host's newest lock statement as the Station keeps it, if any
/// (`GET device`): what the runtime asks each time its Station link comes
/// up. Blocking.
#[cfg_attr(test, allow(dead_code))]
pub fn newest_lock() -> Result<Option<SignedStatement>, Failure> {
    let src = crate::profile::Sources::current()
        .map_err(|e| not_ready(format!("the atem config can't be read: {e:#}")))?;
    let view = station(&src, &local(&src)?)?
        .device()
        .map_err(Failure::station)?;
    view.lock
        .as_ref()
        .map(super::lock::statement_of)
        .transpose()
}

/// The agent tools, which this host keeps ([`Reader::tools`]), read with the
/// keys as they are now. Blocking.
#[cfg_attr(test, allow(dead_code))]
pub fn read_tools() -> Result<(), Failure> {
    let src = crate::profile::Sources::current()
        .map_err(|e| not_ready(format!("the atem config can't be read: {e:#}")))?;
    let local = local(&src)?;
    read_now(&src, &local, &Place::default(), |reader| reader.tools())
}

/// How long an agent's start waits for the agent tools.
const TOOLS_WAIT: Duration = Duration::from_secs(2);

/// [`read_tools`] before an agent starts, [`TOOLS_WAIT`] at most: whatever
/// comes of it, the agent has the copy this host keeps, and the runtime's own
/// read says why there is no newer one.
#[cfg_attr(test, allow(dead_code))]
pub fn read_tools_for_start() {
    let (tx, read) = std::sync::mpsc::channel();
    // Left to end by itself when it takes longer.
    std::thread::spawn(move || {
        let _ = tx.send(read_tools());
    });
    let _ = read.recv_timeout(TOOLS_WAIT);
}

/// The list of names, which this host keeps, and the credential of
/// `request`, which was just approved, read again: what the runtime does then.
/// Nothing comes of the value. Blocking.
#[cfg_attr(test, allow(dead_code))]
pub fn read_again(request: &CredRequest) -> Result<(), Failure> {
    let src = crate::profile::Sources::current()
        .map_err(|e| not_ready(format!("the atem config can't be read: {e:#}")))?;
    let local = local(&src)?;
    let place = Place {
        session: request.session_id.clone(),
        repo: request.repo.clone(),
        group: request.group_id.clone(),
    };
    let Lookup { place, order } = Lookup::from(place, &local)?;
    read_now(&src, &local, &place, |reader| {
        asked_for(reader, &order, &request.reference).map(drop)
    })
}

/// The credential a request asked for as `word`: a reference, or an App ID
/// ([`asked_as`]).
pub fn asked_for(reader: &Reader<'_>, order: &[Scope], word: &str) -> Result<Found, Failure> {
    match reader.find(order, word, &[], &Take::Content) {
        Err(failure) if failure.exit == 2 && is_app_id(word) => reader.of_app_id(Some(order), word),
        found => found,
    }
}

/// One read by `step` from `place`, with the keys as they are now: no unlock
/// is asked for. Blocking.
fn read_now<T>(
    src: &crate::profile::Sources,
    local: &Local,
    place: &Place,
    step: impl FnOnce(&Reader<'_>) -> Result<T, Failure>,
) -> Result<T, Failure> {
    let agent = ready(running_agent(), place.session.as_deref())?;
    let station = station(src, local)?;
    step(&local.reader(station.as_ref(), agent.as_ref(), place))
}

/// The values of the credentials `named` by variable in a launch's
/// environment, read from its `place` with the keys as they are now: named
/// values, and an Agora connection's App ID. A failure names the variable
/// it was for, the first when nothing could be read. Blocking.
#[cfg_attr(test, allow(dead_code))]
pub fn values_at(
    src: &crate::profile::Sources,
    local: &Local,
    place: &Place,
    named: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, Zeroizing<String>>, Failure> {
    let read = read_now(src, local, place, |reader| {
        let order = place.order(&local.device.device_id)?;
        Ok(values(reader, &order, &held_defaults(local)?, named))
    });
    read.unwrap_or_else(|failure| {
        let first = named.iter().next();
        Err(match first {
            Some(named) => failure_for(named, failure),
            None => failure,
        })
    })
}

/// The longest a launch waits for its MCP servers ([`servers_at`]): well
/// within what a terminal waits for a launch
/// (`runtime::commands::LAUNCH_WAIT`).
pub const SERVERS_WAIT: Duration = Duration::from_secs(5);

/// The MCP servers a session at `place` should get
/// (designs/credentials.md "MCP servers"), read with the keys as they are
/// now, each with its members or why it can't be had: after
/// [`SERVERS_WAIT`], those still unread too. When not even the list could be
/// read, those of the list this host last read, all with why. Blocking.
#[cfg_attr(test, allow(dead_code))]
pub fn servers_at(
    src: crate::profile::Sources,
    local: Local,
    place: &Result<Place, String>,
) -> Vec<Server> {
    let local = Arc::new(local);
    let host_id = &local.device.device_id;
    let read = match place {
        Ok(place) => place.order(host_id).and_then(|order| {
            let late = Failure::unavailable("the Station took too long");
            let so_far = Arc::new(Mutex::new(Vec::new()));
            let (tx, read) = std::sync::mpsc::channel();
            let (local, place) = (local.clone(), place.clone());
            let (servers, later) = (so_far.clone(), late.clone());
            // Left to end by itself when it takes longer.
            std::thread::spawn(move || {
                let _ = tx.send(read_now(&src, &local, &place, |reader| {
                    reader.servers(&order, &servers, &later)
                }));
            });
            let read = read.recv_timeout(SERVERS_WAIT);
            let servers = so_far.lock().unwrap_or_else(PoisonError::into_inner);
            match read {
                Ok(Err(failure)) => Err(failure),
                Err(_) if servers.is_empty() => Err(late),
                _ => Ok(servers.clone()),
            }
        }),
        Err(why) => Err(Failure::new(1, UNTOLD, why.as_str())),
    };
    read.unwrap_or_else(|failure| {
        let list = names::kept(&local.cred, local.list.account_id()).unwrap_or_default();
        servers_not_read(&list, host_id, place.as_ref().ok(), &failure)
    })
}

/// The MCP servers of `list`, none of which could be read (`failure`), that
/// are for `place` on the host `host_id`, or may be when it can't be told.
pub(super) fn servers_not_read(
    list: &NamesList,
    host_id: &str,
    place: Option<&Place>,
    failure: &Failure,
) -> Vec<Server> {
    let order = place.and_then(|place| place.order(host_id).ok());
    let may_be = |scope: &Scope| match (&order, scope) {
        (Some(order), scope) => order.contains(scope),
        (None, Scope::Host(id)) => id == host_id,
        (None, _) => true,
    };
    Server::unread(servers_for(list, may_be), failure)
}

/// `failure`, naming the variable and the credential it was for.
fn failure_for((var, word): (&String, &String), failure: Failure) -> Failure {
    Failure {
        detail: format!("{var}=credential:{word}: {}", failure.detail),
        ..failure
    }
}

/// [`values_at`] by `reader`.
pub(super) fn values(
    reader: &Reader<'_>,
    order: &[Scope],
    defaults: &[HostDefault],
    named: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, Zeroizing<String>>, Failure> {
    let value = |word: &str| {
        let found = reader.find(order, word, defaults, &Take::Content);
        let found = found.map_err(|failure| Failure {
            detail: message(&failure),
            ..failure
        })?;
        match (&found.content, found.app_id()) {
            (OpenedContent::Value(value), _) => Ok(value.clone()),
            (_, Some(app_id)) => Ok(app_id.to_string().into()),
            _ => Err(Failure::not_listed("a connection has no value to give")),
        }
    };
    let filled = |named: (&String, &String)| match value(named.1) {
        Ok(value) => Ok((named.0.clone(), value)),
        Err(failure) => Err(failure_for(named, failure)),
    };
    named.iter().map(filled).collect()
}

/// An App ID's form.
fn is_app_id(word: &str) -> bool {
    word.len() == 32 && word.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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
}

/// When a read on a locked host asks for an unlock, and waits for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskUnlock {
    Never,
    /// From a terminal.
    Terminal,
    /// In a session, for that session alone; outside one, from a terminal.
    Session,
}

impl AskUnlock {
    fn here(self, session: Option<&str>) -> bool {
        let terminal = || std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
        match self {
            AskUnlock::Never => false,
            AskUnlock::Session if session.is_some() => true,
            AskUnlock::Terminal | AskUnlock::Session => terminal(),
        }
    }
}

/// The unlock a read asks for, which is `atem cred unlock`'s: `session`'s,
/// the caller's, or the whole host's. Everything it prints goes to stderr.
async fn unlock(src: &crate::profile::Sources, session: Option<&str>) -> Result<(), Failure> {
    let failed = |e: anyhow::Error| match session {
        Some(_) => Failure::new(4, CRED_LOCKED, format!("this session got no unlock: {e:#}")),
        None => locked(&format!("the unlock didn't complete ({e:#})")),
    };
    crate::memory::unlock::unlock_home(src).map_err(failed)?;
    crate::runtime::op_client::run_on_stderr(crate::runtime::protocol::OpKind::CredUnlock)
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

/// What a command says on stderr for `failure` (designs/credentials.md
/// "Lookup", the table of exits).
pub fn message(failure: &Failure) -> String {
    let detail = &failure.detail;
    match failure.exit {
        2 => format!("No such credential: {detail}"),
        3 if failure.code == DENIED => format!("Denied: {detail}"),
        3 => format!("No access here: {detail}"),
        4 => format!("Locked: {detail}"),
        5 => format!("Not paired: {detail}"),
        6 => format!("integrity failure ({}): {detail}", failure.code),
        _ => detail.clone(),
    }
}

fn exit(failure: Failure) -> anyhow::Error {
    Exit::of("atem cred", &failure).into()
}

/// How one command looks credentials up: from the session it is in, asked of
/// the runtime (the running one, else one started here) until it could tell,
/// else from the current folder.
#[derive(Default)]
pub struct Lookups {
    caller: std::sync::OnceLock<Caller>,
}

/// The environment variable a server's command hands its background process
/// where it looks from ([`Caller`]): that process has left the session's
/// process tree, so the runtime can't tell.
pub const CALLER_ENV: &str = "ATEM_SERV_CALLER";

impl Lookups {
    /// A background server's: its command's ([`CALLER_ENV`]).
    pub fn handed() -> Self {
        let caller: Option<Caller> = std::env::var(CALLER_ENV)
            .ok()
            .and_then(|json| serde_json::from_str(&json).ok());
        Self {
            caller: caller.map(Into::into).unwrap_or_default(),
        }
    }

    /// Hands them to `server`, a background process that takes them with
    /// [`Lookups::handed`].
    pub fn hand_to(&self, server: &mut std::process::Command) {
        if let Some(json) = self
            .caller
            .get()
            .and_then(|caller| serde_json::to_string(caller).ok())
        {
            server.env(CALLER_ENV, json);
        }
    }

    /// Whether the command is in a session, or that isn't known: no read was
    /// made yet.
    pub fn in_session(&self) -> bool {
        self.caller.get().is_none_or(|c| c.place.is_some())
    }

    /// Whether the command is in a session, asked now.
    pub(super) async fn of_a_session(&self) -> Result<bool, Failure> {
        Ok(self.started().await?.2.place.is_some())
    }

    /// The caller, from `ask` until it could tell: one whose repo or group
    /// isn't known yet is asked for again at the next read.
    pub(super) async fn caller(
        &self,
        ask: impl Future<Output = Result<Caller, Failure>>,
    ) -> Result<Caller, Failure> {
        if let Some(caller) = self.caller.get() {
            return Ok(caller.clone());
        }
        let caller = ask.await?;
        if caller.untold.is_none() {
            let _ = self.caller.set(caller.clone());
        }
        Ok(caller)
    }

    /// Step 1, then where from. A session that ended (a server may outlive
    /// it) no longer counts: what is kept to a session is for it while it
    /// runs.
    async fn started(&self) -> Result<(crate::profile::Sources, Arc<Local>, Caller), Failure> {
        let src = crate::profile::Sources::current()
            .map_err(|e| not_ready(format!("the atem config can't be read: {e:#}")))?;
        let local = {
            let src = src.clone();
            Arc::new(off_runtime(move || local(&src)).await?)
        };
        let ask = async { place::of_session(RuntimeClient::reconnect().await).await };
        let mut caller = self.caller(ask).await?;
        if let Some(place) = &mut caller.place
            && !place.session.as_ref().is_some_and(|sid| local.runs(sid))
        {
            place.session = None;
        }
        Ok((src, local, caller))
    }

    /// One read of `words` by `step`, given the scopes to look in, in order,
    /// and this host's defaults. `ask`: when locked keys are asked for. For a
    /// word the owner denied the session nothing is asked for or read.
    pub async fn read<T: Send + 'static>(
        &self,
        words: Vec<String>,
        told: &Told,
        ask: AskUnlock,
        step: impl FnOnce(&Reader<'_>, &[Scope], &[HostDefault]) -> Result<T, Failure> + Send + 'static,
    ) -> Result<T, Failure> {
        let (src, local, caller) = self.started().await?;
        if let Some(word) = words.iter().find(|word| is_denied(&caller.denied, word)) {
            return Err(Failure::denied(word));
        }
        let session = caller.place.as_ref().and_then(|p| p.session.clone());
        let lookup = match looked(&local, &caller, told).await {
            // Judged again once the keys are unlocked: a locked host may
            // not be able to read what tells it.
            Err(untold) if untold.code == UNTOLD => None,
            lookup => Some(lookup?),
        };
        let station = {
            let (src, local) = (src.clone(), local.clone());
            // The Station before the agent: its `GET device` now, so a read
            // that can't fetch (no answer, a refusal) never asks for an
            // unlock (exit 1, nothing asked).
            off_runtime(move || {
                let station = station(&src, &local)?;
                let first = station.device().map_err(Failure::station)?;
                // Locked by it, the host is found locked below.
                super::lock::heed(
                    &local.list,
                    &local.device.device_id,
                    &local.cred,
                    first.lock.as_ref(),
                )?;
                Ok(Probed {
                    station,
                    first: std::sync::Mutex::new(Some(first)),
                })
            })
            .await?
        };
        let ready = || {
            let session = session.clone();
            off_runtime(move || ready(running_agent(), session.as_deref()))
        };
        let agent = match ready().await {
            Err(failure) if failure.exit == 4 && ask.here(session.as_deref()) => {
                unlock(&src, session.as_deref()).await?;
                ready().await?
            }
            other => other?,
        };
        let lookup = match lookup {
            Some(lookup) => lookup,
            None => looked(&local, &caller, told).await?,
        };
        off_runtime(move || {
            let defaults = held_defaults(&local)?;
            let reader = Reader {
                denied: &caller.denied,
                ..local.reader(&station, agent.as_ref(), &lookup.place)
            };
            step(&reader, &lookup.order, &defaults)
        })
        .await
    }
}

/// Where a command told `told` looks from (`place::of_command`), in the
/// current folder.
async fn looked(local: &Arc<Local>, caller: &Caller, told: &Told) -> Result<Lookup, Failure> {
    let (local, caller, told) = (local.clone(), caller.clone(), told.clone());
    off_runtime(move || {
        let cwd = std::env::current_dir().ok();
        place::of_command(
            caller,
            &told,
            &local,
            &local.runtime_state(),
            cwd.as_deref(),
        )
    })
    .await
}

/// `atem cred get NAME [--repo …] [--group …] [--global]`: a named
/// value's value, or an Agora connection's App ID, on stdout; or the
/// contract's exit code with the reason on stderr.
pub async fn get(word: String, told: Told) -> anyhow::Result<()> {
    no_mcp_server_named(&word).map_err(exit)?;
    let found = Lookups::default()
        .read(
            vec![word.clone()],
            &told,
            AskUnlock::Session,
            move |reader, order, defaults| reader.find(order, &word, defaults, &Take::Content),
        )
        .await
        .map_err(exit)?;
    no_mcp_server(&found.reference).map_err(exit)?;
    let reference = found.reference.as_str();
    match (&found.content, found.app_id()) {
        (OpenedContent::Value(value), _) => print_value(value),
        (_, Some(app_id)) => print_value(app_id),
        (OpenedContent::Connection(_), None) => Err(Exit {
            code: 1,
            message: format!(
                "atem cred: {reference} is a connection and has no value to print; `atem cred run` uses it"
            ),
        }
        .into()),
        _ => Err(exit(Failure::not_listed(reference))),
    }
}

/// The refusal of `atem cred get` and `run` when `reference` is an MCP
/// server (designs/credentials.md "MCP servers").
pub(super) fn no_mcp_server(reference: &Reference) -> Result<(), Failure> {
    match mcp::server_name(reference) {
        None => Ok(()),
        Some(_) => Err(Failure::new(
            1,
            "mcp_server",
            format!(
                "{} is an MCP server: agents started by Atem get it by themselves",
                reference.as_str()
            ),
        )),
    }
}

/// [`no_mcp_server`] for a word that is a whole reference: known before
/// anything is read or an unlock is asked for.
pub(super) fn no_mcp_server_named(word: &str) -> Result<(), Failure> {
    Reference::parse(word).map_or(Ok(()), |reference| no_mcp_server(&reference))
}

/// The value exactly; a newline after it only on a terminal, so `> file`
/// and a pipe get its very bytes.
fn print_value(value: &str) -> anyhow::Result<()> {
    let terminal = std::io::stdout().is_terminal();
    let mut out = std::io::stdout().lock();
    out.write_all(value.as_bytes())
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
        })
}

/// The defaults set on this host.
fn held_defaults(local: &Local) -> Result<Vec<HostDefault>, Failure> {
    names::defaults(&local.cred, local.list.account_id())
        .map_err(|e| Failure::unavailable(format!("this host's defaults: {e:#}")))
}

/// The list of names for `lookup`, and what of it that lookup can use: read
/// fresh, or the copy this host last read, with a note that says so, when the
/// keys are locked or the Station can't be reached (which scopes are granted,
/// and what is kept to a session, isn't known then). `kept`: with what is
/// kept to the session ([`Reader::names`]).
fn names_from(
    src: &crate::profile::Sources,
    local: &Local,
    lookup: &Lookup,
    kept: bool,
) -> Result<(NamesList, Option<Usable>, Option<String>), Failure> {
    let failure = match read_now(src, local, &lookup.place, |reader| {
        reader.names(&lookup.order, kept)
    }) {
        Ok(listing) => return Ok((listing.list, Some(listing.usable), None)),
        Err(failure) => failure,
    };
    let why = match failure.exit {
        4 => "this host is locked".to_string(),
        1 => message(&failure),
        _ => return Err(failure),
    };
    let Some(list) = names::kept(&local.cred, local.list.account_id()) else {
        return Err(failure);
    };
    let note = format!("{why}; this is the list as this host last read it");
    Ok((list, None, Some(note)))
}

/// A command's notes, on stderr.
fn say(notes: impl IntoIterator<Item = String>) {
    for note in notes {
        eprintln!("atem cred: {note}");
    }
}

/// `atem cred list [NAME or Service]`: [`listing`], printed.
pub async fn list(word: Option<String>, told: Told) -> anyhow::Result<()> {
    let mut notes = Vec::new();
    let listed = listing(word, told, &mut notes).await;
    say(notes);
    print!("{}", listed.map_err(exit)?.text);
    Ok(())
}

/// What the list of names says, whether each can be used from here, and the
/// defaults; never a value. For `atem cred list` and the `atem` screen
/// (`tui::credentials`): nothing is printed, what there is to say beside the
/// list goes to `notes`.
pub async fn listing(
    word: Option<String>,
    told: Told,
    notes: &mut Vec<String>,
) -> Result<Listed, Failure> {
    let (src, local, caller) = Lookups::default().started().await?;
    let lookup = match looked(&local, &caller, &told).await {
        Err(untold) if untold.code == UNTOLD => {
            notes.push(format!(
                "{}; only this host's and every host's credentials are shown as usable",
                message(&untold)
            ));
            Lookup::from(caller.place.clone().unwrap_or_default(), &local)
        }
        lookup => lookup,
    }?;
    let (note, listed) = off_runtime(move || {
        let (list, usable, note) = names_from(&src, &local, &lookup, true)?;
        let here = Here {
            words: local.words(&lookup.place),
            order: &lookup.order,
            usable: usable.as_ref(),
            denied: &caller.denied,
        };
        let listed = held_defaults(&local)
            .and_then(|defaults| listed(&list, &defaults, word.as_deref(), &here));
        Ok((note, listed))
    })
    .await?;
    notes.extend(note);
    let listed = listed?;
    if listed.text.is_empty() {
        notes.push("no credentials".into());
    }
    Ok(listed)
}

/// The credentials a command here can use, by the list of names as
/// [`names_from`] gives it (`atem serv convo --setup` offers them).
pub async fn usable_here() -> Result<Vec<Entry>, Failure> {
    let (src, local, caller) = Lookups::default().started().await?;
    let lookup = looked(&local, &caller, &Told::default()).await?;
    off_runtime(move || {
        let (list, usable, note) = names_from(&src, &local, &lookup, true)?;
        say(note);
        let here = Here {
            words: local.words(&lookup.place),
            order: &lookup.order,
            usable: usable.as_ref(),
            denied: &caller.denied,
        };
        let entries = list.entries().iter();
        Ok(entries.filter(|e| here.has(e)).cloned().collect())
    })
    .await
}

/// The default Agora connection from here, for `atem status` and `atem
/// config show`: by the list of names as this host last read it and what
/// `runtime` says; nothing is started, unlocked or fetched.
pub fn default_agora(src: &crate::profile::Sources, runtime: &Look) -> String {
    let found = || {
        let local = local(src)?;
        let Look::Running {
            caller: Some(caller),
            ..
        } = runtime
        else {
            return Err(Failure::unavailable(
                "Atem's runtime didn't say which session this is",
            ));
        };
        let lookup = place::of_command(
            caller.clone(),
            &Told::default(),
            &local,
            &local.runtime_state(),
            std::env::current_dir().ok().as_deref(),
        )?;
        let list = names::kept(&local.cred, local.list.account_id()).ok_or_else(|| {
            Failure::unavailable("`atem cred list` hasn't read the list of credentials here yet")
        })?;
        let defaults = held_defaults(&local)?;
        Ok(names::service_alone(
            &list,
            &defaults,
            "Agora",
            &lookup.place,
        ))
    };
    match found() {
        Ok(Some((reference, level))) => format!("{} ({})", reference.as_str(), whose(level)),
        Ok(None) => "none (`atem cred default Agora` shows the choices)".into(),
        Err(failure) if failure.exit == 5 => "none (not paired and verified)".into(),
        Err(failure) => format!("unknown ({})", message(&failure)),
    }
}

/// Which default is in force, said after it.
fn whose(level: Level) -> &'static str {
    match level {
        Level::Session => "set for this session",
        Level::GroupHere => "set for this group on this host",
        Level::Group => "set for this group in Astation",
        Level::Host => "set for this host",
        Level::Everywhere => "set for every host in Astation",
        Level::Only => "none is set, and it is the only one",
    }
}

/// Where a listing is made from.
pub struct Here<'a> {
    pub words: Words<'a>,
    /// The caller's scopes.
    pub order: &'a [Scope],
    /// What a lookup finds, when that is known (`Listing::usable`).
    pub usable: Option<&'a Usable>,
    /// What the owner denied the caller's session.
    pub denied: &'a [String],
}

impl Here<'_> {
    /// Whether one of the caller's scopes has `entry`.
    fn named(&self, entry: &Entry) -> bool {
        entry.scopes().iter().any(|s| self.order.contains(s))
    }

    /// Whether the credential of `entry` can be used from here, as far as
    /// that is known.
    fn has(&self, entry: &Entry) -> bool {
        let reference = entry.reference().as_str();
        !is_denied(self.denied, reference)
            && match self.usable {
                Some(usable) => usable.has(entry),
                None => self.named(entry),
            }
    }

    fn use_of(&self, entry: &Entry) -> &'static str {
        match self.usable {
            _ if self.has(entry) => "yes",
            Some(usable) if self.named(entry) && !usable.has(entry) => "no key yet",
            _ => "no",
        }
    }
}

/// What `atem cred list` prints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listed {
    /// The columns' names and a line for each of `credentials`, when there
    /// are any; then the defaults.
    pub text: String,
    /// The credentials by their references, and whether each can be used from
    /// here.
    pub credentials: Vec<(String, bool)>,
}

/// The entries of `list`, narrowed to the name or the service `word`, then
/// the defaults (exit 2 when nothing is it).
pub fn listed(
    list: &NamesList,
    defaults: &[HostDefault],
    word: Option<&str>,
    here: &Here<'_>,
) -> Result<Listed, Failure> {
    let of = |reference: &str, service: Option<&str>| match word {
        None => true,
        Some(word) => {
            reference.eq_ignore_ascii_case(word)
                || (!list.has_name(word) && service.is_some_and(|s| s.eq_ignore_ascii_case(word)))
        }
    };
    let entries: Vec<&Entry> = list
        .entries()
        .iter()
        .filter(|e| of(e.reference().as_str(), e.service()))
        .collect();
    if let Some(word) = word
        && entries.is_empty()
    {
        return Err(Failure::not_listed(word));
    }
    let mut out = table(&entries, here);
    let words = &here.words;
    for default in defaults {
        let whose = match default.target() {
            Target::Session(id) if words.place.session.as_ref() == Some(&id) => {
                "this session".to_string()
            }
            Target::Session(_) => continue,
            Target::Group(id) => format!("{} on this host", words.group(&id)),
            Target::Host => "this host".into(),
        };
        if of(&default.reference, Some(&default.service)) {
            out += &default_line(&default.service, &default.reference, &whose);
        }
    }
    for default in list.defaults() {
        let whose = match default.group_id() {
            Some(id) => format!("{}, set in Astation", words.group(id)),
            None => "every host, set in Astation".into(),
        };
        let reference = default.reference().as_str();
        if of(reference, Some(default.service())) {
            out += &default_line(default.service(), reference, &whose);
        }
    }
    let credential = |e: &&Entry| (e.reference().as_str().to_owned(), here.has(e));
    Ok(Listed {
        text: out,
        credentials: entries.iter().map(credential).collect(),
    })
}

fn default_line(service: &str, reference: &str, whose: &str) -> String {
    format!("Default for {service}: {reference} ({whose})\n")
}

/// `entries` as lines: reference, service, scopes, whether usable here and
/// description.
fn table(entries: &[&Entry], here: &Here<'_>) -> String {
    if entries.is_empty() {
        return String::new();
    }
    let mut rows = vec![["NAME", "SERVICE", "WHERE", "HERE", "DESCRIPTION"].map(String::from)];
    rows.extend(entries.iter().map(|e| {
        [
            e.reference().as_str().to_string(),
            e.service().unwrap_or("-").to_string(),
            here.words.scopes(e.scopes()),
            here.use_of(e).to_string(),
            e.description().to_string(),
        ]
    }));
    let width = |i: usize| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0);
    let widths = [width(0), width(1), width(2), width(3)];
    let mut out = String::new();
    for row in &rows {
        let mut line = String::new();
        for (cell, width) in row.iter().zip(widths) {
            line += &format!("{cell:<width$}  ");
        }
        line += &row[4];
        out += line.trim_end();
        out.push('\n');
    }
    out
}

/// `atem cred default Service[:name] [--clear]`: sets what `Service` alone
/// means, for the session it runs in (its id is all that needs), else the
/// group, else this host; with the service alone, its credentials and the
/// default in force.
pub async fn default(word: String, clear: bool) -> anyhow::Result<()> {
    let (src, local, caller) = Lookups::default().started().await.map_err(exit)?;
    let lookup = looked(&local, &caller, &Told::default()).await;
    let at = match caller.place.clone() {
        Some(session) => Lookup::from(session, &local),
        None => lookup.clone(),
    }
    .map_err(exit)?;
    let out = off_runtime(move || {
        if clear {
            return cleared(&local, &at.place, &word);
        }
        let (list, usable, note) = names_from(&src, &local, &at, false)?;
        say(note);
        if word.contains(':') || list.has_name(&word) {
            return set(&local, &at.place, &list, &word);
        }
        let lookup = lookup?;
        let here = Here {
            words: local.words(&lookup.place),
            order: &lookup.order,
            usable: usable.as_ref(),
            denied: &caller.denied,
        };
        choices(&list, &held_defaults(&local)?, &word, &here)
    })
    .await
    .map_err(exit)?;
    print!("{out}");
    Ok(())
}

/// `atem cred request NAME --why "…"`: [`ask`], the open request's id printed.
pub async fn request(word: String, why: String) -> anyhow::Result<()> {
    let mut notes = Vec::new();
    let asked = ask(word, why, &mut notes).await;
    say(notes);
    println!("{}", asked.map_err(exit)?);
    Ok(())
}

/// Asks the managers for access to the credential `word` means here
/// ([`asked_as`]): the id of the open request. In a session the answer comes
/// as a line of Atem's into it. For `atem cred request` and the `atem`
/// screen, as [`listing`].
pub async fn ask(word: String, why: String, notes: &mut Vec<String>) -> Result<String, Failure> {
    if !why_ok(&why) {
        return Err(Failure::new(
            1,
            "usage",
            "--why is 1 to 256 bytes, not blank, with no control or format character",
        ));
    }
    let (src, local, caller) = Lookups::default().started().await?;
    let lookup = looked(&local, &caller, &Told::default()).await?;
    let (note, reference) = off_runtime(move || {
        let (list, _, note) = names_from(&src, &local, &lookup, false)?;
        let place = &lookup.place;
        let connection = || {
            let of_app_id = |reader: &Reader<'_>| reader.of_app_id(None, &word);
            let found = read_now(&src, &local, place, of_app_id);
            found.ok().map(|found| found.reference)
        };
        let reference = held_defaults(&local)
            .and_then(|defaults| asked_as(&list, &defaults, &word, place, connection));
        Ok((note, reference))
    })
    .await?;
    notes.extend(note);
    let reference = reference?;
    let asked = async {
        let mut runtime = RuntimeClient::reconnect().await?;
        crate::runtime::commands::cred_request(&mut runtime, reference.clone(), why).await
    };
    let asked = asked
        .await
        .map_err(|e| Failure::unavailable(format!("the request wasn't made: {e:#}")))?;
    asked.ok_or_else(|| Failure::denied(&reference))
}

/// What a request for `word` asks for: the credential `atem cred get` looks
/// for by it at `place` ([`meant`]), so that the open request, the owner's
/// answer and the lookups have one name for it. An App ID, which the list
/// doesn't say, is its connection's reference when this host can tell which
/// has it (`connection`: one whose key it holds, read now). When it can't, it
/// is asked for as the App ID: the one case in which a session can ask for a
/// credential under two names, and again by one after the other was denied.
pub fn asked_as(
    list: &NamesList,
    defaults: &[HostDefault],
    word: &str,
    place: &Place,
    connection: impl FnOnce() -> Option<Reference>,
) -> Result<String, Failure> {
    let listed = || list.entries().iter().map(Entry::reference);
    let reference = match meant(list, defaults, word, place) {
        Err(failure) if failure.exit == 2 && is_app_id(word) && listed().any(is_agora) => {
            match connection() {
                Some(reference) => reference,
                None => return Ok(word.to_owned()),
            }
        }
        meant => meant?,
    };
    listed()
        .find(|r| r.same(&reference))
        .map(|r| r.as_str().to_owned())
        .ok_or_else(|| Failure::not_listed(word))
}

/// Sets the default of the service of `word`, an entry of `list`, at
/// `place`.
pub fn set(local: &Local, place: &Place, list: &NamesList, word: &str) -> Result<String, Failure> {
    let entry = Reference::parse(word)
        .ok()
        .and_then(|r| list.entries().iter().find(|e| e.reference().same(&r)))
        .ok_or_else(|| Failure::not_listed(word))?;
    let reference = entry.reference();
    let Some(service) = entry.service() else {
        return Err(Failure::new(
            1,
            "usage",
            format!(
                "{} has no service, so it can't be a default",
                reference.as_str()
            ),
        ));
    };
    let target = Target::at(place);
    write_default(local, service, &target, Some(reference))?;
    Ok(format!(
        "{service} now means {} for {}\n",
        reference.as_str(),
        target_words(local, place, &target)
    ))
}

/// Clears the default `word` (a service, or a credential of one) would set
/// at `place`. The list of names isn't needed.
pub fn cleared(local: &Local, place: &Place, word: &str) -> Result<String, Failure> {
    let target = Target::at(place);
    let of_reference = Reference::parse(word)
        .ok()
        .and_then(|r| r.service().map(str::to_owned));
    let service = match of_reference {
        Some(service) => service,
        // A named value: the service it is the default of here.
        None => held_defaults(local)?
            .into_iter()
            .find(|d| d.target() == target && d.reference.eq_ignore_ascii_case(word))
            .map_or_else(|| word.to_string(), |d| d.service),
    };
    let whose = target_words(local, place, &target);
    Ok(match write_default(local, &service, &target, None)? {
        Some(before) => format!(
            "{} no longer means {} for {whose}\n",
            before.service, before.reference
        ),
        None => format!("No default for {service} was set for {whose}\n"),
    })
}

/// `names::set_default`.
fn write_default(
    local: &Local,
    service: &str,
    target: &Target,
    reference: Option<&Reference>,
) -> Result<Option<HostDefault>, Failure> {
    let running = |sid: &str| local.runs(sid);
    let account = local.list.account_id();
    names::set_default(&local.cred, account, (service, target), reference, running)
        .map_err(|e| Failure::unavailable(format!("this host's defaults: {e:#}")))
}

fn target_words(local: &Local, place: &Place, target: &Target) -> String {
    match target {
        Target::Session(_) => "this session".into(),
        Target::Group(id) => format!("{} on this host", local.words(place).group(id)),
        Target::Host => "this host".into(),
    }
}

/// What `atem cred default Service` prints: the service's credentials and
/// the default in force.
pub fn choices(
    list: &NamesList,
    defaults: &[HostDefault],
    service: &str,
    here: &Here<'_>,
) -> Result<String, Failure> {
    let entries: Vec<&Entry> = list
        .entries()
        .iter()
        .filter(|e| e.service().is_some_and(|s| s.eq_ignore_ascii_case(service)))
        .collect();
    if entries.is_empty() {
        return Err(Failure::not_listed(service));
    }
    let mut out = table(&entries, here);
    out += &match names::service_alone(list, defaults, service, here.words.place) {
        None => "Default: none\n".to_string(),
        Some((reference, level)) => {
            format!("Default: {} ({})\n", reference.as_str(), whose(level))
        }
    };
    Ok(out)
}

/// The `credentials` launch mode's resolution of `family`'s key with the
/// rows `kept` kept (`Reader::refresh_key`: Claude Code's Anthropic
/// credential, or Codex's OpenAI key), looked up from the session's
/// `place`: the launch's first one (`kept` empty) and each refresh of its
/// session (blocking; never asks for an unlock), step 1 (`local`) taken by
/// the caller, the Station from `cache`
/// (in debug builds `ATEM_TEST_CRED_STATION`'s stand-in instead,
/// uncached).
#[cfg_attr(test, allow(dead_code))]
pub fn refresh_key_at(
    src: &crate::profile::Sources,
    local: &Local,
    family: KeyFamily,
    place: &Place,
    kept: &mut KeptRows,
    cache: &StationCache,
) -> Result<Resolved, LaunchRefusal> {
    let order = place.order(&local.device.device_id)?;
    // The cred agent first: a locked or stopped one is `cred_locked` before
    // anything else is set up (a refresh that failed on the Station's
    // address first would only answer `cred_unavailable`).
    let agent = ready(running_agent(), place.session.as_deref())?;
    let read =
        |station: &dyn CredStation, kept: &mut KeptRows| -> Result<Resolved, LaunchRefusal> {
            local
                .reader(station, agent.as_ref(), place)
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
