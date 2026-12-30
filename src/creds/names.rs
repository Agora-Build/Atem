//! What this host keeps of credentials' names, in the clear, each one file
//! under `cred/`, written atomically under `state.lock` and removed by
//! `atem unpair`, as the agent tools it keeps (`tools`) are
//! (designs/credentials.md "What is stored", "Lookup"):
//!
//! - the last list of names it read and verified (`cred_names.json`), with
//!   the directory counter it was read at, so an older read never replaces
//!   a newer one. `atem cred list` and `atem cred default` show it while
//!   the host is locked or the Station can't be reached;
//! - the defaults set here with `atem cred default` (`cred_defaults.json`):
//!   each for a session, for a group on this host, or for this host.
//!
//! Neither holds a value or a key. A file of another data account than the
//! pinned list's counts for nothing.
use std::path::Path;

use anyhow::{Context, Result};
use atem_client::credentials::sealed::Content;
use atem_client::credentials::{CredResult, NamesList, Reference, Refusal, RefusalClass};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::memory::trust::TrustStore;
use crate::paths::CredPaths;
use crate::runtime::session_group::Place;

#[derive(Serialize, Deserialize)]
struct KeptNames {
    account: String,
    counter: u64,
    /// The list as its sealed JSON.
    list: serde_json::Value,
}

impl KeptNames {
    fn list(&self) -> Option<NamesList> {
        list_of(&self.list.to_string()).ok()
    }
}

/// The list its sealed JSON holds, by the shared core's strict rules.
pub fn list_of(json: &str) -> CredResult<NamesList> {
    match Content::parse(json)? {
        Content::Names(list) => Ok(list),
        _ => Err(Refusal::new(
            RefusalClass::Malformed,
            "the row isn't the list of names",
        )),
    }
}

/// `atem unpair`: both files go, and the agent tools'.
pub fn forget(paths: &CredPaths) -> Result<()> {
    for path in [&paths.cred_names, &paths.cred_defaults, &paths.cred_tools] {
        match std::fs::remove_file(path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(error).with_context(|| format!("{} can't be removed", path.display()));
            }
            _ => {}
        }
    }
    Ok(())
}

/// `path` as JSON: none when there is no such file.
pub(super) fn read<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match std::fs::read(path) {
        Ok(raw) => serde_json::from_slice(&raw)
            .map(Some)
            .with_context(|| format!("{} is unreadable", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("{} can't be read", path.display())),
    }
}

/// The list of names `account` had when this host last read it.
pub fn kept(paths: &CredPaths, account: &str) -> Option<NamesList> {
    let kept: KeptNames = read(&paths.cred_names).ok()??;
    (kept.account == account).then(|| kept.list())?
}

/// Keeps `list`, read at the directory's `counter`, unless the copy kept is
/// of the same or a newer directory.
pub fn keep(paths: &CredPaths, account: &str, counter: u64, list: &NamesList) -> Result<()> {
    let _lock = TrustStore::lock(&paths.trust)?;
    // One that doesn't read is replaced.
    let held: Option<KeptNames> = read(&paths.cred_names).unwrap_or(None);
    let newer =
        held.is_some_and(|h| h.account == account && h.counter >= counter && h.list().is_some());
    if newer {
        return Ok(());
    }
    let json = Content::names(list.clone())
        .to_json()
        .map_err(|refusal| anyhow::anyhow!(refusal.reason))?;
    let kept = KeptNames {
        account: account.into(),
        counter,
        list: serde_json::from_str(&json)?,
    };
    crate::memory::crypto::write_private(&paths.cred_names, &serde_json::to_vec_pretty(&kept)?)
}

/// A default set on this host: what `service` alone means for a session,
/// for a group here, or (neither) for this host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostDefault {
    pub service: String,
    #[serde(rename = "ref")]
    pub reference: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

impl HostDefault {
    fn is_for(&self, service: &str, target: &Target) -> bool {
        self.service.eq_ignore_ascii_case(service) && self.target() == *target
    }

    pub fn target(&self) -> Target {
        match (&self.session_id, &self.group_id) {
            (Some(session), _) => Target::Session(session.clone()),
            (None, Some(group)) => Target::Group(group.clone()),
            (None, None) => Target::Host,
        }
    }
}

/// What a default set on this host is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Session(String),
    Group(String),
    Host,
}

impl Target {
    /// What `atem cred default` sets one for at `place`: the session it runs
    /// in, else the group, else this host.
    pub fn at(place: &Place) -> Self {
        match (&place.session, &place.group) {
            (Some(session), _) => Target::Session(session.clone()),
            (None, Some(group)) => Target::Group(group.clone()),
            (None, None) => Target::Host,
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct DefaultsFile {
    account: String,
    defaults: Vec<HostDefault>,
}

/// The defaults set on this host for `account`.
pub fn defaults(paths: &CredPaths, account: &str) -> Result<Vec<HostDefault>> {
    Ok(read::<DefaultsFile>(&paths.cred_defaults)?
        .filter(|file| file.account == account)
        .map(|file| file.defaults)
        .unwrap_or_default())
}

/// Sets what `service` alone means for `target` (none: clears it), and
/// drops the defaults of sessions `running` no longer finds. The one it
/// replaced or cleared.
pub fn set_default(
    paths: &CredPaths,
    account: &str,
    (service, target): (&str, &Target),
    reference: Option<&Reference>,
    running: impl Fn(&str) -> bool,
) -> Result<Option<HostDefault>> {
    let _lock = TrustStore::lock(&paths.trust)?;
    let mut held = defaults(paths, account)?;
    let at = held.iter().position(|d| d.is_for(service, target));
    let before = at.map(|i| held.remove(i));
    held.retain(|d| d.session_id.as_deref().is_none_or(&running));
    if let Some(reference) = reference {
        let (session_id, group_id) = match target.clone() {
            Target::Session(id) => (Some(id), None),
            Target::Group(id) => (None, Some(id)),
            Target::Host => (None, None),
        };
        held.push(HostDefault {
            service: service.into(),
            reference: reference.as_str().into(),
            group_id,
            session_id,
        });
    }
    let file = DefaultsFile {
        account: account.into(),
        defaults: held,
    };
    crate::memory::crypto::write_private(&paths.cred_defaults, &serde_json::to_vec_pretty(&file)?)?;
    Ok(before)
}

/// Where the default in force came from, the closest first
/// (designs/credentials.md "Lookup").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// This session's.
    Session,
    /// This group's on this host.
    GroupHere,
    /// The list's, for this group.
    Group,
    /// This host's.
    Host,
    /// The list's, with no group.
    Everywhere,
    /// None is set: the service's one credential.
    Only,
}

/// What `service` alone means at `place`, and by which default; none
/// without a default and with no or several credentials of the service.
pub fn service_alone(
    list: &NamesList,
    held: &[HostDefault],
    service: &str,
    place: &Place,
) -> Option<(Reference, Level)> {
    let here = |target: Target| {
        held.iter()
            .find(|d| d.is_for(service, &target))
            .and_then(|d| Reference::parse(&d.reference).ok())
    };
    let listed = list.service_alone(service, place.group.as_deref());
    let session = place
        .session
        .clone()
        .and_then(|id| here(Target::Session(id)));
    let group = place.group.clone().and_then(|id| here(Target::Group(id)));
    [
        (session, Level::Session),
        (group, Level::GroupHere),
        (listed.group_default.cloned(), Level::Group),
        (here(Target::Host), Level::Host),
        (listed.default.cloned(), Level::Everywhere),
        (listed.only().cloned(), Level::Only),
    ]
    .into_iter()
    .find_map(|(reference, level)| Some((reference?, level)))
}
