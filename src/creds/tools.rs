//! The agent tools on this host (designs/credentials.md "Agent tools"): the
//! last copy it read and verified of the row `atem.tools`, in
//! `cred/cred_tools.json`, written atomically under `state.lock` and removed
//! by `atem unpair` (`names::forget`). Agents read it from there while the
//! host is locked, the Station can't be reached or the row is refused.
//!
//! Beside the row it keeps the `PATH` of the runtime, which its agents get:
//! a tool's command is looked for there, whichever `atem` command writes the
//! agents' files.
use anyhow::Result;
use atem_client::canonical::MAX_SAFE_INTEGER;
use atem_client::credentials::sealed::Content;
use atem_client::credentials::tools::{AgentTools, ShownEntry};
use atem_client::credentials::{CredResult, Refusal, RefusalClass};
use atem_client::session::creds::HostTools;
use serde::{Deserialize, Serialize};

use super::floors;
use super::names::read;
use crate::memory::trust::TrustStore;
use crate::paths::CredPaths;
use crate::runtime::agent_auth::program;
use crate::runtime::protocol::LaunchEnv;

#[derive(PartialEq, Serialize, Deserialize)]
struct File {
    account: String,
    /// The row's; 0: there was none.
    version: u64,
    /// The row as its sealed JSON.
    tools: serde_json::Value,
    path: String,
}

impl File {
    /// The row; none when it doesn't read, its version included: an app
    /// refuses the whole `cred` state for one that is no safe integer.
    fn row(&self) -> Option<AgentTools> {
        let row = row_of(&self.tools.to_string()).ok();
        row.filter(|_| self.version <= MAX_SAFE_INTEGER)
    }
}

/// The row its sealed JSON holds, by the shared core's strict rules.
pub fn row_of(json: &str) -> CredResult<AgentTools> {
    match Content::parse(json)? {
        Content::Tools(tools) => Ok(tools),
        _ => Err(Refusal::new(
            RefusalClass::Malformed,
            "the row isn't the agent tools",
        )),
    }
}

/// The agent tools this host keeps, and where their commands are looked for.
pub struct Kept {
    /// The version of the row; 0: there is none, or none was read.
    pub version: u64,
    tools: AgentTools,
    path: LaunchEnv,
}

impl Kept {
    fn new(version: u64, tools: AgentTools, path: String) -> Kept {
        Kept {
            version,
            tools,
            path: LaunchEnv(vec![("PATH".into(), path)]),
        }
    }

    /// Whether the command `entry` is about, if any, is there for the agents
    /// the runtime starts.
    fn has(&self, entry: &ShownEntry) -> bool {
        let command = entry.command.as_deref();
        command.is_none_or(|command| program(&self.path, command).is_some())
    }

    /// The entries that are on and whose command is there, in the order
    /// agents see them, wherever they apply.
    pub fn shown(&self) -> Vec<ShownEntry> {
        let mut entries = self.tools.effective();
        entries.retain(|entry| entry.on && self.has(entry));
        entries
    }

    /// The `cred` state's `tools`: which row this host uses, and the tools
    /// whose command isn't there, on or not.
    pub fn told(&self) -> HostTools {
        let mut entries = self.tools.effective();
        entries.retain(|entry| !self.has(entry));
        HostTools {
            version: self.version,
            missing: entries.into_iter().map(|entry| entry.id).collect(),
        }
    }
}

/// This process's `PATH`: the runtime's in the runtime and its workers.
fn own_path() -> String {
    std::env::var("PATH").unwrap_or_default()
}

/// The agent tools `account` had when this host last read them; before that,
/// the built-in ones.
pub fn kept(paths: &CredPaths, account: &str) -> Kept {
    let kept = read::<File>(&paths.cred_tools).ok().flatten();
    kept.filter(|kept| kept.account == account)
        .and_then(|kept| Some(Kept::new(kept.version, kept.row()?, kept.path)))
        .unwrap_or_else(|| Kept::new(0, AgentTools::empty(), own_path()))
}

/// Keeps `row`, its version and what it holds (none: there is no such row),
/// read at the directory's `counter`. One read before this host saw a newer
/// directory (its floor is above `counter`) doesn't replace a copy that reads.
/// For the runtime and its workers: they have the agents' `PATH`.
pub fn keep(
    paths: &CredPaths,
    account: &str,
    counter: u64,
    row: Option<(u64, AgentTools)>,
) -> Result<()> {
    let _lock = TrustStore::lock(&paths.trust)?;
    let (version, tools) = row.unwrap_or_default();
    let json = Content::tools(tools)
        .to_json()
        .map_err(|refusal| anyhow::anyhow!(refusal.reason))?;
    let new = File {
        account: account.into(),
        version,
        tools: serde_json::from_str(&json)?,
        path: own_path(),
    };
    let floor = floors::kept(paths, account)?.map_err(|refusal| anyhow::anyhow!(refusal.reason))?;
    let older = floor.counter() > counter;
    let held = read::<File>(&paths.cred_tools).unwrap_or(None);
    let stays = held.is_some_and(|held| {
        held == new || older && held.account == account && held.row().is_some()
    });
    if stays {
        return Ok(());
    }
    crate::memory::crypto::write_private(&paths.cred_tools, &serde_json::to_vec_pretty(&new)?)
}
