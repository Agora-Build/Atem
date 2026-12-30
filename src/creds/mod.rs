//! Account Credentials on the host: the read path (designs/credentials.md,
//! e2e-encryption.md "Reading", "Floors" and "The `credentials` launch
//! mode").
//!
//! - [`place`]: where a lookup is made from, and the scopes that gives;
//! - [`read`]: one read, the shared core's checks
//!   (`atem_client::credentials`) with the Station fetches between, the
//!   floor kept in `cred/cred_floors.json` ([`floors`], under `state.lock`),
//!   the keys only in the cred agent (`memory::cred_keys`): the list of
//!   names, a credential by its name, and the key of the `credentials`
//!   launch mode;
//! - [`names`]: the copy of the list of names and the defaults this host
//!   keeps;
//! - [`tools`]: the copy of the agent tools this host keeps, and which of
//!   them its agents read;
//! - [`lock`]: this host's newest lock statement, given to the runtime;
//! - [`station`]: what the read asks of the Station (`GET device`, `POST
//!   read`) in the agreed wire, over HTTP on the selected Station
//!   (`HttpStation`); debug builds can read a stand-in instead
//!   (`ATEM_TEST_CRED_STATION`);
//! - [`cmd`]: one command's lookups, and `atem cred get`, `list`, `default`
//!   and `request`, with the contract's exit codes ([`Exit`]);
//! - [`agora`]: the Agora project `atem token` and `atem serv` sign for,
//!   and what `convo.toml`'s references stand for;
//! - [`run`]: `atem cred run`, a command with credentials in its
//!   environment; [`hidden`]: values replaced in a text that is shown;
//! - [`mcp_server`]: `atem mcp-server`, by which a session's agent starts an
//!   MCP server that is a program (the others: `runtime::mcp_servers`).
pub mod agora;
pub mod cmd;
pub mod floors;
pub mod hidden;
pub mod lock;
pub mod mcp_server;
pub mod names;
pub mod place;
pub mod read;
pub mod run;
pub mod station;
pub mod tools;

#[cfg(test)]
pub(crate) mod fake_http;
#[cfg(test)]
pub(crate) mod lookup_tests;
#[cfg(test)]
pub(crate) mod scenario;
#[cfg(test)]
mod tests;

/// A command that ends with an exit code of its own (`atem cred get`'s
/// table in "Commands"): `main` prints `message` to stderr (when not empty)
/// and exits with `code`, after the runtime and every handle are dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exit {
    pub code: u8,
    pub message: String,
}

impl Exit {
    /// `command`'s end with `failure`.
    pub fn of(command: &str, failure: &read::Failure) -> Self {
        Self {
            code: failure.exit,
            message: format!("{command}: {}", cmd::message(failure)),
        }
    }
}

impl std::fmt::Display for Exit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Exit {}
