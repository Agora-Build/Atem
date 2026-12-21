//! Account Credentials on the host: the read path (e2e-encryption.md
//! "Credentials (`atem cred`)": "Reading", "Commands", "Floors" and "The
//! `credentials` launch mode"), agreed with Astation (#236 7671136081).
//!
//! - [`read`]: one read, the shared core's checks
//!   (`atem_client::credentials`) with the Station fetches between, the
//!   floor kept in `cred/cred_floors.json` ([`floors`], under `state.lock`),
//!   the keys only in the cred agent (`memory::cred_keys`): `get`, `list`
//!   and `resolve_anthropic` and `resolve_openai` (with their
//!   manifest-only previews) for the `credentials` launch mode;
//! - [`station`]: what the read asks of the Station (`GET device`, `POST
//!   read`) in the agreed wire, over HTTP on the selected Station
//!   (`HttpStation`); debug builds can read a stand-in instead
//!   (`ATEM_TEST_CRED_STATION`);
//! - [`cmd`]: `atem cred get` and `atem cred list`, with the design's exit
//!   codes ([`Exit`]).
pub mod cmd;
pub mod floors;
pub mod read;
pub mod station;

#[cfg(test)]
pub(crate) mod fake_http;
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

impl std::fmt::Display for Exit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Exit {}
