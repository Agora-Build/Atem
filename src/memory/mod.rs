//! Atem Memory — shared memory and skills across coding agents and machines.
//! See designs/atem-memory.md.
pub mod model;
pub mod secrets;
pub mod repo;
pub mod block;
pub mod gitguard;
pub mod harvest;
pub mod skills_fs;
pub mod store;
pub mod adapters;
pub mod api;
pub mod sync;
pub mod cmd;
pub mod place;
pub mod may_hold;
pub mod crypto;
pub mod encoding;
pub mod statements;
pub mod device_keys;
pub mod verification;
pub mod trust;
pub mod grant;
pub mod storage_key;
pub mod cred_agent;
pub mod custody;
pub mod custody_grant;
pub mod custody_unlock;
pub mod cred_keys;
pub mod host_lock;
pub mod removed_host;
pub mod account_keys;
pub mod row_ops;
pub mod retired_kids;
pub mod repo_names;
pub mod repo_directory;
pub mod unlock;
pub mod migration;
pub mod skill_wire;
#[cfg(unix)]
pub mod agent_socket;
#[cfg(unix)]
pub(crate) mod agent_frame;

#[cfg(test)]
pub(crate) mod e2e_tests;
#[cfg(test)]
mod kat_tests;
#[cfg(test)]
pub(crate) mod fake_astation;
#[cfg(test)]
mod k_agent_tests;
#[cfg(test)]
mod custody_tests;
#[cfg(test)]
mod custody_grant_tests;
#[cfg(test)]
mod custody_unlock_tests;
#[cfg(test)]
mod perf_tests;
#[cfg(test)]
pub(crate) mod fake_station_skills;
#[cfg(test)]
pub(crate) mod test_rows;
