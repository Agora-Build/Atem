//! Unlock custody on the host (e2e-encryption.md "Unlock custody (#234)";
//! the custody build plan, plans/custody/plan.md). Behind the debug-only
//! gate `HostFeatures::custody` (the hook's `host.unlock`) until the
//! cutover (row 13), and only on a host with a pinned device list
//! (`HostBridge::custody_runs`).
//!
//! Row 7 (this host's plumbing): the custody puts on the Station link
//! ([`puts`]), which runs without the control feeds when custody runs
//! (`HostBridge::sync_station_link`), beside its device-list part (the
//! fetch, `delegated::fetch`); the delegated clock `D` built whenever
//! custody runs (`HostBridge::ensure_clock`); and the local link's proxied
//! route proof, the puts' credential on Astation's `:8080`
//! (`app::local_route_proof_for`). The rotation driver (row 9) hands the
//! client its copies and reads their answers; until it does, a debug
//! build's `ATEM_TEST_CUSTODY_PUTS` hook does (`custody/pass.rs`, the
//! bridge's side, included into `host_work_bridge`).
pub mod puts;
