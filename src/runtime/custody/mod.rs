//! Unlock custody on the host (e2e-encryption.md "Unlock custody (#234)";
//! the custody build plan, plans/custody/plan.md). In every build since
//! the cutover (row 13), on a host with a pinned device list
//! (`HostBridge::custody_runs`); on a host paired before custody the
//! driver begins nothing and says to pair again.
//!
//! Row 7 (this host's plumbing): the custody puts on the Station link
//! ([`puts`]), which runs without the control feeds when custody runs
//! (`HostBridge::sync_station_link`), beside its device-list part (the
//! fetch, `delegated::fetch`); the delegated clock `D` built whenever
//! custody runs (`HostBridge::ensure_clock`); the relay link's route
//! proof is the puts' credential, and a paired host connects only through
//! the relay (`app::paired_host_for`).
//!
//! Row 9 (the rotation driver): [`driver`] decides when a rotation begins,
//! which copies to seal and put, what the Station's answers move, the
//! completion and the alarm, and `atem status`'s `Custody:` line; its cred
//! agent requests run off the pass ([`jobs`]); the bridge's side
//! (`custody/pass.rs`, included into `host_work_bridge`) hands it the
//! host's facts each pass and signs and puts its copies. Its state is
//! [`Custody`].
//!
//! Row 11 (the r9 carrier of an unlock): [`unlock`] is the record `atem
//! cred unlock` and the bridge share (one run for both paths, the memo, the
//! hints' orders); [`carrier`] answers the custodians' `unlock_get` and
//! `unlock_answer` from it and times the hints (`custody/unlock_pass.rs` is
//! the bridge's glue).
pub mod carrier;
pub mod driver;
pub mod jobs;
pub mod puts;
pub mod unlock;

/// The Station origin the last complete rotation's copies went to, in the
/// runtime's state dir (`<config>/runtime/custody_station`): the driver's
/// one hint, for the `station` trigger (row 9's review: a new Station holds
/// no copy). Lost, it costs at most the keep-alive's day.
pub const ORIGIN_FILE: &str = "custody_station";

use driver::{Done, Driver, Facts, Job};
use jobs::{AgentSource, Jobs};
use std::sync::Arc;

/// The rotation driver as the bridge holds it: the driver, its agent
/// requests, and what the last pass knew.
pub struct Custody {
    pub driver: Driver,
    jobs: Jobs,
    /// Requests are tagged with it: a driver started afresh reads none of
    /// an earlier one's replies.
    generation: u64,
    running: bool,
    /// The facts of the last pass (for the status line).
    pub facts: Facts,
}

impl Custody {
    pub fn new(source: Arc<dyn AgentSource>) -> Custody {
        Custody {
            driver: Driver::new(),
            jobs: Jobs::new(source),
            generation: 0,
            running: false,
            facts: Facts::default(),
        }
    }

    /// Custody runs (again; [`Custody::stop`] left a fresh driver).
    pub fn start(&mut self) {
        self.running = true;
    }

    /// Custody stopped (its list unpinned): the driver starts
    /// afresh the next time, and the replies of its requests out now are
    /// never read.
    pub fn stop(&mut self) {
        if self.running {
            self.running = false;
            self.generation += 1;
            self.driver = Driver::new();
            self.facts = Facts::default();
        }
    }

    pub fn start_job(&self, job: Job) {
        self.jobs.start(self.generation, job);
    }

    /// The replies of this driver's requests that came.
    pub fn take_done(&mut self) -> Vec<Done> {
        let generation = self.generation;
        self.jobs
            .take()
            .into_iter()
            .filter(|(g, _)| *g == generation)
            .map(|(_, done)| done)
            .collect()
    }

    /// Another agent source (tests).
    #[cfg(test)]
    pub fn set_source(&mut self, source: Arc<dyn AgentSource>) {
        self.jobs.set_source(source);
    }

    /// For the state dump (debug builds).
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    pub fn dump(&self) -> serde_json::Value {
        let mut dump = self.driver.dump();
        dump["running"] = self.running.into();
        dump
    }
}
