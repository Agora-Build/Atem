//! Unlock custody's rotation driver in the bridge (#234, the custody plan's
//! row 9; the driver is `custody::driver`, its agent requests
//! `custody::jobs`). Each pass's Station step (`station_pass_at`), while
//! custody runs: after the Station's messages (their answers handed to the
//! driver as they were read, [`HostBridge::custody_answered`]) and the
//! puts' 35 s retirement, the lapsed slots and the agent's replies go to the
//! driver, its step decides the next agent request, and the copies it gives
//! are signed here with `host_channel_key` and handed to the Station link's
//! puts, before the pass's calls go out. Nothing here waits for the cred
//! agent or the network: the agent's requests run on threads of their own.
//!
//! Row 7's stand-in, the debug hook `ATEM_TEST_CUSTODY_PUTS`, is gone (the
//! plan's fix to row 9): a copy the agent never wrote, stored at the
//! Station, would read as one the host never wrote (an alarm).
use super::*;
use crate::runtime::custody::driver::{
    AnswerJob, DEFERRED_STOP, Facts, LinkFacts, ListFacts, NEEDS_UPDATE, Out, Puts,
};
use crate::runtime::custody::puts::{Answered, CustodyPuts};
use atem_client::custody::Slot;

/// The Station link's custody slots of this host, as the driver asks.
struct SlotsOf<'a> {
    puts: Option<&'a CustodyPuts>,
    host_id: &'a str,
}

impl Puts for SlotsOf<'_> {
    fn may_put(&self, device_id: &str) -> bool {
        self.puts.is_some_and(|puts| {
            puts.may_put(&Slot {
                host_id: self.host_id.to_string(),
                device_id: device_id.to_string(),
            })
        })
    }
}

impl HostBridge {
    /// The rotation driver's pass (the module docs), at the pass's
    /// monotonic time `now_mono`. With custody stopped (no list pinned)
    /// the driver starts afresh, and a reply of its earlier
    /// requests is never read.
    pub(in crate::runtime::host_bridge) fn custody_drive(&mut self, now_mono: u64) {
        let on = self.custody_runs() && self.station.is_some();
        if !on {
            self.custody.stop();
            return;
        }
        self.custody.start();
        let facts = self.custody_facts(now_mono);
        let lapsed: Vec<String> = self
            .station
            .as_mut()
            .map(|s| s.custody.take_lapsed())
            .unwrap_or_default()
            .into_iter()
            .map(|slot| slot.device_id)
            .collect();
        self.custody.driver.on_lapsed(&lapsed);
        let mut outs = Vec::new();
        for done in self.custody.take_done() {
            outs.extend(self.custody.driver.on_done(done, &facts));
        }
        let host_id = self
            .membership
            .as_ref()
            .map(|m| m.pin_of().host_id.clone())
            .unwrap_or_default();
        let slots = SlotsOf {
            puts: self.station.as_ref().map(|s| &s.custody),
            host_id: &host_id,
        };
        outs.extend(self.custody.driver.step(&facts, &slots));
        self.custody_apply(outs, &facts);
        self.custody.facts = facts;
    }

    /// What the driver said to do.
    fn custody_apply(&mut self, outs: Vec<Out>, facts: &Facts) {
        let mut outs: std::collections::VecDeque<Out> = outs.into();
        while let Some(out) = outs.pop_front() {
            match out {
                Out::Job(job) => self.custody.start_job(job),
                Out::Put(copies) => {
                    for copy in copies {
                        let device = copy.device_id.clone();
                        if let Err(why) = self.custody_put(&copy) {
                            outs.extend(self.custody.driver.on_put_failed(&device, &why, facts));
                        }
                    }
                }
                Out::DropSlot(device_id) => {
                    if let (Some(station), Some(m)) = (self.station.as_mut(), &self.membership) {
                        station.custody.drop_slot(&Slot {
                            host_id: m.pin_of().host_id.clone(),
                            device_id,
                        });
                    }
                }
                Out::Unsend => {
                    if let Some(station) = self.station.as_mut() {
                        station.custody.unsend();
                    }
                }
                Out::Abandon => {
                    if let Some(station) = self.station.as_mut() {
                        station.custody.abandon();
                    }
                }
                Out::Line(line) => eprintln!("atem runtime: unlock custody: {line}"),
                #[cfg_attr(test, allow(unused_variables))]
                Out::Crash(point) => {
                    // Debug builds: the runtime is killed here (custody's
                    // crash points, tests/custody_binary.rs).
                    #[cfg(not(test))]
                    crate::runtime::test_hooks::crash_point(point, point);
                }
            }
        }
    }

    /// A copy the agent sealed, signed with `host_channel_key` and handed to
    /// the Station link's puts.
    fn custody_put(&mut self, copy: &crate::memory::custody::CopyWire) -> Result<(), String> {
        let key = self
            .host_key
            .as_ref()
            .ok_or_else(|| "no host_channel_key loaded".to_string())?;
        let sealed = copy.sealed().map_err(|e| format!("{e:#}"))?;
        let object = key
            .sign_custody(&sealed)
            .map_err(|e| format!("not signed ({e})"))?;
        let station = self
            .station
            .as_mut()
            .ok_or_else(|| "no Station link".to_string())?;
        station
            .custody
            .put(&object)
            .map(|_| ())
            .map_err(|e| e.code().to_string())
    }

    /// What the host knows now, for the driver.
    pub(in crate::runtime::host_bridge) fn custody_facts(&mut self, now_mono: u64) -> Facts {
        let deferred = self.list_deferral();
        let list = self.membership.as_ref().map(|m| {
            let membership = m.membership();
            let head = m.head();
            // Computed each pass: a Recovery Kit manager's `recovery_add`
            // takes effect on the host's clock at the same head.
            let custodians: Vec<String> = atem_client::custody::custodians(membership)
                .into_iter()
                .map(|c| c.device_id)
                .collect();
            let unreconciled = if m.is_frozen() {
                Some("frozen")
            } else if m.held().is_some() {
                Some("held")
            } else if m.faulted().is_some() {
                Some("faulted")
            } else if m.needs_update().is_some() {
                // designs/projects.md §8: no rotation starts, no copy goes.
                Some(NEEDS_UPDATE)
            } else if m.deferred_stop().is_some() {
                Some(DEFERRED_STOP)
            } else {
                None
            };
            let host_id = &m.pin_of().host_id;
            // Paired during the account's recovery (#234 item 2): like
            // "removed", a reading of an open committed head (the list's own
            // state, said first, aside). Its `add_host` isn't in the list
            // yet, so `host_removed` blocks every copy meanwhile.
            let now = crate::session_protocol::membership::host_now();
            let open = unreconciled.is_none_or(|why| why == DEFERRED_STOP);
            let waiting = m
                .recovery_wait(&now)
                .filter(|_| open)
                .map(|wait| wait.custody_text(now.wall_ms));
            ListFacts {
                head_seq: head.seq,
                host_trust_gen: membership.host(host_id).map(|h| h.host_trust_gen),
                host_removed: crate::session_protocol::membership::host_removed_at(
                    membership, host_id,
                )
                .is_some(),
                custodians,
                unreconciled: unreconciled.map(str::to_string),
                waiting,
            }
        });
        let station = self.station.as_ref();
        let at_station_head = match (station.and_then(|s| s.list_fetch()), &self.membership) {
            (Some(fetch), Some(m)) => {
                fetch.part.stopped.is_none() && fetch.part.holds(m.membership(), deferred)
            }
            _ => false,
        };
        let d_ms = self
            .work
            .clock
            .as_ref()
            .filter(|c| !c.damaged())
            .and_then(HostClock::reading)
            .map(|n| n.d_ms);
        Facts {
            mono_ms: now_mono,
            d_ms,
            // The host clock's wall time (the debug hook's in tests), as
            // `D` reads it.
            wall_ms: crate::session_protocol::membership::host_now().wall_ms,
            list,
            link: LinkFacts {
                ready: station.is_some_and(|s| s.custody.ready()),
                at_station_head,
                origin: station
                    .and_then(|s| s.link())
                    .and_then(|l| l.origin.clone()),
            },
        }
    }

    /// An answer the custody puts matched (`Station::receive_stamped`):
    /// for the driver, which hands it to the agent with its put's epoch and
    /// kid; drained and unsolicited ones are only counted (the client's
    /// dump).
    pub(in crate::runtime::host_bridge) fn custody_answered(&mut self, answered: Answered) {
        let Answered::Put { slot, put, result } = answered else {
            return;
        };
        let Ok(object) = put.object() else {
            // Never for the host's own bytes; were it ever, the copy is put
            // again at the next trigger rather than awaited for good (row
            // 9's review, M8).
            let facts = self.custody.facts.clone();
            let outs = self.custody.driver.on_put_failed(
                &slot.device_id,
                "its put didn't read back",
                &facts,
            );
            self.custody_apply(outs, &facts);
            return;
        };
        let rotation = &object.body().rotation;
        self.custody.driver.on_answer(AnswerJob {
            device_id: slot.device_id,
            epoch: rotation.epoch,
            storage_kid: rotation.storage_kid.clone(),
            outcome: result.outcome.as_str().to_string(),
            // Its exact text (the agent reads it strictly).
            stored: result
                .stored()
                .and_then(|bytes| String::from_utf8(bytes.to_vec()).ok()),
        });
    }

    /// Whether custody has a rotation running or due that the runtime's
    /// idle exit would cut short (row 9's review, M1/M2): the server then
    /// holds the exit, for a bounded time.
    pub fn custody_holds_runtime(&self) -> bool {
        self.custody_runs() && self.custody.driver.wants_runtime(&self.custody.facts)
    }

    /// Custody's progress as the driver last read the agent, while custody
    /// runs: what `atem pair` waits for (the custody plan's row 12).
    pub fn custody_progress(&self) -> Option<crate::runtime::protocol::CustodyProgress> {
        self.custody_runs()
            .then(|| self.custody.driver.progress())
            .flatten()
    }

    /// `atem status`'s `Custody:` line, while custody runs.
    pub fn custody_status(&self) -> Option<String> {
        self.custody_runs()
            .then(|| self.custody.driver.status_line(&self.custody.facts))
    }
}
