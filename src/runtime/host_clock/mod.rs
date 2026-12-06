//! The delegated lifecycle's clock (host-work-v1 §11.6 "Clocks", design
//! I.6.5, owner decision 2026-11-10): automatic, host-local, with no command
//! and no network time. `os` takes the OS's readings; `state` applies §11.6's
//! rules to them; `HostClock` runs that state in the runtime.
//!
//! `HostClock` lives beside the host-work store (`host_work::Store`, table
//! `clock`), held by the runtime's host bridge (`Option<HostClock>`). The
//! bridge builds it once the store is open, with the control feeds on (opted
//! in, or controls only) or while
//! the store holds a delegated task (step 4's Decision 10): otherwise the
//! host writes no clock row, no clock line and no status, as main does.
//!
//! - **Readings.** The pass observes one a second (`tick`), and a Station's
//!   `station_time` is observed with one (`station`). In debug builds
//!   `ATEM_TEST_HOST_CLOCK` replaces the OS's readings (`test_hooks`); release
//!   builds always read the OS.
//! - **Persistence** (§11.6: "at least once a minute and at shutdown"; I.6.1):
//!   the record is written at its first reading in a run, then once a minute
//!   of boot time, at every event, when the mark changes, at a boot change,
//!   with every `station_time` (before it counts), and at an orderly stop
//!   (`close`). A write that fails is logged once and tried again at every
//!   reading.
//! - **Deadlines** compare with `now().d_ms` (`D`).
//! - **Reports.** Every repair and every lowering writes one `runtime.log`
//!   line with the old and new values, and so does each owner alert (step 4
//!   Decision 12: "host clock went back", "Station clock ahead of this
//!   host"); the follow-down, anchors and guards write none. `atem status`
//!   gets `status_line`: §11.6's text while the clock holds deadlines back,
//!   and the latest repair or lowering with its values for a day of `D`
//!   (ruling T11c), the two side by side when both apply.
//! - **A damaged record** (one that isn't a clock state) is never taken for
//!   a fresh one, which would lose the record and re-arm the lowering: it is
//!   kept aside (`clock_aside`), one `runtime.log` line and the status say so,
//!   delegated work waits (`damaged`), and nothing is written over it until
//!   the first of (ruling T11a, as amended): a reading the OS reports
//!   synchronized (the clock starts afresh from it, as a profile's first
//!   synchronized reading would), or a Station's `station_time` within the
//!   cap of the reading, `w` + 10 minutes (`H` stays the reading's own, since
//!   `H` never includes `station_time` (§11.6); the floor is the Station
//!   time, so `D` = `max(w, station_time)`; no lowering armed). Delegated work
//!   comes only from senders a Station's feed covers, so a working delegated
//!   host gets one; the cap bounds a forged one, as for any floor. One beyond
//!   the cap keeps it waiting, with the origin's "Station clock ahead" alert.
//!   A record that couldn't be read or kept aside says so in the status and
//!   is tried again at every reading, and starts nothing afresh until kept.
//! - **A new store without a record** (a crash between a retire for a new
//!   host identity and the clock's first write in the new store) takes the
//!   newest retired store's, read only, and writes it (a damaged one as
//!   damage).

// Its macOS confirmation reader and the Linux composition's parts are read
// by tests only.
#[allow(dead_code)]
pub mod os;
pub mod state;

use self::os::{OsReading, Synced};
use self::state::{Change, ChangeKind, ClockEvent, ClockState, StationStep, Step};
use crate::runtime::host_work::Store;
use crate::session_protocol::r9::host_enc::{BootAt, DNow};
use rusqlite::types::Value;
use std::sync::Arc;

/// The record is written at least this often, on the boot-time counter.
const PERSIST_EVERY_NS: u64 = 60_000_000_000;

/// `D` more than this ahead of the wall clock holds deadlines back worth a
/// status line (the lowering's threshold, and the went-back alert's).
const AHEAD_MS: u64 = state::WENT_BACK_MS;

/// §11.6: the mark holds deadlines back where the OS's synchronized flag
/// never clears.
pub const AHEAD_ENABLE_SYNC: &str = "host clock ahead of its record; enable time synchronization (chrony with rtcsync, or systemd-timesyncd)";
/// §11.6: the mark holds deadlines back on macOS, whose sync report isn't
/// confirmed.
pub const AHEAD_WAITING: &str = "host clock ahead of its record; waiting for a synchronized clock";
/// §11.6's owner alert, while the wall clock is more than 10 minutes below
/// `H` with no mark.
pub const WENT_BACK: &str = "host clock went back";
/// A damaged record not kept aside yet (the copy, the store's read or a
/// carry into a new store failed): tried again at every reading.
pub const DAMAGED_UNKEPT: &str =
    "host clock record damaged and not kept aside yet; delegated work waits while Atem tries again";
/// A damaged record: kept aside, delegated work waits.
pub const DAMAGED: &str = "host clock record damaged and kept aside; delegated work waits for a synchronized clock or a Station time";

/// The delegated clock now: `H` and `D` (§11.6), in ms since the epoch.
// Read by the delegated deadline checks (step 4, Tasks 19–22, 26, 28, 36).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegatedNow {
    pub h_ms: u64,
    /// Every delegated deadline is compared with it.
    pub d_ms: u64,
}

/// Where readings come from: `None` while the debug hook's file has none.
type Reader = Arc<dyn Fn() -> Option<OsReading> + Send + Sync>;

/// The delegated clock's boot-time counter now, in ms (§11.6: it counts a
/// suspend; the Linux composition, `mach_continuous_time` on macOS), the
/// debug hook's when it is set (none while its file has no reading). Only
/// the counter, read at every call: the Station sync's 60 s without
/// `heads` (Task 33 review I2).
pub fn boot_ms() -> Option<u64> {
    match crate::runtime::test_hooks::host_clock_reading() {
        Some(hook) => hook.map(|r| r.boot_ns / 1_000_000),
        None => Some(os::boot_ns() / 1_000_000),
    }
}

/// The OS's reading, or the debug hook's (`ATEM_TEST_HOST_CLOCK`).
fn system_reading() -> Option<OsReading> {
    match crate::runtime::test_hooks::host_clock_reading() {
        Some(hook) => hook,
        None => Some(os::read()),
    }
}

/// The delegated clock as last observed, for a reading taken later without
/// the clock itself (`HostClock::snapshot`): host senders' key stamps (a
/// device-list commit made between two passes) read `D` fresh from it,
/// with the latest repair or lowering the record keeps.
#[derive(Clone)]
pub struct ClockSnapshot {
    state: ClockState,
    read: Reader,
    last: Option<OsReading>,
}

impl std::fmt::Debug for ClockSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClockSnapshot")
            .field("change", &self.change())
            .finish_non_exhaustive()
    }
}

impl ClockSnapshot {
    /// `D` at a reading taken now (the last reading observed when the
    /// hook's file has none; none without either).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn d_ms(&self) -> Option<u64> {
        self.key_now().map(|(d_ms, _)| d_ms)
    }

    /// `D` and the boot-time counter with its boot at one reading taken
    /// now (as [`ClockSnapshot::d_ms`]): host senders' key stamps and every
    /// check of a previous key's window read both from the same reading.
    pub fn key_now(&self) -> Option<(u64, BootAt)> {
        let r = (self.read)().or_else(|| self.last.clone())?;
        Some((self.state.deadline_ms(&r), boot_at(&r)))
    }

    /// The latest repair or lowering the record keeps (§11.6): `D` just
    /// after it.
    pub fn change(&self) -> Option<u64> {
        self.state.last_change().map(|c| c.at_ms)
    }

    /// The clock's mark ([`mark_of`]).
    pub fn mark(&self) -> u64 {
        mark_of(&self.state)
    }
}

/// The clock's mark: 64 bits of SHA-256 over its record's epoch (drawn at
/// every fresh start) and its latest repair or lowering, whole. Two
/// readings share it only when no fresh start, repair or lowering came
/// between them, the three ways `D` is lowered beyond the follow-downs (a
/// fresh start: a damaged record started afresh, a record read as none).
/// Host senders' key stamps keep it (host-work-v1 §11.5, the routine
/// rotation: a mark that differs at a check retires the previous key at
/// once).
pub fn mark_of(state: &ClockState) -> u64 {
    use sha2::Digest;
    let bytes = serde_json::to_vec(&(state.epoch(), state.last_change()))
        .expect("the clock's mark serializes");
    let digest = sha2::Sha256::digest(&bytes);
    u64::from_be_bytes(digest[..8].try_into().expect("8 bytes"))
}

/// The boot's mark: 64 bits of SHA-256 over the boot id, the machine
/// identity and the boot-time namespace offset of `r`, the three that make
/// one boot for the clock (§11.6, "One boot"). Host senders' key stamps
/// keep it with the boot-time counter (host-work-v1 §11.5, the routine
/// rotation: the previous key's elapsed ceiling holds on the stamp's boot
/// only, and another boot retires it at once).
pub fn boot_mark(r: &OsReading) -> u64 {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(atem_client::encoding::enc(&[
        BOOT_LABEL.as_bytes(),
        r.boot_id.as_bytes(),
        &r.machine,
        &r.timens_boot_ns.to_be_bytes(),
    ]));
    u64::from_be_bytes(digest[..8].try_into().expect("8 bytes"))
}

/// [`boot_mark`]'s domain label.
const BOOT_LABEL: &str = "atem-host-clock-boot-v1";

/// `r`'s boot-time counter (ms) and its boot ([`boot_mark`]).
pub fn boot_at(r: &OsReading) -> BootAt {
    BootAt {
        boot: boot_mark(r),
        ms: r.boot_ns / 1_000_000,
    }
}

/// `atem status`'s reading for the `Host key:` line (taken only when a
/// previous key's ceiling on the counter is to be shown): the boot-time
/// counter with its boot, and the wall clock, at one reading of the OS (the
/// debug hook's when it is set; none while its file has none). Read only.
pub fn status_reading() -> Option<(BootAt, u64)> {
    status_reading_of(&system_reading()?)
}

/// [`status_reading`] of `r`: none for a boot the OS can't name
/// (`os::UNKNOWN_BOOT_PREFIX`, one id per process), whose mark the
/// runtime's process doesn't share, so the status can't compare it with a
/// stamp.
fn status_reading_of(r: &OsReading) -> Option<(BootAt, u64)> {
    (!r.boot_id.starts_with(os::UNKNOWN_BOOT_PREFIX)).then(|| (boot_at(r), r.wall_ms))
}

/// A fresh start's epoch (`ClockState::set_epoch`).
fn new_epoch() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// `D`, the clock's mark and the boot-time counter with its boot at a
/// runtime's start, before the host-work store opens (the device list's
/// replay of a carriage record at its open): the clock's record read from
/// the store at `state` (read only) and a reading taken now, observed as
/// `HostClock` observes one (its follow-downs included: re-review I1), so
/// `D` is the one the first pass reads. None without a store, a record, a
/// readable record or a reading.
pub fn start_reading(state: &std::path::Path) -> Option<DNow> {
    start_reading_at(state, &system_reading()?)
}

/// [`start_reading`] at the reading `r`.
fn start_reading_at(state: &std::path::Path, r: &OsReading) -> Option<DNow> {
    let value = Store::clock_at(state).ok()??;
    let next = parse(&value).ok()?.observe(r).next;
    Some(DNow {
        d_ms: next.deadline_ms(r),
        clock: mark_of(&next),
        boot: Some(boot_at(r)),
    })
}

/// What became of a Station's `station_time` ([`HostClock::station_time`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StationTime {
    /// Within the cap and recorded: it counts.
    Within,
    /// Beyond `H` + 10 minutes: the floor didn't move, the origin's gate
    /// closes (§11.6, "The cap").
    Ahead,
    /// Not recorded: no reading, a damaged record not kept aside, or a
    /// write that failed. It doesn't count.
    Unrecorded,
}

pub struct HostClock {
    state: ClockState,
    /// The latest reading observed.
    last: Option<OsReading>,
    read: Reader,
    /// The reading the record was last written at, in this run.
    saved: Option<OsReading>,
    /// A write failed: logged once, tried again at every reading.
    unsaved: bool,
    damaged: Option<Damaged>,
}

/// A stored record that isn't a clock state.
struct Damaged {
    /// As stored (`None`: it couldn't be read; read again at every reading).
    value: Option<Value>,
    /// The current store's row holds it (a value carried from a retired
    /// store, or into a new one, isn't there until written).
    written: bool,
    /// Kept aside in the current store: a synchronized reading or a Station
    /// time may start afresh over it. Until then the copy is tried again at
    /// every reading.
    aside: bool,
}

impl HostClock {
    /// The clock as `store` recorded it (none: a fresh one; a damaged one:
    /// see the module doc). Built by the host bridge once its store is open,
    /// with the control feeds on or delegated tasks in the store.
    pub fn load(store: &Store) -> Self {
        Self::with_reader(store, Arc::new(system_reading))
    }

    /// Tests elsewhere in the crate: the clock on `read`'s readings (a
    /// manual clock) instead of the OS's.
    #[cfg(test)]
    pub fn with_readings(
        store: &Store,
        read: impl Fn() -> Option<OsReading> + Send + Sync + 'static,
    ) -> Self {
        Self::with_reader(store, Arc::new(read))
    }

    fn with_reader(store: &Store, read: Reader) -> Self {
        let last = read();
        // A fresh start's epoch, replaced by the record's when one reads.
        let mut state = ClockState::default();
        state.set_epoch(new_epoch());
        let mut clock = HostClock {
            state,
            last,
            read,
            saved: None,
            unsaved: false,
            damaged: None,
        };
        clock.read_record(store);
        clock
    }

    /// Reads the record, at load and again at every reading while one
    /// couldn't be read: the store's row, else the newest retired store's
    /// (`Store::retired_clock`), carried into this store at once (PR 4
    /// review M2). A damaged one is kept as damage (`keep`).
    fn read_record(&mut self, store: &Store) {
        let db = store.state.join("host-work.sqlite");
        // An error names the file that failed: this store's, or a retired
        // one's (PR 4 re-review N1).
        let found = store
            .load_clock()
            .map_err(|e| e.context(db.display().to_string()))
            .and_then(|row| match row {
                Some(value) => Ok(Some((value, None))),
                None => Ok(store
                    .retired_clock()?
                    .map(|(value, path)| (value, Some(path)))),
            });
        let retry = self.damaged.is_some();
        match found {
            Ok(None) => {
                if self.damaged.take().is_some() {
                    self.state.set_epoch(new_epoch());
                    log("its record reads as none now; it starts afresh".into());
                }
            }
            Ok(Some((value, from))) => match parse(&value) {
                Ok(state) => {
                    self.damaged = None;
                    self.state = state;
                    if let Some(path) = &from {
                        log(format!(
                            "its record carried from {} into {} (a store moved aside before the record was written to the new one)",
                            path.display(),
                            db.display()
                        ));
                        match self.last.clone() {
                            Some(r) => {
                                self.persist(store, &r);
                            }
                            None => self.unsaved = true,
                        }
                    } else if retry {
                        log("its record reads again".into());
                    }
                }
                Err(why) => {
                    self.damaged = Some(Damaged {
                        value: Some(value),
                        written: from.is_none(),
                        aside: false,
                    });
                    let kept = self.keep(store);
                    let source = from.as_deref().unwrap_or(&db);
                    log(format!(
                        "its record in {} can't be read ({why}); {}, and delegated work waits for a synchronized clock or a Station time within the cap",
                        source.display(),
                        if kept {
                            "kept aside (table clock_aside)"
                        } else {
                            "not kept aside yet (tried again at every reading), so nothing is written over it"
                        },
                    ));
                }
            },
            Err(e) => {
                if !retry {
                    self.damaged = Some(Damaged {
                        value: None,
                        written: false,
                        aside: false,
                    });
                    log(format!(
                        "its record can't be read ({e:#}); read again at every reading, and delegated work waits (moving that file aside lets the clock start afresh)"
                    ));
                }
            }
        }
    }

    /// A damaged value written into the store's row (when carried) and kept
    /// aside; whether it is kept now.
    fn keep(&mut self, store: &Store) -> bool {
        let at_ms = self.last.as_ref().map_or(0, |r| r.wall_ms);
        let Some(d) = self.damaged.as_mut() else {
            return false;
        };
        let Some(value) = d.value.as_ref() else {
            return false;
        };
        if !d.written {
            if store.put_clock(value).is_err() {
                return false;
            }
            d.written = true;
        }
        if !d.aside {
            if store.keep_clock_aside(at_ms).is_err() {
                return false;
            }
            d.aside = true;
        }
        true
    }

    /// While a damaged record isn't kept aside: its copy, or its read, again.
    fn retry_damaged(&mut self, store: &Store) {
        match &self.damaged {
            Some(d) if !d.aside && d.value.is_some() => {
                if self.keep(store) {
                    log("its damaged record is kept aside now (table clock_aside)".into());
                }
            }
            Some(d) if !d.aside => self.read_record(store),
            _ => {}
        }
    }

    /// One reading (once a second on the pass): §11.6's rules, the record
    /// written when due, `runtime.log` lines for repairs, lowerings and
    /// alerts. What happened.
    pub fn tick(&mut self, store: &Store) -> Vec<ClockEvent> {
        self.observe(store, false)
    }

    /// At an orderly stop: a last reading, written.
    pub fn close(&mut self, store: &Store) {
        self.observe(store, true);
    }

    fn observe(&mut self, store: &Store, force: bool) -> Vec<ClockEvent> {
        let Some(r) = (self.read)() else {
            return Vec::new();
        };
        self.retry_damaged(store);
        let mark = self.state.mark();
        let Step { next, events } = self.state.observe(&r);
        self.state = next;
        log_events(&events);
        let due = force
            || !events.is_empty()
            || mark != self.state.mark()
            || self.unsaved
            || self.persist_due(&r);
        self.last = Some(r.clone());
        match &self.damaged {
            Some(d) if d.aside && r.synced == Synced::Yes => {
                self.damaged = None;
                self.state.set_epoch(new_epoch());
                log(
                    "starts afresh at a synchronized reading; its damaged record stays kept aside"
                        .into(),
                );
                self.persist(store, &r);
            }
            Some(_) => {}
            None if due => {
                self.persist(store, &r);
            }
            None => {}
        }
        events
    }

    /// A Station's `station_time` from `origin`'s heads, observed with a
    /// reading: taken into the floor up to `H` + 10 minutes. A raise of the
    /// floor is written before it counts; one that raises nothing is written
    /// as a reading is, when due (Task 33 review m6): false when beyond the
    /// cap (the origin's gate closes) and when the write failed. While the record is damaged, one within the cap of the
    /// reading starts the clock afresh from it (`ClockState::station_afresh`)
    /// and counts once written; one beyond keeps it waiting (false).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn station(&mut self, origin: &str, station_time_ms: u64, store: &Store) -> bool {
        self.station_time(origin, station_time_ms, store) == StationTime::Within
    }

    /// [`HostClock::station`], saying why one doesn't count: beyond the cap
    /// (the origin's gate closes, with the hourly alert), or not recorded (no
    /// reading, a damaged record not kept aside, or a write that failed).
    /// Called on a Station's `heads` and pages (step 4, Task 33).
    pub fn station_time(
        &mut self,
        origin: &str,
        station_time_ms: u64,
        store: &Store,
    ) -> StationTime {
        let Some(r) = (self.read)() else {
            return StationTime::Unrecorded;
        };
        let aside = self.damaged.as_ref().map(|d| d.aside);
        if aside == Some(false) {
            // Damaged and not kept aside yet: the reading counts as any
            // reading, the Station time not at all, so nothing of it is
            // written later either (PR 4 re-review N2).
            let Step { next, events } = self.state.observe(&r);
            self.state = next;
            log_events(&events);
            self.last = Some(r);
            return StationTime::Unrecorded;
        }
        let mark = self.state.mark();
        let StationStep {
            next,
            within_cap,
            raised,
            events,
        } = match aside {
            Some(true) => self.state.station_afresh(origin, station_time_ms, &r),
            _ => self.state.station(origin, station_time_ms, &r),
        };
        self.state = next;
        log_events(&events);
        self.last = Some(r.clone());
        let verdict = |written: bool| match (written, within_cap) {
            (true, true) => StationTime::Within,
            (_, false) => StationTime::Ahead,
            (false, true) => StationTime::Unrecorded,
        };
        // Written before it counts when it raised the floor; otherwise as a
        // reading is (an event, the mark, a failed write, the minute's
        // write): a `heads` a pass that raises nothing writes no row
        // (Task 33 review m6).
        let due = raised
            || !events.is_empty()
            || mark != self.state.mark()
            || self.unsaved
            || self.persist_due(&r);
        match aside {
            None if !due => verdict(true),
            None => verdict(self.persist(store, &r)),
            Some(true) if within_cap => {
                self.damaged = None;
                self.state.set_epoch(new_epoch());
                log(format!(
                    "starts afresh at the Station time {} from {origin} (the wall clock read {}); its damaged record stays kept aside",
                    utc(station_time_ms),
                    utc(r.wall_ms)
                ));
                verdict(self.persist(store, &r))
            }
            Some(_) => StationTime::Ahead,
        }
    }

    /// `H` and `D` at a reading taken now ([`HostClock::reading`]); zero
    /// when there is none at all. (The runtime reads `reading`.)
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn now(&self) -> DelegatedNow {
        self.reading().unwrap_or(DelegatedNow { h_ms: 0, d_ms: 0 })
    }

    /// `H` and `D` at a reading taken now (each call is a full OS reading:
    /// once a pass). Without one (only the debug hook's file can have none),
    /// the last reading observed, else the record's own values; never the
    /// OS's, whose machine and boot aren't the hook's (PR 4 review D1). None
    /// without a record either.
    pub fn reading(&self) -> Option<DelegatedNow> {
        self.reading_with_boot().map(|(now, _)| now)
    }

    /// [`HostClock::reading`] with the boot-time counter and its boot from
    /// the same reading (none for the record's own values): the pass's
    /// reading, which host senders' key pass compares with a previous
    /// key's ceiling on the counter (review N5).
    pub fn reading_with_boot(&self) -> Option<(DelegatedNow, Option<BootAt>)> {
        match (self.read)().or_else(|| self.last.clone()) {
            Some(r) => Some((
                DelegatedNow {
                    h_ms: self.state.h_ms(&r),
                    d_ms: self.state.deadline_ms(&r),
                },
                Some(boot_at(&r)),
            )),
            None => self
                .state
                .stored_ms()
                .map(|(h_ms, d_ms)| (DelegatedNow { h_ms, d_ms }, None)),
        }
    }

    /// The `atem status` line, as of the latest reading: §11.6's text while
    /// the clock holds deadlines back, and the latest repair or lowering
    /// within a day of `D` (see `status_text`).
    pub fn status_line(&self) -> Option<String> {
        if let Some(d) = &self.damaged {
            return Some(if d.aside { DAMAGED } else { DAMAGED_UNKEPT }.to_string());
        }
        status_text(&self.state, self.last.as_ref()?, cfg!(target_os = "macos"))
    }

    /// The clock as last observed, for a reading taken later (none while its
    /// record is damaged).
    pub fn snapshot(&self) -> Option<ClockSnapshot> {
        self.damaged.is_none().then(|| ClockSnapshot {
            state: self.state.clone(),
            read: self.read.clone(),
            last: self.last.clone(),
        })
    }

    /// A forward jump's anchor is pending (§11.6 "Automatic repair"): `D`
    /// may still be lowered, so nothing is pruned on it meanwhile.
    pub fn anchored(&self) -> bool {
        self.state.anchored()
    }

    /// The stored record was damaged and the clock hasn't started afresh:
    /// delegated work waits.
    pub fn damaged(&self) -> bool {
        self.damaged.is_some()
    }

    /// The store was moved aside for a new host identity and `store` opened
    /// in its place: the clock is the host's, so its record goes on in the
    /// new store at once (a damaged one as it was, so it stays damaged). A
    /// carry that fails is tried again at every reading (a healthy record's
    /// write as any failed write; a damaged one's copy by `retry_damaged`),
    /// and a crash before it is covered by `read_record`'s retired store.
    pub fn moved(&mut self, store: &Store) {
        self.saved = None;
        match self.damaged.as_mut() {
            None => match self.last.clone() {
                Some(r) => {
                    self.persist(store, &r);
                }
                None => self.unsaved = true,
            },
            Some(d) => {
                d.written = false;
                d.aside = false;
                if d.value.is_some() && !self.keep(store) {
                    log("its damaged record couldn't be carried into the new store yet; tried again at every reading".into());
                }
            }
        }
    }

    /// A minute of boot time since the last write, or another boot.
    fn persist_due(&self, r: &OsReading) -> bool {
        self.saved.as_ref().is_none_or(|s| {
            s.boot_id != r.boot_id
                || s.machine != r.machine
                || s.timens_boot_ns != r.timens_boot_ns
                || r.boot_ns < s.boot_ns
                || r.boot_ns - s.boot_ns >= PERSIST_EVERY_NS
        })
    }

    fn persist(&mut self, store: &Store, r: &OsReading) -> bool {
        match store.save_clock(&self.state) {
            Ok(()) => {
                self.unsaved = false;
                self.saved = Some(r.clone());
                true
            }
            Err(e) => {
                if !self.unsaved {
                    log(format!(
                        "its record couldn't be written ({e:#}); trying again at every reading"
                    ));
                }
                self.unsaved = true;
                false
            }
        }
    }
}

/// A stored value as a clock state, or why it isn't one.
fn parse(value: &Value) -> Result<ClockState, String> {
    match value {
        Value::Text(text) => ClockState::from_json(text).map_err(|e| e.to_string()),
        _ => Err("not text".into()),
    }
}

/// The status line for `state` at reading `r` (see `status_line`): what
/// holds deadlines back (`held_back`), then, after `; `, the latest repair or
/// lowering while `D` is less than a day past it (§11.6: `atem status` shows
/// it; ruling T11c).
fn status_text(state: &ClockState, r: &OsReading, macos: bool) -> Option<String> {
    let change = state
        .last_change()
        .filter(|c| state.deadline_ms(r).saturating_sub(c.at_ms) < state::CHANGE_SHOWN_MS)
        .map(change_text);
    match (held_back(state, r, macos), change) {
        (Some(held), Some(change)) => Some(format!("{held}; {change}")),
        (Some(held), None) => Some(held.to_string()),
        (None, change) => change,
    }
}

/// With the mark and no synchronized reading, `D` more than 10 minutes ahead
/// of the wall clock is held back until the lowering, and the text names the
/// fix (`macos`: waiting for its report); without the mark, `H` that far
/// ahead is the went-back alert's state.
fn held_back(state: &ClockState, r: &OsReading, macos: bool) -> Option<&'static str> {
    let ahead = |v: u64| v > r.wall_ms.saturating_add(AHEAD_MS);
    if state.mark() && r.synced != Synced::Yes && ahead(state.deadline_ms(r)) {
        return Some(if macos {
            AHEAD_WAITING
        } else {
            AHEAD_ENABLE_SYNC
        });
    }
    ahead(state.h_ms(r)).then_some(WENT_BACK)
}

/// A repair or lowering as `atem status` shows it, with its values.
fn change_text(change: &Change) -> String {
    let what = match change.kind {
        ChangeKind::Repaired => "repaired a forward jump undone",
        ChangeKind::Lowered => "lowered to the wall clock at a boot's first synchronized reading",
    };
    format!(
        "host clock {what} at {}: {}",
        utc(change.at_ms),
        values(&change.old, &change.new)
    )
}

/// `wall_hw <old> -> <new>[, floor <old> -> <new>]`.
fn values(old: &(u64, Option<u64>), new: &(u64, Option<u64>)) -> String {
    let floor = |v: Option<u64>| v.map_or_else(|| "none".to_string(), utc);
    let mut text = format!("wall_hw {} -> {}", utc(old.0), utc(new.0));
    if old.1.is_some() || new.1.is_some() {
        text.push_str(&format!(", floor {} -> {}", floor(old.1), floor(new.1)));
    }
    text
}

/// The `runtime.log` line of an event: repairs and lowerings with the old
/// and new values (§11.6), the owner alerts (Decision 12); none for the
/// rest.
fn log_line(event: &ClockEvent) -> Option<String> {
    match event {
        ClockEvent::Repaired { old, new } => Some(format!(
            "repaired a forward jump undone: {}",
            values(old, new)
        )),
        ClockEvent::LoweredAtSync { old, new } => Some(format!(
            "lowered to the wall clock at this boot's first synchronized reading: {}",
            values(old, new)
        )),
        ClockEvent::WentBack { wall_ms, h_ms } => Some(format!(
            "host clock went back: the wall clock reads {}, more than 10 minutes below the host's time {}; deadlines keep the host's time",
            utc(*wall_ms),
            utc(*h_ms)
        )),
        ClockEvent::StationAhead {
            origin,
            station_time_ms,
            cap_ms,
        } => Some(format!(
            "Station clock ahead of this host: {origin} sent {}, beyond {}; not taken, and its revocation gate stays closed",
            utc(*station_time_ms),
            utc(*cap_ms)
        )),
        ClockEvent::AnchorArmed | ClockEvent::AnchorDropped | ClockEvent::Guarded(_) => None,
    }
}

fn log_events(events: &[ClockEvent]) {
    for line in events.iter().filter_map(log_line) {
        log(line);
    }
}

#[cfg(test)]
thread_local! {
    /// Lines written on this thread (tests read them).
    static LOGGED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// One `runtime.log` line (the runtime's stderr).
fn log(line: String) {
    eprintln!("atem runtime: host clock: {line}");
    #[cfg(test)]
    LOGGED.with(|l| l.borrow_mut().push(line));
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ`.
fn utc(ms: u64) -> String {
    let secs = i64::try_from(ms / 1000).unwrap_or(i64::MAX);
    let s = secs.rem_euclid(86_400);
    format!(
        "{}T{:02}:{:02}:{:02}.{:03}Z",
        crate::memory::model::format_date(secs),
        s / 3600,
        s / 60 % 60,
        s % 60,
        ms % 1000
    )
}

#[cfg(test)]
#[path = "clock_tests.rs"]
mod tests;
