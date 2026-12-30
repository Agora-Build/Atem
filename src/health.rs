//! What is used of this machine, in percent: its CPU, its memory and the
//! disks of the agents' folders. Read on a thread of its own, for the
//! terminal's status row (`tui::health`) and for the owner's apps
//! (`runtime::load_bridge`).

use crate::runtime::test_hooks;
use crate::runtime::workspaces::prepare::filesystem;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex, MutexGuard, PoisonError,
    mpsc::{RecvTimeoutError, Sender, channel},
};
use std::thread::{Builder, JoinHandle};
use std::time::{Duration, Instant};

const EVERY: Duration = Duration::from_secs(60);
/// CPU use is the difference of two readings: the second comes early.
const FIRST: Duration = Duration::from_secs(1);
/// How long a reading waits for the disks.
const ANSWER: Duration = Duration::from_secs(1);
/// More memory or disk used is a warning; more CPU only once it has lasted
/// `LONG`, as a build is meant to use it.
pub const HIGH: u8 = 90;
const LONG: Duration = Duration::from_secs(5 * 60);

/// What is used, in percent; `None` for one that isn't known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reading {
    /// 1 for the first reading; 0: nothing was read yet.
    pub number: u64,
    pub cpu: Option<u8>,
    /// The CPU has been above `HIGH` for `LONG` without a break.
    pub cpu_long: bool,
    pub memory: Option<u8>,
    /// By folder, of its disk; without those that didn't answer.
    pub disks: HashMap<PathBuf, u8>,
}

/// Reads the machine until it is dropped.
pub struct Watch {
    newest: Arc<Mutex<Arc<Reading>>>,
    folders: Arc<Mutex<Vec<PathBuf>>>,
    /// Its end wakes the thread, which ends too.
    _running: Sender<()>,
}

impl Watch {
    /// `folders`: whose disks count, as [`Watch::set_folders`].
    pub fn start<'a>(folders: impl Iterator<Item = &'a PathBuf>) -> Self {
        let (running, ended) = channel();
        let watch = Self {
            newest: Default::default(),
            folders: Arc::new(Mutex::new(folders.cloned().collect())),
            _running: running,
        };
        let (newest, folders) = (watch.newest.clone(), watch.folders.clone());
        // Without the thread the numbers stay unknown.
        let _ = Builder::new().name("health".into()).spawn(move || {
            let (mut cpus, mut disks) = (Cpu::default(), Disks::default());
            let mut wait = FIRST;
            for number in 1.. {
                let (cpu, cpu_long) = cpus.next(machine::cpu_ticks(), Instant::now());
                let memory = machine::memory_used();
                let folders = lock(&folders).iter().cloned().collect();
                let reading = Reading {
                    number,
                    cpu,
                    cpu_long,
                    memory,
                    disks: disks.read(folders, disk_used),
                };
                *lock(&newest) = Arc::new(reading);
                if ended.recv_timeout(wait) != Err(RecvTimeoutError::Timeout) {
                    return;
                }
                wait = test_hooks::health_every().unwrap_or(EVERY);
            }
        });
        watch
    }

    /// The folders whose disks count from the next reading on. One may come
    /// twice; its disk is asked once.
    pub fn set_folders<'a>(&self, folders: impl Iterator<Item = &'a PathBuf> + Clone) {
        let mut kept = lock(&self.folders);
        if !folders.clone().eq(kept.iter()) {
            *kept = folders.cloned().collect();
        }
    }

    /// The newest reading.
    pub fn now(&self) -> Arc<Reading> {
        lock(&self.newest).clone()
    }

    /// One that reads nothing and shows `reading`.
    #[cfg(test)]
    pub fn showing(reading: Reading) -> Self {
        Self {
            newest: Arc::new(Mutex::new(Arc::new(reading))),
            folders: Default::default(),
            _running: channel().0,
        }
    }
}

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The disks' readings. A disk may never answer (a mount whose server is
/// gone), so each question has a short thread of its own.
#[derive(Default)]
struct Disks {
    /// The questions that have no answer yet: such a folder isn't asked
    /// again.
    asked: HashMap<PathBuf, JoinHandle<()>>,
}

impl Disks {
    /// What `used` says of each of `folders`, of those it answers for within
    /// `ANSWER`.
    fn read(
        &mut self,
        folders: HashSet<PathBuf>,
        used: impl Fn(&Path) -> Option<u8> + Clone + Send + 'static,
    ) -> HashMap<PathBuf, u8> {
        self.asked.retain(|_, question| !question.is_finished());
        let (answers, answered) = channel();
        for folder in folders {
            if self.asked.contains_key(&folder) {
                continue;
            }
            let (used, answers, of) = (used.clone(), answers.clone(), folder.clone());
            let question = Builder::new().name("disk".into()).spawn(move || {
                let used = used(&of);
                let _ = answers.send((of, used));
            });
            if let Ok(question) = question {
                self.asked.insert(folder, question);
            }
        }
        // Theirs are the last ones: the wait ends once all have answered.
        drop(answers);
        let end = Instant::now() + ANSWER;
        let mut disks = HashMap::new();
        while let Ok((folder, used)) =
            answered.recv_timeout(end.saturating_duration_since(Instant::now()))
        {
            disks.extend(used.map(|used| (folder, used)));
        }
        disks
    }
}

/// The time all cores have spent since the machine started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ticks {
    busy: u64,
    total: u64,
}

/// `part` of `whole` in percent, rounded down.
fn percent(part: u64, whole: u64) -> Option<u8> {
    (whole > 0).then(|| (u128::from(part) * 100 / u128::from(whole)).min(100) as u8)
}

fn cpu_used(before: Ticks, now: Ticks) -> Option<u8> {
    percent(
        now.busy.saturating_sub(before.busy),
        now.total.saturating_sub(before.total),
    )
}

/// The CPU's readings so far.
#[derive(Default)]
struct Cpu {
    last: Option<(Ticks, Instant)>,
    /// Since when it has been above `HIGH` without a break.
    busy_since: Option<Instant>,
}

impl Cpu {
    /// Its use since the last reading, and whether it has been above `HIGH`
    /// for `LONG`.
    fn next(&mut self, ticks: Option<Ticks>, now: Instant) -> (Option<u8>, bool) {
        let last = std::mem::replace(&mut self.last, ticks.map(|ticks| (ticks, now)));
        let used = last
            .zip(ticks)
            .and_then(|((before, at), ticks)| Some((cpu_used(before, ticks)?, at)));
        self.busy_since = used
            .filter(|(cpu, _)| *cpu > HIGH)
            .map(|(_, at)| self.busy_since.unwrap_or(at));
        let long = self.busy_since.is_some_and(|since| now - since >= LONG);
        (used.map(|(cpu, _)| cpu), long)
    }
}

/// `df`'s number on Linux: the blocks kept for root count neither as used nor
/// as free, and a part of a percent counts as used.
fn disk_used(folder: &Path) -> Option<u8> {
    let disk = filesystem(folder).ok()?;
    // Their widths differ by platform.
    #[allow(clippy::unnecessary_cast)]
    let (all, unused, free) = (
        disk.f_blocks as u64,
        disk.f_bfree as u64,
        disk.f_bavail as u64,
    );
    percent(free, all.saturating_sub(unused) + free).map(|free| 100 - free)
}

#[cfg(not(target_os = "macos"))]
mod machine {
    use super::{Ticks, percent};

    pub fn cpu_ticks() -> Option<Ticks> {
        ticks(&std::fs::read_to_string("/proc/stat").ok()?)
    }

    /// The `cpu` line: user, nice, system, idle, iowait, irq, softirq, steal.
    pub fn ticks(stat: &str) -> Option<Ticks> {
        let times = stat
            .lines()
            .next()?
            .strip_prefix("cpu ")?
            .split_whitespace()
            .take(8)
            .map(|n| n.parse().ok())
            .collect::<Option<Vec<u64>>>()?;
        let total = times.iter().sum();
        let idle = times.get(3)? + times.get(4)?;
        Some(Ticks {
            busy: total - idle,
            total,
        })
    }

    pub fn memory_used() -> Option<u8> {
        used(&std::fs::read_to_string("/proc/meminfo").ok()?)
    }

    /// What programs can't have any more: the file cache doesn't count.
    pub fn used(meminfo: &str) -> Option<u8> {
        let kb = |name: &str| {
            meminfo
                .lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()
        };
        let total = kb("MemTotal")?;
        percent(total.saturating_sub(kb("MemAvailable")?), total)
    }
}

#[cfg(target_os = "macos")]
mod machine {
    use super::{Ticks, percent};

    /// `host_statistics64`'s answer for `flavor`, which fills a `T`.
    fn statistics<T>(flavor: libc::c_int) -> Option<T> {
        let mut answer = std::mem::MaybeUninit::<T>::zeroed();
        let mut count = (size_of::<T>() / size_of::<libc::integer_t>()) as u32;
        // `T` is one of the kernel's structs of integers, for which all
        // zeroes is a value; the kernel writes at most `count` integers.
        unsafe {
            #[allow(deprecated)]
            let host = libc::mach_host_self();
            let status =
                libc::host_statistics64(host, flavor, answer.as_mut_ptr().cast(), &mut count);
            (status == libc::KERN_SUCCESS).then(|| answer.assume_init())
        }
    }

    pub fn cpu_ticks() -> Option<Ticks> {
        let load: libc::host_cpu_load_info = statistics(libc::HOST_CPU_LOAD_INFO)?;
        let total = load.cpu_ticks.iter().map(|&t| u64::from(t)).sum();
        let idle = u64::from(load.cpu_ticks[libc::CPU_STATE_IDLE as usize]);
        Some(Ticks {
            busy: total - idle,
            total,
        })
    }

    /// Activity Monitor's "Memory Used": the programs' own memory, wired
    /// memory and what the compressor holds.
    pub fn memory_used() -> Option<u8> {
        let pages: libc::vm_statistics64 = statistics(libc::HOST_VM_INFO64)?;
        let own =
            u64::from(pages.internal_page_count).saturating_sub(u64::from(pages.purgeable_count));
        let kept = u64::from(pages.wire_count) + u64::from(pages.compressor_page_count);
        // Of the pages the kernel counts: their size differs from the
        // process's under Rosetta.
        let all = kept
            + u64::from(pages.free_count)
            + u64::from(pages.active_count)
            + u64::from(pages.inactive_count);
        percent(own + kept, all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cpu_is_high_for_long_after_five_minutes_without_a_break() {
        let start = Instant::now();
        // One reading a minute, each after a minute of this use; `None` is one
        // that fails. The minutes at which it has been high for long.
        let long = |uses: &[Option<u64>]| {
            let mut cpu = Cpu::default();
            let mut ticks = Ticks { busy: 0, total: 0 };
            assert_eq!(cpu.next(Some(ticks), start), (None, false));
            let mut long = Vec::new();
            for (minute, used) in (1..).zip(uses) {
                ticks.busy += used.unwrap_or(100);
                ticks.total += 100;
                let now = start + Duration::from_secs(60 * minute);
                if cpu.next(used.map(|_| ticks), now).1 {
                    long.push(minute);
                }
            }
            long
        };
        let busy = Some(91);
        assert_eq!(long(&[busy; 7]), [5, 6, 7]);
        assert_eq!(long(&[Some(90); 7]), [0; 0]);
        // A break starts it over.
        let mut uses = [busy; 11];
        uses[4] = Some(90);
        assert_eq!(long(&uses), [10, 11]);
        // So does a failed reading; the one after it has nothing to compare
        // with.
        uses[4] = None;
        assert_eq!(long(&uses), [11]);
    }

    #[test]
    fn cpu_use_is_what_two_readings_differ_by() {
        let at = |busy, total| Ticks { busy, total };
        assert_eq!(cpu_used(at(100, 1000), at(150, 1200)), Some(25));
        assert_eq!(cpu_used(at(100, 1000), at(100, 1000)), None);
        // A counter that starts over.
        assert_eq!(cpu_used(at(100, 1000), at(3, 20)), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_counts_neither_waiting_nor_the_file_cache_as_used() {
        assert_eq!(
            machine::ticks("cpu  10 1 5 70 4 2 3 5 9 9\ncpu0 1 1 1 1 1 1 1 1 1 1\n"),
            Some(Ticks {
                busy: 26,
                total: 100
            })
        );
        assert_eq!(machine::ticks("intr 1 2 3\n"), None);
        assert_eq!(
            machine::used("MemTotal: 200 kB\nMemFree: 10 kB\nMemAvailable: 150 kB\n"),
            Some(25)
        );
        assert_eq!(machine::used("MemTotal: 200 kB\n"), None);
    }

    #[test]
    fn a_disk_that_doesnt_answer_is_left_out_and_not_asked_again() {
        let folder = |name: &str| PathBuf::from(name);
        let folders = || HashSet::from([folder("/fine"), folder("/dead"), folder("/unknown")]);
        let asked = Arc::new(Mutex::new(Vec::new()));
        // `/dead` answers once `hang` is dropped.
        let (hang, hung) = channel::<()>();
        let hung = Arc::new(Mutex::new(hung));
        let used = {
            let asked = asked.clone();
            move |at: &Path| {
                lock(&asked).push(at.to_path_buf());
                match at.to_str() {
                    Some("/fine") => Some(84),
                    Some("/dead") => lock(&hung).recv().map_or(Some(7), |()| None),
                    _ => None,
                }
            }
        };
        let times = |name: &str| {
            lock(&asked)
                .iter()
                .filter(|at| **at == folder(name))
                .count()
        };
        let fine = HashMap::from([(folder("/fine"), 84)]);
        let mut disks = Disks::default();
        for reading in 1..=2 {
            assert_eq!(disks.read(folders(), used.clone()), fine);
            assert_eq!((times("/fine"), times("/dead")), (reading, 1));
        }
        // Once it has answered, too late for this reading, it is asked again.
        drop(hang);
        let end = Instant::now() + Duration::from_secs(20);
        while disks.asked.values().any(|question| !question.is_finished()) {
            assert!(Instant::now() < end, "the question never ended");
            std::thread::sleep(Duration::from_millis(5));
        }
        let both = HashMap::from([(folder("/fine"), 84), (folder("/dead"), 7)]);
        assert_eq!(disks.read(folders(), used), both);
    }

    #[test]
    fn this_machine_answers_every_number() {
        let gone = std::env::temp_dir().join("atem-no-such-folder");
        let watch = Watch::start([&gone, &gone].into_iter());
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            let now = watch.now();
            if now.cpu.is_some() {
                assert!(now.number > 1, "a use needs two readings");
                assert!(now.memory.is_some_and(|m| m > 0), "{now:?}");
                // A folder that is gone: its disk still counts.
                assert!(now.disks.contains_key(&gone), "{now:?}");
                return;
            }
            assert!(Instant::now() < end, "no CPU figure");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
