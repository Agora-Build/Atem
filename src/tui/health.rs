//! The status row's machine numbers, `C12M43D84`: CPU, memory and disk used,
//! in percent. The frontend runs on the agent's machine, so it
//! reads them itself, on a thread of its own: a disk that doesn't answer
//! never holds up the terminal.

use crate::runtime::workspaces::prepare::filesystem;
use ratatui::{
    style::{Color, Style},
    text::Span,
};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex, PoisonError,
    mpsc::{RecvTimeoutError, Sender, channel},
};
use std::time::{Duration, Instant};

const EVERY: Duration = Duration::from_secs(60);
/// CPU use is the difference of two readings: the second comes early.
const FIRST: Duration = Duration::from_secs(1);
/// More memory or disk used shows in red; more CPU only once it has lasted
/// `LONG`, as a build is meant to use it.
const HIGH: u8 = 90;
const LONG: Duration = Duration::from_secs(5 * 60);

/// What is used, in percent; `None` for one that isn't known.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Health {
    pub cpu: Option<u8>,
    /// The CPU has been above `HIGH` for `LONG` without a break.
    pub cpu_long: bool,
    pub memory: Option<u8>,
    /// Of the disk of the agent's folder.
    pub disk: Option<u8>,
}

impl Health {
    /// `C12M43D84`, always nine columns wide.
    pub fn spans(&self) -> [Span<'static>; 3] {
        let high = |percent: Option<u8>| percent.is_some_and(|p| p > HIGH);
        let part = |letter: char, percent: Option<u8>, red: bool| {
            let text = percent.map_or_else(
                || format!("{letter}--"),
                |p| format!("{letter}{:02}", p.min(99)),
            );
            if red {
                Span::styled(text, Style::default().fg(Color::Red))
            } else {
                Span::raw(text)
            }
        };
        [
            part('C', self.cpu, self.cpu_long),
            part('M', self.memory, high(self.memory)),
            part('D', self.disk, high(self.disk)),
        ]
    }
}

/// Reads the numbers until it is dropped.
pub struct Watch {
    shown: Arc<Mutex<Health>>,
    /// Its end wakes the thread, which ends too.
    _running: Sender<()>,
}

impl Watch {
    /// `folder`: the agent's, whose disk counts.
    pub fn start(folder: PathBuf) -> Self {
        let shown = Arc::new(Mutex::new(Health::default()));
        let theirs = shown.clone();
        let (running, ended) = channel();
        // Without the thread the numbers stay unknown.
        let _ = std::thread::Builder::new()
            .name("health".into())
            .spawn(move || {
                let mut readings = Cpu::default();
                let mut wait = FIRST;
                loop {
                    let (cpu, cpu_long) = readings.next(machine::cpu_ticks(), Instant::now());
                    let health = Health {
                        cpu,
                        cpu_long,
                        memory: machine::memory_used(),
                        disk: disk_used(&folder),
                    };
                    *theirs.lock().unwrap_or_else(PoisonError::into_inner) = health;
                    if ended.recv_timeout(wait) != Err(RecvTimeoutError::Timeout) {
                        return;
                    }
                    wait = EVERY;
                }
            });
        Self {
            shown,
            _running: running,
        }
    }

    pub fn now(&self) -> Health {
        *self.shown.lock().unwrap_or_else(PoisonError::into_inner)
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

    fn text(health: Health) -> String {
        health.spans().iter().map(|s| s.content.as_ref()).collect()
    }

    fn reds(health: Health) -> Vec<String> {
        health
            .spans()
            .iter()
            .filter(|s| s.style.fg == Some(Color::Red))
            .map(|s| s.content.to_string())
            .collect()
    }

    fn health(cpu: u8, memory: u8, disk: u8) -> Health {
        Health {
            cpu: Some(cpu),
            cpu_long: false,
            memory: Some(memory),
            disk: Some(disk),
        }
    }

    #[test]
    fn the_numbers_keep_their_width() {
        assert_eq!(text(health(12, 43, 84)), "C12M43D84");
        assert_eq!(text(health(100, 7, 100)), "C99M07D99");
        assert_eq!(text(Health::default()), "C--M--D--");
    }

    #[test]
    fn red_means_little_memory_or_disk_left() {
        assert!(reds(health(100, 90, 90)).is_empty());
        assert_eq!(reds(health(5, 91, 91)), ["M91", "D91"]);
        assert_eq!(reds(health(100, 100, 0)), ["M99"]);
        assert!(reds(Health::default()).is_empty());
    }

    #[test]
    fn the_cpu_turns_red_once_it_has_been_busy_for_long() {
        let start = Instant::now();
        // One reading a minute, each after a minute of this use; `None` is one
        // that fails. The minutes at which the number is red.
        let red = |uses: &[Option<u64>]| {
            let mut cpu = Cpu::default();
            let mut ticks = Ticks { busy: 0, total: 0 };
            assert_eq!(cpu.next(Some(ticks), start), (None, false));
            let mut red = Vec::new();
            for (minute, used) in (1..).zip(uses) {
                ticks.busy += used.unwrap_or(100);
                ticks.total += 100;
                let now = start + Duration::from_secs(60 * minute);
                if cpu.next(used.map(|_| ticks), now).1 {
                    red.push(minute);
                }
            }
            red
        };
        let busy = Some(91);
        assert_eq!(red(&[busy; 7]), [5, 6, 7]);
        assert_eq!(red(&[Some(90); 7]), [0; 0]);
        // A break starts it over.
        let mut uses = [busy; 11];
        uses[4] = Some(90);
        assert_eq!(red(&uses), [10, 11]);
        // So does a failed reading; the one after it has nothing to compare
        // with.
        uses[4] = None;
        assert_eq!(red(&uses), [11]);
        let long = Health {
            cpu_long: true,
            ..health(100, 5, 5)
        };
        assert_eq!(reds(long), ["C99"]);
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
    fn this_machine_answers_every_number() {
        let watch = Watch::start(std::env::temp_dir().join("atem-no-such-folder"));
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            let Health {
                cpu, memory, disk, ..
            } = watch.now();
            if cpu.is_some() {
                assert!(memory.is_some_and(|m| m > 0), "{memory:?}");
                assert!(
                    disk.is_some(),
                    "a folder that is gone: its disk still counts"
                );
                return;
            }
            assert!(Instant::now() < end, "no CPU figure");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
