//! A UTC time on every line a detached daemon writes to its log
//! (`runtime.log`, `cred/agent.log`, a worker's log).
//!
//! The daemons write with `eprintln!` from everywhere, so the choke point is
//! the process's own stderr: at startup, when stderr is a regular file (the
//! log the detached spawn opened), fd 1 and fd 2 become a pipe to a small
//! `atem log-prefix` process that prefixes each line with
//! `2026-12-22T19:14:01.520Z ` and appends it to that file, and that outlives
//! a crash of this process. A terminal, a pipe or a socket is left alone.

use std::io::{Read, Write};

/// `secs`/`millis` since the Unix epoch as RFC 3339 UTC with milliseconds.
pub fn rfc3339_millis(secs: u64, millis: u32) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, d) = civil(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn now() -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    rfc3339_millis(t.as_secs(), t.subsec_millis())
}

/// Prefixes each complete line of what it is given, once, however the input
/// is cut into writes. The prefix is taken when a line's first byte arrives.
pub struct LinePrefixer<W: Write> {
    out: W,
    at_start: bool,
    clock: fn() -> String,
}

impl<W: Write> LinePrefixer<W> {
    pub fn new(out: W, clock: fn() -> String) -> Self {
        Self {
            out,
            at_start: true,
            clock,
        }
    }

    /// At the end of the input: ends a line left unfinished, so the next
    /// writer's first line doesn't continue it.
    pub fn finish(&mut self) {
        if !self.at_start {
            let _ = self.out.write_all(b"\n");
            let _ = self.out.flush();
            self.at_start = true;
        }
    }

    pub fn write_chunk(&mut self, mut data: &[u8]) -> std::io::Result<()> {
        let mut buf = Vec::with_capacity(data.len() + 32);
        while !data.is_empty() {
            if self.at_start {
                buf.extend_from_slice((self.clock)().as_bytes());
                buf.push(b' ');
                self.at_start = false;
            }
            match data.iter().position(|b| *b == b'\n') {
                Some(i) => {
                    buf.extend_from_slice(&data[..=i]);
                    data = &data[i + 1..];
                    self.at_start = true;
                }
                None => {
                    buf.extend_from_slice(data);
                    data = &[];
                }
            }
        }
        self.out.write_all(&buf)?;
        self.out.flush()
    }
}

/// The hidden `atem log-prefix`: copies stdin to stdout (the log file), a UTC
/// time in front of each line, until stdin ends, i.e. until every process that
/// held the pipe's write end is gone, a crashed one included.
pub fn run_prefixer() {
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGTERM, libc::SIG_IGN);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let mut input = std::io::stdin().lock();
    let mut out = std::io::stdout().lock();
    let mut prefixer = LinePrefixer::new(&mut out, now);
    let mut buf = [0u8; 8192];
    loop {
        match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                // A failed write (disk full, I/O error) drops those lines: the
                // pipe is drained to its end whatever happens, or the
                // daemon's next write would fail.
                let _ = prefixer.write_chunk(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    prefixer.finish();
}

/// When stderr is a regular file (the log a detached spawn opened), starts
/// `atem log-prefix` in a session of its own, appending to that file, and
/// points stdout and stderr at its pipe. The prefixer outlives this process
/// and drains the pipe to its end, so the lines a crash, an abort or a
/// SIGKILL leaves still reach the log. If it can't start, stdout and stderr
/// stay as they were (unprefixed).
pub fn install_if_log_file() {
    use std::os::unix::io::{FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(2, &mut st) != 0 || st.st_mode & libc::S_IFMT != libc::S_IFREG {
            return;
        }
        let log_fd = libc::fcntl(2, libc::F_DUPFD_CLOEXEC, 3);
        if log_fd < 0 {
            return;
        }
        let log = std::fs::File::from_raw_fd(log_fd);
        let mut fds = [0; 2];
        // `pipe2` isn't on macOS: `pipe`, then close-on-exec on both ends (the
        // child gets its end as stdin through `Stdio`, which dup2s it).
        if libc::pipe(fds.as_mut_ptr()) != 0 {
            return;
        }
        libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
        let read_end = OwnedFd::from_raw_fd(fds[0]);
        let write_end = OwnedFd::from_raw_fd(fds[1]);
        let Ok(out) = log.try_clone() else { return };
        let mut command = std::process::Command::new(match std::env::current_exe() {
            Ok(exe) => exe,
            Err(_) => return,
        });
        command
            .arg("log-prefix")
            .stdin(std::process::Stdio::from(read_end))
            .stdout(std::process::Stdio::from(out))
            .stderr(std::process::Stdio::from(log));
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
        let Ok(child) = command.spawn() else { return };
        // Never waited for: it ends after this process does.
        drop(child);
        libc::dup2(write_end.as_raw_fd_value(), 1);
        libc::dup2(write_end.as_raw_fd_value(), 2);
    }
}

trait RawValue {
    fn as_raw_fd_value(&self) -> i32;
}
impl RawValue for std::os::unix::io::OwnedFd {
    fn as_raw_fd_value(&self) -> i32 {
        std::os::unix::io::AsRawFd::as_raw_fd(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_rfc3339() {
        assert_eq!(rfc3339_millis(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            rfc3339_millis(1_782_155_641, 520),
            "2026-06-22T19:14:01.520Z"
        );
    }

    #[test]
    fn an_unfinished_line_is_ended_at_the_end_of_input() {
        let mut out = Vec::new();
        let mut p = LinePrefixer::new(&mut out, || "T".to_string());
        p.write_chunk(b"a\nb").unwrap();
        p.finish();
        p.finish();
        assert_eq!(String::from_utf8(out).unwrap(), "T a\nT b\n");
    }

    #[test]
    fn prefixes_each_line_once() {
        let mut out = Vec::new();
        let mut p = LinePrefixer::new(&mut out, || "T".to_string());
        p.write_chunk(b"a\nb").unwrap();
        p.write_chunk(b"c\n\nd\n").unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "T a\nT bc\nT \nT d\n");
    }
}
