//! A UTC time on every line a detached daemon writes to its log
//! (`runtime.log`, `cred/agent.log`, a worker's log).
//!
//! The daemons write with `eprintln!` from everywhere, so the choke point is
//! the process's own stderr: at startup, when stderr is a regular file (the
//! log the detached spawn opened), fd 1 and fd 2 are replaced by a pipe whose
//! reader thread prefixes each line with `2026-12-22T19:14:01.520Z ` and
//! appends it to that file. A terminal, a pipe or a socket is left alone.

use std::io::{Read, Write};
use std::os::unix::io::FromRawFd;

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

/// Installs the prefixing pipe when stderr is a regular file. Best effort:
/// on any failure stdout and stderr stay as they were.
pub fn install_if_log_file() {
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(2, &mut st) != 0 || st.st_mode & libc::S_IFMT != libc::S_IFREG {
            return;
        }
        let log_fd = libc::dup(2);
        if log_fd < 0 {
            return;
        }
        let mut fds = [0; 2];
        if libc::pipe(fds.as_mut_ptr()) != 0 {
            libc::close(log_fd);
            return;
        }
        libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(log_fd, libc::F_SETFD, libc::FD_CLOEXEC);
        let mut reader = std::fs::File::from_raw_fd(fds[0]);
        let mut log = std::fs::File::from_raw_fd(log_fd);
        let spawned = std::thread::Builder::new()
            .name("log-times".into())
            .spawn(move || {
                let mut prefixer = LinePrefixer::new(&mut log, now);
                let mut buf = [0u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let _ = prefixer.write_chunk(&buf[..n]);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
            });
        if spawned.is_err() {
            libc::close(fds[0]);
            libc::close(fds[1]);
            return;
        }
        libc::dup2(fds[1], 1);
        libc::dup2(fds[1], 2);
        libc::close(fds[1]);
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
    fn prefixes_each_line_once() {
        let mut out = Vec::new();
        let mut p = LinePrefixer::new(&mut out, || "T".to_string());
        p.write_chunk(b"a\nb").unwrap();
        p.write_chunk(b"c\n\nd\n").unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "T a\nT bc\nT \nT d\n");
    }
}
