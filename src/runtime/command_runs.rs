//! The commands a person runs in a session's folder (the CMD tab;
//! designs/agent-hosting.md "Commands"): each in a login shell of its own,
//! whose output is kept here for the devices that look. Who may run one is
//! checked before; no command and no output is logged or stored.
use super::command_session as processes;
use super::host_clock::os::boot_ns;
use super::host_work::BASIC_ENV;
use crate::chat::session::redact;
use crate::memory::secrets::{LineRedactor, is_token_char, opens_private_key};
use crate::pty_open;
use crate::session_protocol::membership::host_now;
use atem_client::session::commands::{self as wire, MAX_READ_BYTES, MAX_RUNS, RunState};
use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::unix::pipe::Receiver;
use tokio::process::Child;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::time::{Instant, sleep, sleep_until};

/// Kept of a run's output: this much of its start and of its end.
const EDGE: usize = 128 * 1024;
/// How long a run may take. The time the machine sleeps doesn't count: the
/// command sleeps too.
const LONGEST: Duration = Duration::from_secs(30 * 60);
/// From TERM to KILL.
const GRACE: Duration = Duration::from_secs(3);
/// The same when the runtime ends.
const LAST_GRACE: Duration = Duration::from_secs(1);
/// How long a killed run's output may stay open: a program that left the
/// session may hold it.
const DRAIN: Duration = Duration::from_millis(250);
/// After this long without output, what can be shown of an unfinished line is.
const IDLE: Duration = Duration::from_millis(250);
/// The most of an unfinished line that is held back.
const HELD: usize = 16 * 1024;

/// A part of a run's output. Positions count the bytes of all of it.
#[derive(Debug, PartialEq, Eq)]
pub struct Piece {
    /// Where it starts: past the position asked for when that is left out.
    pub from: u64,
    pub text: String,
    /// Where to read on.
    pub next: u64,
}

/// A command to run.
pub struct NewRun {
    pub run_id: String,
    pub device_id: String,
    pub text: String,
    pub folder: PathBuf,
}

/// A command runs in this session already.
#[derive(Debug, PartialEq, Eq)]
pub struct Busy;

/// How commands run.
#[derive(Clone)]
pub(super) struct Terms {
    shell: OsString,
    env: Vec<(OsString, OsString)>,
    longest: Duration,
    grace: Duration,
}

impl Terms {
    /// The user's login shell, with what an agent gets of the runtime's
    /// environment: nothing of a session, a profile or a sign-in.
    #[cfg_attr(test, allow(dead_code))]
    fn of_the_user() -> Self {
        let shell = pty_open::login_shell();
        Self {
            env: environment(&shell, |name| std::env::var_os(name)),
            shell,
            longest: LONGEST,
            grace: GRACE,
        }
    }
}

fn environment(
    shell: &OsString,
    var: impl Fn(&str) -> Option<OsString>,
) -> Vec<(OsString, OsString)> {
    BASIC_ENV
        .into_iter()
        .filter_map(|name| {
            let value = match name {
                "SHELL" => shell.clone(),
                "TERM" => "dumb".into(),
                _ => var(name)?,
            };
            Some((name.into(), value))
        })
        .collect()
}

/// The runs of this host's sessions.
#[derive(Default)]
pub struct CommandRuns {
    /// By session, the oldest first.
    sessions: HashMap<String, VecDeque<Arc<Run>>>,
    /// Those whose processes may still be there, a closed session's too.
    live: Vec<(Arc<Run>, JoinHandle<()>)>,
    /// Where each has its mark while it runs (`runtime/commands`).
    marks: Option<PathBuf>,
    /// A test never runs anything in the user's own shell.
    #[cfg(test)]
    pub(super) terms: Option<Terms>,
}

impl CommandRuns {
    /// The runs of a runtime that marks them in the folder `marks`.
    pub fn marked_in(marks: Option<PathBuf>) -> Self {
        Self {
            marks,
            ..Self::default()
        }
    }

    /// Ends what an earlier runtime left when it was killed, within
    /// [`LAST_GRACE`].
    pub async fn end_left(&self) {
        if let Some(marks) = &self.marks {
            processes::end_marked(marks, LAST_GRACE).await;
        }
    }

    /// Runs `new` in `session`.
    pub fn start(&mut self, session: &str, new: NewRun) -> Result<wire::Run, Busy> {
        #[cfg(not(test))]
        let terms = Terms::of_the_user();
        #[cfg(test)]
        let terms = self.terms.clone().expect("the test's own terms");
        self.live.retain(|(_, thread)| !thread.is_finished());
        let runs = self.sessions.entry(session.into()).or_default();
        if runs.iter().any(|run| run.is_running()) {
            return Err(Busy);
        }
        // None runs, so the oldest one has finished.
        if runs.len() == MAX_RUNS {
            runs.pop_front();
        }
        let (stop, stops) = unbounded_channel();
        let run = Arc::new(Run {
            run_id: new.run_id,
            device_id: new.device_id,
            text: new.text,
            started_at: host_now().wall_ms,
            started: boot_ns(),
            stop,
            shell: OnceLock::new(),
            now: Mutex::new(Now {
                state: RunState::Running,
                ended: None,
                output: Output::default(),
            }),
        });
        runs.push_back(run.clone());
        // A thread of its own: however much a command prints, the runtime
        // doesn't wait for it.
        let (of, folder, marks) = (run.clone(), new.folder, self.marks.clone());
        let thread = std::thread::Builder::new()
            .name("command".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                match runtime {
                    Ok(runtime) => runtime.block_on(of.carry(&terms, folder, marks, stops)),
                    Err(_) => of.over(RunState::Failed),
                }
            });
        match thread {
            Ok(thread) => self.live.push((run.clone(), thread)),
            Err(_) => run.over(RunState::Failed),
        }
        Ok(run.info())
    }

    /// The runs of `session` as they are now, the oldest first.
    pub fn list(&self, session: &str) -> Vec<wire::Run> {
        self.runs(session).map(|run| run.info()).collect()
    }

    /// One of them; `None`: there is no such run.
    pub fn get(&self, session: &str, run_id: &str) -> Option<wire::Run> {
        self.find(session, run_id).map(|run| run.info())
    }

    /// Whether a run of any session has this id.
    pub fn is_taken(&self, run_id: &str) -> bool {
        self.sessions
            .keys()
            .any(|sid| self.find(sid, run_id).is_some())
    }

    /// The runs of `session` that aren't as `told`; one that only has more
    /// output than that when `more`.
    pub fn changed(
        &self,
        session: &str,
        told: &HashMap<String, (RunState, u64)>,
        more: bool,
    ) -> Vec<wire::Run> {
        self.runs(session)
            .filter(|run| {
                let now = run.now();
                match told.get(&run.run_id) {
                    Some((state, size)) if *state == now.state => more && *size != now.output.size,
                    _ => true,
                }
            })
            .map(|run| run.info())
            .collect()
    }

    /// The output of a run from `from` on; `None`: there is no such run.
    pub fn read(&self, session: &str, run_id: &str, from: u64) -> Option<Piece> {
        let run = self.find(session, run_id)?;
        Some(run.now().output.read(from))
    }

    /// Whether `pid` is the shell of a command that may still run.
    pub fn is_shell(&self, pid: u32) -> bool {
        self.live.iter().any(|(run, thread)| {
            !thread.is_finished() && run.shell.get().is_some_and(|shell| shell.pid == pid)
        })
    }

    /// Stops a run, whoever started it; nothing for one that ended. `None`:
    /// there is no such run.
    pub fn stop(&self, session: &str, run_id: &str) -> Option<wire::Run> {
        let run = self.find(session, run_id)?;
        run.stop();
        Some(run.info())
    }

    /// Commands were turned off: all of them stop.
    pub fn stop_all(&self) {
        for run in self.sessions.values().flatten() {
            run.stop();
        }
    }

    /// Stops what runs in a session that is over, and keeps nothing of one
    /// that is gone. `live`: whether a session is running; `None`: gone.
    pub fn follow(&mut self, live: impl Fn(&str) -> Option<bool>) {
        self.sessions.retain(|session, runs| {
            let live = live(session);
            if live != Some(true) {
                runs.iter().for_each(|run| run.stop());
            }
            live.is_some()
        });
    }

    /// The runtime ends: so does every command, within [`LAST_GRACE`], but the
    /// one in the session `but`, which asked for that end and starts the next
    /// runtime: it goes on by itself.
    pub async fn end(&mut self, but: Option<u32>) {
        self.live.retain(|(run, _)| {
            let goes_on = but.is_some() && run.shell.get().map(|shell| shell.pid) == but;
            if goes_on {
                run.unmark();
                eprintln!("atem runtime: command {} goes on by itself", run.run_id);
            }
            !goes_on
        });
        for (run, _) in &self.live {
            let _ = run.stop.send(Stop::Last);
        }
        let latest = Instant::now() + LAST_GRACE + 2 * DRAIN;
        while self.live.iter().any(|(_, thread)| !thread.is_finished()) && Instant::now() < latest {
            sleep(Duration::from_millis(10)).await;
        }
    }

    fn runs(&self, session: &str) -> impl Iterator<Item = &Arc<Run>> {
        self.sessions.get(session).into_iter().flatten()
    }

    fn find(&self, session: &str, run_id: &str) -> Option<&Arc<Run>> {
        self.runs(session).find(|run| run.run_id == run_id)
    }
}

enum Stop {
    Asked,
    /// The runtime ends.
    Last,
}

struct Run {
    run_id: String,
    device_id: String,
    text: String,
    started_at: u64,
    /// The same on the clock that counts the machine's sleep, as the clocks of
    /// the apps do.
    started: u64,
    stop: UnboundedSender<Stop>,
    /// Once it was started.
    shell: OnceLock<Shell>,
    now: Mutex<Now>,
}

/// The shell a command runs in. Its pid is the id of their session.
struct Shell {
    pid: u32,
    mark: Option<PathBuf>,
}

/// What changes of a run.
struct Now {
    state: RunState,
    /// When (ms on the host's clock) and after how many ms.
    ended: Option<(u64, u64)>,
    output: Output,
}

impl Run {
    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_running(&self) -> bool {
        self.now().state == RunState::Running
    }

    fn elapsed_ms(&self) -> u64 {
        boot_ns().saturating_sub(self.started) / 1_000_000
    }

    fn info(&self) -> wire::Run {
        let now = self.now();
        wire::Run {
            run_id: self.run_id.clone(),
            device_id: self.device_id.clone(),
            text: self.text.clone(),
            started_at: self.started_at,
            ended_at: now.ended.map(|(at, _)| at),
            elapsed_ms: now.ended.map_or_else(|| self.elapsed_ms(), |(_, ms)| ms),
            state: now.state,
            size: now.output.size,
        }
    }

    fn stop(&self) {
        if self.is_running() {
            let _ = self.stop.send(Stop::Asked);
        }
    }

    fn over(&self, state: RunState) {
        let mut now = self.now();
        now.state = state;
        now.ended = Some((host_now().wall_ms, self.elapsed_ms()));
        now.output.finish();
        let how = match state {
            RunState::Exited(code) => format!("exit code {code}"),
            _ => state.as_str().replace('_', " "),
        };
        let (run_id, device_id) = (&self.run_id, &self.device_id);
        eprintln!("atem runtime: command {run_id} of {device_id}: {how}");
    }

    fn unmark(&self) {
        if let Some(mark) = self.shell.get().and_then(|shell| shell.mark.as_ref()) {
            let _ = std::fs::remove_file(mark);
        }
    }

    /// Runs the command to its end, with a mark in `marks` meanwhile.
    async fn carry(
        &self,
        terms: &Terms,
        folder: PathBuf,
        marks: Option<PathBuf>,
        stops: UnboundedReceiver<Stop>,
    ) {
        let Ok((child, pipe)) = start(terms, folder, &self.text) else {
            return self.over(RunState::Failed);
        };
        let pid = child.id().expect("a child that wasn't waited for");
        let mark = marks.and_then(|marks| processes::mark(&marks, pid));
        let _ = self.shell.set(Shell { pid, mark });
        self.watch(terms, pid, child, pipe, stops).await;
        self.unmark();
    }

    /// A run is over when its shell has ended and its output is closed, as with
    /// ssh. So a server started with `&` keeps the run going, and one whose
    /// output goes elsewhere goes on by itself. `session` has the shell's pid,
    /// which stays taken until the shell is waited for, after its output closed.
    async fn watch(
        &self,
        terms: &Terms,
        session: u32,
        mut child: Child,
        mut pipe: Receiver,
        mut stops: UnboundedReceiver<Stop>,
    ) {
        let longest = Instant::now() + terms.longest;
        let mut cleaner = Cleaner::default();
        let mut redactor = Redactor::default();
        let mut buffer = vec![0; 64 * 1024];
        let mut open = true;
        let mut idle = None;
        // How it ends, and when the next step to that is due: KILL, then no
        // more waiting.
        let mut ending: Option<(RunState, Instant)> = None;
        let mut killed = false;
        let status = loop {
            let due = ending.map_or(longest, |(_, due)| due);
            tokio::select! {
                biased;
                Some(stop) = stops.recv() => {
                    let kill = Instant::now() + stop.grace(terms);
                    match &mut ending {
                        None => {
                            processes::signal(session, libc::SIGTERM);
                            ending = Some((RunState::Stopped, kill));
                        }
                        Some((_, due)) => *due = kill.min(*due),
                    }
                }
                _ = sleep_until(due) => match &mut ending {
                    None => {
                        processes::signal(session, libc::SIGTERM);
                        ending = Some((RunState::TimedOut, due + terms.grace));
                    }
                    Some((_, due)) if !killed => {
                        processes::signal(session, libc::SIGKILL);
                        killed = true;
                        *due += DRAIN;
                    }
                    Some(_) => break None,
                },
                read = pipe.read(&mut buffer), if open => {
                    let read = read.unwrap_or(0);
                    open = read > 0;
                    let began = Instant::now();
                    let mut text = String::new();
                    cleaner.push(&buffer[..read], &mut text);
                    if !open {
                        cleaner.end(&mut text);
                    }
                    let mut shown = String::new();
                    redactor.push(&text, &mut shown);
                    if !open {
                        redactor.end(&mut shown);
                    }
                    self.now().output.push(&shown);
                    idle = open.then(|| Instant::now() + IDLE);
                    // One that prints without end waits here: this takes a
                    // quarter of a CPU at most.
                    if open {
                        sleep(3 * began.elapsed()).await;
                    }
                }
                _ = sleep_until(idle.unwrap_or(due)), if idle.is_some() => {
                    idle = None;
                    let mut shown = String::new();
                    redactor.idle(&mut shown);
                    self.now().output.push(&shown);
                }
                status = child.wait(), if !open => break status.ok(),
            }
        };
        if open {
            let mut shown = String::new();
            redactor.end(&mut shown);
            self.now().output.push(&shown);
        }
        self.over(match (ending, status) {
            (Some((state, _)), _) => state,
            (None, Some(status)) => RunState::Exited(exit_code(status)),
            (None, None) => RunState::Failed,
        });
        // A stop takes what is left of the session too, whose output goes
        // elsewhere.
        let Some((_, mut kill)) = ending.filter(|_| !killed) else {
            return;
        };
        while processes::is_there(session) {
            if Instant::now() >= kill {
                return processes::signal(session, libc::SIGKILL);
            }
            tokio::select! {
                Some(stop) = stops.recv() => {
                    kill = kill.min(Instant::now() + stop.grace(terms));
                }
                _ = sleep(Duration::from_millis(20)) => {}
            }
        }
    }
}

impl Stop {
    fn grace(&self, terms: &Terms) -> Duration {
        match self {
            Stop::Asked => terms.grace,
            Stop::Last => LAST_GRACE.min(terms.grace),
        }
    }
}

fn start(terms: &Terms, folder: PathBuf, text: &str) -> std::io::Result<(Child, Receiver)> {
    let (output, writer) = std::io::pipe()?;
    let output = Receiver::from_owned_fd(output.into())?;
    let mut command = std::process::Command::new(&terms.shell);
    command
        .arg("-lc")
        .arg(text)
        .current_dir(folder)
        .env_clear()
        .envs(terms.env.iter().map(|(name, value)| (name, value)))
        .stdin(Stdio::null())
        .stdout(writer.try_clone()?)
        .stderr(writer);
    pty_open::on_no_terminal(&mut command);
    // The pipe's writers of this process go with the command.
    let child = tokio::process::Command::from(command).spawn()?;
    Ok((child, output))
}

/// As a shell says it: 128 and the signal's number for one that a signal
/// ended.
fn exit_code(status: std::process::ExitStatus) -> u8 {
    use std::os::unix::process::ExitStatusExt;
    let signal = || status.signal().map(|signal| 128 + signal);
    status.code().or_else(signal).unwrap_or_default() as u8
}

/// `text`, all of what a program printed, as a run's output is shown.
pub fn shown(text: &str) -> String {
    let mut plain = String::new();
    Cleaner::default().text(text, &mut plain);
    redact(&plain)
}

/// Makes plain text of what a program prints: no escape sequence and no
/// control character but line breaks and tabs. What two reads cut in half is
/// kept for the next one.
#[derive(Default)]
struct Cleaner {
    /// The first bytes of a character.
    cut: Vec<u8>,
    escape: Escape,
    /// The last thing was a `\r`, already a line break: a `\n` adds none.
    after_return: bool,
}

/// Where in an escape sequence the text is.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Escape {
    #[default]
    None,
    /// After ESC, and what may come before the last character.
    Begun,
    /// `ESC [` up to its last character.
    Control,
    /// A string (a title, a link) up to BEL or `ESC \`, or the line's end.
    Text,
}

impl Cleaner {
    fn push(&mut self, bytes: &[u8], out: &mut String) {
        let mut joined = std::mem::take(&mut self.cut);
        let mut rest = match joined.is_empty() {
            true => bytes,
            false => {
                joined.extend_from_slice(bytes);
                &joined[..]
            }
        };
        loop {
            let error = match std::str::from_utf8(rest) {
                Ok(text) => return self.text(text, out),
                Err(error) => error,
            };
            let (good, bad) = rest.split_at(error.valid_up_to());
            self.text(std::str::from_utf8(good).unwrap_or_default(), out);
            let Some(bytes) = error.error_len() else {
                self.cut = bad.to_vec();
                return;
            };
            self.text("\u{fffd}", out);
            rest = &bad[bytes..];
        }
    }

    /// No more comes.
    fn end(&mut self, out: &mut String) {
        if !std::mem::take(&mut self.cut).is_empty() {
            self.text("\u{fffd}", out);
        }
    }

    fn text(&mut self, text: &str, out: &mut String) {
        for c in text.chars() {
            self.escape = match (self.escape, c) {
                // Starts one, or ends a string and starts what follows.
                (_, '\x1b') => Escape::Begun,
                (Escape::Text, '\x07' | '\x18' | '\x1a') => Escape::None,
                // One without an end takes no more than its line.
                (Escape::Text, '\n') => {
                    self.plain(c, out);
                    Escape::None
                }
                (Escape::Text, _) => Escape::Text,
                (Escape::Begun, '[') => Escape::Control,
                (Escape::Begun, ']' | 'P' | 'X' | '^' | '_') => Escape::Text,
                (Escape::Begun, ' '..='/') => Escape::Begun,
                (Escape::Begun, '0'..='~') => Escape::None,
                (Escape::Control, ' '..='?') => Escape::Control,
                (Escape::Control, '@'..='~') => Escape::None,
                // No part of a sequence: a broken one ends here.
                _ => {
                    self.plain(c, out);
                    Escape::None
                }
            };
        }
    }

    fn plain(&mut self, c: char, out: &mut String) {
        let after_return = std::mem::replace(&mut self.after_return, c == '\r');
        match c {
            '\r' | '\n' if after_return => {}
            '\r' | '\n' => out.push('\n'),
            '\t' => out.push(c),
            _ if c.is_control() => {}
            _ => out.push(c),
        }
    }
}

/// Takes the credentials' values out of the text, as out of what the chat
/// relays, which goes line by line: so an unfinished line is held back from
/// where a value may go on.
#[derive(Default)]
struct Redactor {
    lines: LineRedactor,
    held: String,
    /// What was replaced goes on: the rest of it is left out.
    inside: Option<Inside>,
}

enum Inside {
    Value,
    KeyLine,
}

impl Redactor {
    fn push(&mut self, mut text: &str, out: &mut String) {
        if let Some(inside) = &self.inside {
            let end = match inside {
                Inside::Value => text.find(|c| !is_token_char(c)),
                Inside::KeyLine => text.find('\n'),
            };
            let Some(end) = end else { return };
            self.inside = None;
            text = &text[end..];
        }
        self.held.push_str(text);
        if let Some(at) = self.held.rfind('\n') {
            self.pass(at + 1, out);
        }
        while self.held.len() > HELD {
            let end = self.last_word();
            let end = if end > 0 { end } else { self.last_value() };
            if end > 0 {
                self.pass(end, out);
                continue;
            }
            // One value, or one line of a key, longer than what is held.
            let key = opens_private_key(&self.held);
            self.pass(self.held.len(), out);
            if key {
                self.inside = Some(Inside::KeyLine);
            } else if out.ends_with("[redacted]") {
                self.inside = Some(Inside::Value);
            }
        }
    }

    /// Nothing came for a moment: a word is held back as long as it may be
    /// the start of a value, and a line as long as it may be a private key's.
    fn idle(&mut self, out: &mut String) {
        if self.lines.in_key() {
            return;
        }
        let word = self.last_word();
        let whole = !self.held[word..].contains(|c: char| c.is_alphanumeric() || c == '-');
        self.pass(if whole { self.held.len() } else { word }, out);
    }

    /// No more comes.
    fn end(&mut self, out: &mut String) {
        self.pass(self.held.len(), out);
    }

    fn pass(&mut self, end: usize, out: &mut String) {
        out.push_str(&self.lines.redact(&self.held[..end]));
        self.held.drain(..end);
    }

    /// Where the last word of what is held starts: no value has a blank in
    /// it, but the line of a private key.
    fn last_word(&self) -> usize {
        if self.held.contains("-----BEGIN") {
            return 0;
        }
        after_last(&self.held, char::is_whitespace)
    }

    /// Where a value at the end of a very long word may start.
    fn last_value(&self) -> usize {
        if opens_private_key(&self.held) {
            return 0;
        }
        let value = after_last(&self.held, |c| !is_token_char(c));
        // `://user:password@`, whose password may be of any characters.
        let before = self.held[..value].strip_suffix(':').map_or(value, str::len);
        match self.held.rfind("://") {
            Some(at) if !self.held[at + 3..].contains('/') => before.min(at),
            _ => before,
        }
    }
}

/// Just after the last of `text`'s characters that `is`; 0 without one.
fn after_last(text: &str, is: impl Fn(char) -> bool) -> usize {
    let last = text.char_indices().rev().find(|(_, c)| is(*c));
    last.map_or(0, |(at, c)| at + c.len_utf8())
}

/// A run's output: its first [`EDGE`] bytes and its last ones.
#[derive(Default)]
struct Output {
    head: String,
    /// What came after `head`; more than [`EDGE`] at times.
    tail: String,
    /// Bytes of all of it.
    size: u64,
}

impl Output {
    fn push(&mut self, text: &str) {
        self.size += text.len() as u64;
        let end = match self.tail.is_empty() {
            true => text.floor_char_boundary(EDGE - self.head.len()),
            false => 0,
        };
        self.head.push_str(&text[..end]);
        self.tail.push_str(&text[end..]);
        if self.tail.len() > 2 * EDGE {
            self.tail.drain(..self.left_out());
        }
    }

    /// Nothing is added any more.
    fn finish(&mut self) {
        self.tail.drain(..self.left_out());
        self.head.shrink_to_fit();
        self.tail.shrink_to_fit();
    }

    /// How much at the start of `tail` isn't among the last [`EDGE`] bytes.
    fn left_out(&self) -> usize {
        self.tail
            .ceil_char_boundary(self.tail.len().saturating_sub(EDGE))
    }

    fn read(&self, from: u64) -> Piece {
        let tail = &self.tail[self.left_out()..];
        let (part, starts) = if from < self.head.len() as u64 {
            (self.head.as_str(), 0)
        } else {
            (tail, self.size - tail.len() as u64)
        };
        let at =
            part.ceil_char_boundary(from.saturating_sub(starts).min(part.len() as u64) as usize);
        let end = part.floor_char_boundary(at + MAX_READ_BYTES);
        Piece {
            from: starts + at as u64,
            text: part[at..end].into(),
            next: starts + end as u64,
        }
    }
}

#[cfg(test)]
#[path = "command_runs_tests.rs"]
mod tests;
