//! Shared byte-oriented PTY transport. Terminal data and lifecycle events never mix.
use crate::pty_open::{self, Master};
use anyhow::{Result, anyhow, bail};
use portable_pty::{Child, ExitStatus};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

pub const MAX_INPUT: usize = 16 * 1024;
#[cfg(test)]
pub const DEFAULT_ROWS: u16 = 40;
#[cfg(test)]
pub const DEFAULT_COLS: u16 = 120;
pub const SCROLLBACK_ROWS: usize = 2000;

#[derive(Debug)]
pub enum PtyEvent {
    Output(Vec<u8>),
    Exit(String),
    Error(String),
    /// What became of a fenced write (`PtyInput::write_fenced`/`paste_fenced`).
    Fenced {
        sequence: u64,
        outcome: FencedOutcome,
    },
}

/// A fenced write at the write boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FencedOutcome {
    /// All of its bytes were written.
    Written(usize),
    /// Its input epoch was older than the current one when its turn came:
    /// nothing was written.
    Dropped,
    /// A chat prompt while prompts were held (`PtyInput::hold_prompts`: an
    /// approval waits, or sits in the agent's own dialog): nothing written.
    Held,
    Failed(String),
}

/// Most bytes in one fenced write (a paste is written as one request, so a
/// raised epoch drops all of it or none).
pub const MAX_FENCED: usize = 1024 * 1024;

#[derive(Debug)]
struct WriteRequest {
    data: Vec<u8>,
    sequence: Option<u64>,
    /// A fenced write: its input epoch, compared at the write boundary with
    /// the current one (`PtyInput::raise_input_epoch`).
    fence: Option<u64>,
    /// A remote write: dropped at the write boundary once `monotonic_ns()`
    /// reached it (its lease's deadline). Local writes have none.
    not_after: Option<u64>,
    /// A chat prompt (`paste_fenced`): held back at the write boundary while
    /// prompts are held.
    prompt: bool,
    /// A message that goes into a running turn (`paste_fenced_mid_turn`): also
    /// held while those are (a question on the agent's screen).
    mid_turn: bool,
    /// Write half of it, then fail (`runtime::test_hooks`, debug builds).
    partial: bool,
    /// Typed keys (`keys_fenced`): Enter follows this long after them, its own
    /// read for the agent, once the fence still admits it.
    enter_after: Option<Duration>,
}

/// Nanoseconds on `CLOCK_MONOTONIC`, which every process of the machine
/// shares: the base of a remote write's `not_after`. In debug builds the
/// fixture clock (`runtime::test_hooks`) replaces it when one is set.
pub fn monotonic_ns() -> u64 {
    if let Some(ms) = crate::runtime::test_hooks::clock_ms() {
        return ms.saturating_mul(1_000_000);
    }
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid timespec for the call to fill.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

/// An unfenced write (`respond`).
fn write_request(writer: &mut impl Write, request: &WriteRequest) -> Result<(), String> {
    writer
        .write_all(&request.data)
        .and_then(|()| writer.flush())
        .map_err(|e| e.to_string())
}

/// A fenced write at the write boundary: dropped when `fence` is older than
/// the current input epoch, or when its `not_after` has passed; a chat
/// prompt is held back while `prompts_held`, a mid-turn message's also while
/// mid-turn messages are.
fn write_fenced_request(
    writer: &mut impl Write,
    current: &AtomicU64,
    prompts_held: &PromptHolds,
    request: &WriteRequest,
) -> FencedOutcome {
    let Some(fence) = request.fence else {
        return FencedOutcome::Failed("not a fenced write".into());
    };
    let (data, not_after) = (&request.data[..], request.not_after);
    crate::runtime::test_hooks::hold_writes();
    if fence < current.load(Ordering::SeqCst) {
        return FencedOutcome::Dropped;
    }
    if not_after.is_some_and(|deadline| monotonic_ns() >= deadline) {
        return FencedOutcome::Dropped;
    }
    if request.prompt
        && (prompts_held.all.load(Ordering::SeqCst)
            || (request.mid_turn && prompts_held.mid_turn.load(Ordering::SeqCst)))
    {
        return FencedOutcome::Held;
    }
    if request.partial {
        let _ = writer
            .write_all(&data[..data.len() / 2])
            .and_then(|()| writer.flush());
        return FencedOutcome::Failed("write interrupted (test fault)".into());
    }
    if let Err(error) = writer.write_all(data).and_then(|()| writer.flush()) {
        return FencedOutcome::Failed(error.to_string());
    }
    let Some(delay) = request.enter_after else {
        return FencedOutcome::Written(data.len());
    };
    std::thread::sleep(delay);
    // The keys are in: whatever stops the Enter now leaves them typed.
    let stale = fence < current.load(Ordering::SeqCst)
        || not_after.is_some_and(|deadline| monotonic_ns() >= deadline)
        || prompts_held.all.load(Ordering::SeqCst);
    if stale {
        return FencedOutcome::Failed(KEYS_WITHOUT_ENTER.into());
    }
    match writer.write_all(b"\r").and_then(|()| writer.flush()) {
        Ok(()) => FencedOutcome::Written(data.len() + 1),
        Err(error) => FencedOutcome::Failed(error.to_string()),
    }
}

/// Typed keys whose Enter wasn't written (`keys_fenced`).
pub const KEYS_WITHOUT_ENTER: &str = "typed, but the Enter was not written";

/// Which chat prompts the writer holds back: every one (`all`: an approval
/// waits, or its dialog is on the screen), or mid-turn messages only (`mid_turn`: a
/// question is on the screen).
#[derive(Debug, Default)]
pub struct PromptHolds {
    all: AtomicBool,
    mid_turn: AtomicBool,
}

/// What a chat prompt's paste writes (`PtyInput::paste_fenced`), as one
/// write: `text` as a bracketed paste, then Enter.
pub fn paste_bytes(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len() + 13);
    bytes.extend_from_slice(b"\x1b[200~");
    bytes.extend_from_slice(text.as_bytes());
    bytes.extend_from_slice(b"\x1b[201~\r");
    bytes
}

#[derive(Clone, Debug)]
pub struct PtyInput {
    tx: mpsc::Sender<WriteRequest>,
    /// Terminal inputs (`count_input`), shared by clones.
    inputs: Arc<AtomicU64>,
    /// The current input epoch for fenced writes; only ever rises.
    input_epoch: Arc<AtomicU64>,
    /// Chat prompts are held back at the write boundary (`hold_prompts`,
    /// `hold_mid_turn`).
    prompts_held: Arc<PromptHolds>,
}

/// Whether `bytes`, typed at the terminal, may leave a draft in the agent's
/// input. An Esc alone types nothing: an interrupt's, the host's own or a
/// person's, may reach the agent just after its turn ended. Neither do the
/// mouse, the keys that scroll and those that only change what is shown.
pub fn may_leave_a_draft(bytes: &[u8]) -> bool {
    let mut rest = bytes;
    while let Some(length) = types_nothing(rest) {
        rest = &rest[length..];
    }
    !rest.is_empty()
}

/// Whether `bytes` are the mouse's alone.
pub fn is_mouse(bytes: &[u8]) -> bool {
    let mut rest = bytes;
    while let Some(length) = mouse_event(rest) {
        rest = &rest[length..];
    }
    rest.is_empty() && !bytes.is_empty()
}

/// Whether `bytes` press no key: the mouse's and the window's focus, in and out.
pub fn is_no_key(bytes: &[u8]) -> bool {
    let mut rest = bytes;
    while let Some(length) = mouse_event(rest).or(match rest {
        [0x1b, b'[', b'I' | b'O', ..] => Some(3),
        _ => None,
    }) {
        rest = &rest[length..];
    }
    rest.is_empty()
}

/// The text of `bytes`, typed at the terminal: what is printed, and each paste as
/// one. No Enter, no control key, no escape sequence.
pub fn typed_text(bytes: &[u8]) -> Vec<u8> {
    const PASTE: &[u8] = b"\x1b[200~";
    const END: &[u8] = b"\x1b[201~";
    let mut text = Vec::new();
    let mut rest = bytes;
    while let Some(&first) = rest.first() {
        let length = if let Some(pasted) = rest.strip_prefix(PASTE) {
            let end = pasted.windows(END.len()).position(|w| w == END);
            let pasted = &pasted[..end.unwrap_or(pasted.len())];
            text.extend([PASTE, pasted, END].concat());
            PASTE.len() + pasted.len() + END.len()
        } else if first == 0x1b {
            escape_sequence(rest)
        } else {
            text.extend((!first.is_ascii_control()).then_some(first));
            1
        };
        rest = &rest[length.min(rest.len())..];
    }
    text
}

/// The length of the escape sequence, or of the key with Alt, that `bytes` start
/// with. A terminal's answer (`ESC ]`, `ESC P`) ends at its BEL or `ESC \`.
fn escape_sequence(bytes: &[u8]) -> usize {
    if let Some(length) = mouse_event(bytes) {
        return length;
    }
    match bytes {
        // Alt with an arrow.
        [_, 0x1b, ..] => 1,
        [_, b'[', ..] => csi(bytes).map_or(bytes.len(), |(parameters, _)| parameters.len() + 3),
        [_, b'O', ..] => 3,
        [_, b']' | b'P', rest @ ..] => {
            let end = rest.iter().position(|b| matches!(b, 0x07 | b'\\'));
            end.map_or(bytes.len(), |end| end + 3)
        }
        [_, key, ..] => 1 + key.leading_ones().max(1) as usize,
        _ => 1,
    }
}

/// The length of the key or mouse event `bytes` start with, when it leaves
/// no text in the agent's input.
fn types_nothing(bytes: &[u8]) -> Option<usize> {
    match bytes {
        // Esc; Ctrl+C, Ctrl+L, Ctrl+O and Ctrl+T.
        b"\x1b" | [0x03 | 0x0c | 0x0f | 0x14, ..] => Some(1),
        // Home, End.
        [0x1b, b'O', b'H' | b'F', ..] => Some(3),
        _ => mouse_event(bytes).or_else(|| {
            let (parameters, last) = csi(bytes)?;
            let scrolls = match last {
                // Home, End, Shift+Tab, and the window's focus in and out.
                b'H' | b'F' | b'Z' | b'I' | b'O' => true,
                // Page Up, Page Down.
                b'~' => matches!(parameters, [b'5' | b'6'] | [b'5' | b'6', b';', ..]),
                _ => false,
            };
            scrolls.then_some(parameters.len() + 3)
        }),
    }
}

/// The length of the mouse event `bytes` start with.
fn mouse_event(bytes: &[u8]) -> Option<usize> {
    match csi(bytes)? {
        ([], b'M') if bytes.len() >= 6 => Some(6),
        ([b'<', parameters @ ..], b'M' | b'm') => Some(parameters.len() + 4),
        _ => None,
    }
}

/// The parameters and the final byte of the control sequence `bytes` start
/// with.
fn csi(bytes: &[u8]) -> Option<(&[u8], u8)> {
    let rest = bytes.strip_prefix(b"\x1b[")?;
    let end = rest.iter().position(|b| !(0x30..=0x3f).contains(b))?;
    Some((&rest[..end], rest[end]))
}

impl PtyInput {
    /// Count of terminal inputs that [`may_leave_a_draft`]
    /// ([`PtyInput::count_input`]), not respond() or pastes.
    pub fn input_count(&self) -> u64 {
        self.inputs.load(Ordering::SeqCst)
    }

    /// One more terminal input, so a draft check holds the next prompt; the
    /// count with it.
    pub fn count_input(&self) -> u64 {
        self.inputs.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn respond(&self, data: Vec<u8>) -> Result<()> {
        self.enqueue(data)
    }

    /// Raises the input epoch fenced writes are checked against (never
    /// lowers it); returns the current one. A fenced write already queued
    /// with an older epoch is dropped when its turn comes.
    pub fn raise_input_epoch(&self, epoch: u64) -> u64 {
        self.input_epoch
            .fetch_max(epoch, Ordering::SeqCst)
            .max(epoch)
    }

    pub fn input_epoch(&self) -> u64 {
        self.input_epoch.load(Ordering::SeqCst)
    }

    /// While `held`, a chat prompt (`paste_fenced`) reaching the write
    /// boundary is not written (`FencedOutcome::Held`), however long it was
    /// queued: an approval waits, or sits in the agent's own dialog, where
    /// the paste's Enter would answer it.
    pub fn hold_prompts(&self, held: bool) {
        self.prompts_held.all.store(held, Ordering::SeqCst);
    }

    /// While `held`, a mid-turn message (`paste_fenced_mid_turn`) reaching the
    /// write boundary is not written (`FencedOutcome::Held`): a question
    /// is on the agent's screen, which its Enter would answer. Other
    /// prompts go as before.
    pub fn hold_mid_turn(&self, held: bool) {
        self.prompts_held.mid_turn.store(held, Ordering::SeqCst);
    }

    /// Terminal input written only if `epoch` is still current
    /// (and `not_after`, a remote write's lease deadline, not reached) at
    /// the write boundary; the outcome comes back as `PtyEvent::Fenced`.
    pub fn write_fenced(
        &self,
        data: Vec<u8>,
        epoch: u64,
        sequence: u64,
        not_after: Option<u64>,
    ) -> Result<()> {
        self.enqueue_fenced_request(data, epoch, sequence, not_after, false, (false, false))
    }

    /// A bracketed paste plus Enter as one fenced write (not counted as
    /// terminal input).
    /// Control characters other than newline and tab are refused, so no
    /// writer can end the bracketed paste early or submit early.
    pub fn paste_fenced(
        &self,
        text: &str,
        epoch: u64,
        sequence: u64,
        not_after: Option<u64>,
    ) -> Result<()> {
        if text
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            bail!("A paste may hold no control characters other than newline and tab");
        }
        let bytes = paste_bytes(text);
        if crate::runtime::test_hooks::fail_next_enqueue() {
            bail!("Terminal input was not queued (test fault)");
        }
        let partial = crate::runtime::test_hooks::fail_next_partial();
        self.enqueue_fenced_request(bytes, epoch, sequence, not_after, partial, (true, false))
    }

    /// A mid-turn message's paste (`chat.queue`): as `paste_fenced`, and held
    /// while mid-turn messages are (`hold_mid_turn`).
    pub fn paste_fenced_mid_turn(
        &self,
        text: &str,
        epoch: u64,
        sequence: u64,
        not_after: Option<u64>,
    ) -> Result<()> {
        if text
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            bail!("A paste may hold no control characters other than newline and tab");
        }
        let bytes = paste_bytes(text);
        if crate::runtime::test_hooks::fail_next_enqueue() {
            bail!("Terminal input was not queued (test fault)");
        }
        let partial = crate::runtime::test_hooks::fail_next_partial();
        self.enqueue_fenced_request(bytes, epoch, sequence, not_after, partial, (true, true))
    }

    /// The `!` that turns the agent's shell mode on, as a key: held back like a
    /// chat prompt, and not counted as terminal input.
    pub fn sign_fenced(&self, epoch: u64, sequence: u64, not_after: Option<u64>) -> Result<()> {
        let sign = b"!".to_vec();
        self.enqueue_fenced_request(sign, epoch, sequence, not_after, false, (true, false))
    }

    /// `text` typed as keystrokes (never a paste), then Enter `enter_after`
    /// later, as one fenced write held back like a chat prompt: a
    /// session-v1 `model` switch's `/model <name>` (designs/agent-auth.md
    /// §5). Its outcome is `Written` only once the Enter is. Not counted as
    /// terminal input while it goes; keys left without their Enter are
    /// (the caller's [`PtyInput::count_input`]). Control characters
    /// are refused.
    pub fn keys_fenced(
        &self,
        text: &str,
        epoch: u64,
        sequence: u64,
        not_after: Option<u64>,
        enter_after: Duration,
    ) -> Result<()> {
        if text.chars().any(char::is_control) {
            bail!("Typed keys may hold no control characters");
        }
        if text.is_empty() || text.len() >= MAX_FENCED {
            bail!("Input must contain 1..{MAX_FENCED} bytes");
        }
        self.tx
            .try_send(WriteRequest {
                data: text.as_bytes().to_vec(),
                sequence: Some(sequence),
                fence: Some(epoch),
                not_after,
                prompt: true,
                mid_turn: false,
                partial: false,
                enter_after: Some(enter_after),
            })
            .map_err(|_| anyhow!("Terminal input queue full or closed; input was not queued"))
    }

    fn enqueue_fenced_request(
        &self,
        data: Vec<u8>,
        epoch: u64,
        sequence: u64,
        not_after: Option<u64>,
        partial: bool,
        (prompt, mid_turn): (bool, bool),
    ) -> Result<()> {
        if data.is_empty() || data.len() > MAX_FENCED {
            bail!("Input must contain 1..={MAX_FENCED} bytes");
        }
        self.tx
            .try_send(WriteRequest {
                data,
                sequence: Some(sequence),
                fence: Some(epoch),
                not_after,
                prompt,
                mid_turn,
                partial,
                enter_after: None,
            })
            .map_err(|_| anyhow!("Terminal input queue full or closed; input was not queued"))
    }

    fn enqueue(&self, data: Vec<u8>) -> Result<()> {
        if data.is_empty() || data.len() > MAX_INPUT {
            bail!("Input must contain 1..={MAX_INPUT} bytes");
        }
        self.tx
            .try_send(WriteRequest {
                data,
                sequence: None,
                fence: None,
                not_after: None,
                prompt: false,
                mid_turn: false,
                partial: false,
                enter_after: None,
            })
            .map_err(|_| anyhow!("Terminal input queue full or closed; input was not queued"))
    }

    #[cfg(test)]
    pub fn test_channel() -> (Self, TestInputReader) {
        let (tx, requests) = mpsc::channel::<WriteRequest>(64);
        (
            Self {
                tx,
                inputs: Arc::default(),
                input_epoch: Arc::default(),
                prompts_held: Arc::default(),
            },
            TestInputReader(requests),
        )
    }
}

#[cfg(test)]
pub struct TestInputReader(mpsc::Receiver<WriteRequest>);
#[cfg(test)]
impl TestInputReader {
    pub fn try_recv(&mut self) -> Result<String, mpsc::error::TryRecvError> {
        self.0
            .try_recv()
            .map(|r| String::from_utf8(r.data).unwrap())
    }
}

struct Process {
    master: Mutex<Master>,
    child: Arc<Mutex<Agent>>,
    /// Set by a stop before its hangup: every reap of the agent then kills
    /// what is left of its process group first ([`Agent::reap`]).
    stopping: Arc<AtomicBool>,
}

/// The agent's child process, behind the lock that serializes every reap and
/// every signal to its group: never signal a recycled PID.
struct Agent {
    child: Box<dyn Child + Send + Sync>,
    /// Set once the child was reaped (or killed): its pid, and so its
    /// group's id, may be reused, so nothing is signalled after.
    reaped: bool,
}

impl Agent {
    fn process_id(&self) -> Option<u32> {
        self.child.process_id()
    }

    /// `Child::try_wait`, the one way the agent is reaped. In a stopping
    /// session ([`stop_child`]) an agent that has exited and is still
    /// unreaped (a zombie, seen with `WNOWAIT`: [`child_state`]) first has
    /// the rest of its process group killed, while its pid still holds the
    /// group's id: a tool or hook that ignored the hangup, or that left the
    /// terminal and kept running after the agent exited, dies with the
    /// session. Called with the lock held, by whichever of the stop and the
    /// output reader gets there first. A stopping agent seen running isn't
    /// reaped by that call (it could exit before `try_wait`, which would then
    /// reap it with its group left): only a look that saw it exited reaps it.
    fn reap(&mut self, stopping: &AtomicBool) -> std::io::Result<Option<ExitStatus>> {
        if !self.reaped
            && stopping.load(Ordering::SeqCst)
            && let Some(pid) = self.child.process_id()
        {
            match child_state(pid, false) {
                ChildState::Running => return Ok(None),
                ChildState::Exited => signal_group(pid, libc::SIGKILL),
                ChildState::Lost => {}
            }
        }
        let waited = self.child.try_wait();
        if !matches!(waited, Ok(None)) {
            self.reaped = true;
        }
        waited
    }
}

/// How long a hung-up agent gets to exit on its own before it is killed.
#[cfg(not(test))]
const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(2);
/// Longer in unit tests: a loaded CI runner (3-core macOS) can take more than
/// 2 s to run a shell's hangup trap, which isn't what the tests check.
#[cfg(test)]
pub(crate) const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(6);

/// What an unreaped child of this process is doing ([`child_state`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChildState {
    Running,
    /// Exited, a zombie left for its `wait`: until then its pid, and so its
    /// process group's id, can't be reused.
    Exited,
    /// Not ours to wait for (reaped elsewhere): its pid may be reused, so it
    /// is never signalled.
    Lost,
}

/// Whether our child `pid` has exited, leaving it unreaped (`WNOWAIT`) for
/// its own `wait`; with `block`, waits until it has. Shared by the agent
/// sessions here and the sign-in terminal (`runtime::sign_in`).
pub(crate) fn child_state(pid: u32, block: bool) -> ChildState {
    let flags = libc::WEXITED | libc::WNOWAIT | if block { 0 } else { libc::WNOHANG };
    loop {
        // SAFETY: a zeroed `siginfo_t` is valid for `waitid` to fill.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: plain syscall on our own child's pid with a valid out
        // pointer; `WNOWAIT` leaves it to its `wait`.
        let waited = unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, flags) };
        if waited == 0 {
            // SAFETY: `waitid` filled `info` (or, with `WNOHANG` and the
            // child running, left it zeroed).
            return match unsafe { info.si_pid() } {
                0 => ChildState::Running,
                _ => ChildState::Exited,
            };
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return ChildState::Lost;
        }
    }
}

/// `signal` to the process group of `pid`, a PTY child that leads its own
/// session (`setsid`, as `pty_open` spawns it). The caller keeps `pid`
/// unreaped ([`child_state`]), so the group's id can't have been reused.
pub(crate) fn signal_group(pid: u32, signal: libc::c_int) {
    // SAFETY: plain syscall.
    unsafe { libc::killpg(pid as libc::pid_t, signal) };
}

/// Stops the agent: hangs up its process group, gives the agent
/// `STOP_GRACE` to exit on its own (it saves its session, runs its end
/// hooks), kills it at the deadline, and kills every member of its group
/// that is left once the agent has exited, however it ended. A stop so
/// leaves nothing of the session running: a tool or hook that ignored the
/// hangup, one forked while the hangup went out (macOS's `killpg` can miss a
/// process being forked), and a `nohup cmd &` the agent started in its own
/// group, which survived a clean stop before and died only at the
/// deadline's kill. An agent that exits on its own, with no stop, is
/// unchanged.
///
/// The group is killed while the agent is still unreaped, so its pid, and
/// so the group's id, can't have been reused ([`Agent::reap`], at every reap
/// of the agent: here, and in the output reader, which can reap first when
/// the agent's tools no longer hold the terminal, or after a read error).
/// Reaping and signalling are serialized under the agent's lock, and
/// nothing is signalled once it was reaped.
fn stop_child(child: Arc<Mutex<Agent>>, stopping: Arc<AtomicBool>) {
    // Before the hangup: an exit it causes is a stopped session's.
    stopping.store(true, Ordering::SeqCst);
    std::thread::spawn(move || {
        {
            let mut child = child.lock().unwrap();
            if !matches!(child.reap(&stopping), Ok(None)) {
                return;
            }
            if let Some(pid) = child.process_id() {
                // The PTY child owns a session/process group. Notify its tools too,
                // and wake any stopped one (as the kernel does at a hangup), which
                // would otherwise keep its SIGHUP pending, stopped, forever.
                signal_group(pid, libc::SIGHUP);
                signal_group(pid, libc::SIGCONT);
            }
        }
        // A clean exit (the agent saves its session, runs its end hooks),
        // else killed.
        let deadline = std::time::Instant::now() + STOP_GRACE;
        loop {
            let mut child = child.lock().unwrap();
            if !matches!(child.reap(&stopping), Ok(None)) {
                return;
            }
            if std::time::Instant::now() >= deadline {
                // The whole group, before the agent is reaped (its pid, and so
                // the group id, can't be recycled until then): a tool that
                // ignored the hangup would otherwise outlive the session.
                if let Some(pid) = child.process_id() {
                    signal_group(pid, libc::SIGKILL);
                }
                let _ = child.child.kill();
                child.reaped = true;
                return;
            }
            drop(child);
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    });
}

impl Process {
    /// Output stopped with ^S (`IXON`) started again, as ^Q would. The
    /// session holds the slave until the child's output was read
    /// ([`SlaveHold`]), so on macOS an agent that exits with its output
    /// stopped waits in the kernel until it is read: a stop never leaves it
    /// there.
    fn restart_output(&self) {
        if let Ok(master) = self.master.lock() {
            // SAFETY: the master's descriptor, open while `master` is borrowed.
            unsafe { libc::tcflow(master.as_raw_fd(), libc::TCOON) };
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.restart_output();
        stop_child(self.child.clone(), self.stopping.clone());
    }
}

#[derive(Clone)]
pub struct PtyHandle(Arc<Process>);

impl std::fmt::Debug for PtyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PtyHandle")
    }
}

impl PtyHandle {
    pub fn resize(&self, rows: u16, cols: u16) -> Result<()> {
        if !(2..=200).contains(&rows) || !(2..=400).contains(&cols) {
            bail!("Terminal size must be 2..200 rows and 2..400 columns");
        }
        self.0.master.lock().unwrap().resize(rows, cols)
    }

    pub fn stop(&self) -> Result<()> {
        self.0.restart_output();
        stop_child(self.0.child.clone(), self.0.stopping.clone());
        Ok(())
    }

    /// The agent process's pid (while it can still be asked).
    pub fn process_id(&self) -> Option<u32> {
        self.0.child.lock().ok()?.process_id()
    }

    /// The slave's path (tests).
    #[cfg(test)]
    fn tty_name(&self) -> Option<PathBuf> {
        Some(self.0.master.lock().ok()?.tty_name().to_owned())
    }
}

#[derive(Debug)]
pub struct PtySession {
    pub sender: PtyInput,
    pub receiver: mpsc::Receiver<PtyEvent>,
    pub resize_handle: PtyHandle,
}

/// What to spawn: `env` `None` inherits Atem's environment; `Some` replaces it.
/// `Debug` never prints the environment.
#[derive(Clone)]
pub struct SpawnSpec {
    pub binary: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env: Option<Vec<(OsString, OsString)>>,
    pub rows: u16,
    pub cols: u16,
}

#[cfg(test)]
pub fn spawn(binary: &str, args: &[String]) -> Result<PtySession> {
    spawn_sized(binary, args, DEFAULT_ROWS, DEFAULT_COLS)
}

/// In Atem's working directory with its environment.
#[cfg(test)]
pub fn spawn_sized(binary: &str, args: &[String], rows: u16, cols: u16) -> Result<PtySession> {
    spawn_spec(SpawnSpec {
        binary: binary.into(),
        args: args.to_vec(),
        cwd: std::env::current_dir()?,
        env: None,
        rows,
        cols,
    })
}

/// Prints how many environment entries there are, never their names or values.
pub(crate) struct EnvSummary<'a>(pub &'a Option<Vec<(OsString, OsString)>>);

impl std::fmt::Debug for EnvSummary<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(env) => write!(f, "<{} entries>", env.len()),
            None => f.write_str("<inherited>"),
        }
    }
}

impl std::fmt::Debug for SpawnSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpawnSpec")
            .field("binary", &self.binary)
            .field("args", &self.args)
            .field("cwd", &self.cwd)
            .field("env", &EnvSummary(&self.env))
            .field("rows", &self.rows)
            .field("cols", &self.cols)
            .finish()
    }
}

/// The child's output, every byte it wrote before its exit, comes before
/// its `Exit`, on Linux and macOS alike ([`SlaveHold`]).
pub fn spawn_spec(spec: SpawnSpec) -> Result<PtySession> {
    spawn_with_faults(spec, ReaderFaults::default())
}

/// Keeps a child's last output readable. On macOS, when the slave's last
/// descriptor closes, the kernel waits 0.6 s for the master to read what is
/// left (`ptsclose` drains with `t_timeout = 60` ticks), then discards it,
/// and the master reads EOF: a reader late by that much (a busy host) lost
/// everything a child wrote just before it exited. The session holds a
/// slave descriptor until the child exited and the master has nothing left
/// to read, so the child's exit is never that last close: a session leader's
/// exit (the agent's) drains its terminal with no time limit, then revokes
/// it, and the master reads EOF once it read everything. Linux keeps the
/// output readable after the last close (EIO only once it was read), so
/// there the hold only delays EIO until the exit was seen.
///
/// So on macOS the agent's exit now always goes the way of a session
/// leader's: SIGHUP to the terminal's foreground process group (as Linux
/// does), then the terminal revoked. Before, when nothing else held the
/// slave, the agent's last close dropped the controlling terminal and its
/// exit sent neither; helpers left in its process group now get a hangup
/// when it exits, as they do on Linux and at a stop.
struct SlaveHold {
    /// The parent's slave descriptor (close-on-exec).
    _slave: std::fs::File,
    /// Readable once the child exited ([`watch_exit`]).
    exited: std::io::PipeReader,
}

/// Writes a byte to `exited` once the child `pid` exited. `WNOWAIT` leaves
/// it a zombie, so `Child::try_wait` still reaps it and reads its status;
/// any error (ECHILD: reaped already, by `stop_child` or the reader) counts
/// as exited. Only a reap before this thread's `waitid` and the pid reused
/// for another child of this process in between (pids are recycled after
/// the whole range) could make it wait for the wrong process. It keeps
/// `reading`, a copy of the pipe's read end, until it has written: the
/// write never meets a closed pipe (EPIPE, or SIGPIPE were it not ignored).
///
/// It also keeps `master`, a copy of the master, until it saw the exit, so
/// while this process lives the PTY's index can't be reused before then,
/// whichever path let the slave and the other master copies go first (the
/// reader takes the copy away after a read error, [`MasterHold`]). On macOS
/// a session leader's exit (with the slave held, every agent's) revokes
/// every vnode of its terminal's device number, after its descriptors are
/// closed: had the pair been freed meanwhile, the revoke would hit a newer
/// terminal that took the same `/dev/ttysN` (another session's, or any
/// program's on the Mac). A watcher waiting on a recycled pid (above) would
/// also keep the index until that process exits. `exit_hold` and `watch_delay`
/// are test faults: how much longer the copy stays (a child still on its way
/// out), and how late the watcher starts to wait.
fn watch_exit(
    pid: u32,
    mut exited: std::io::PipeWriter,
    reading: std::io::PipeReader,
    master: MasterHold,
    exit_hold: Duration,
    watch_delay: Duration,
) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("atem-pty-exit".into())
        // It only waits and writes a byte.
        .stack_size(64 * 1024)
        .spawn(move || {
            if !watch_delay.is_zero() {
                std::thread::sleep(watch_delay);
            }
            child_state(pid, true);
            // A byte, not only the closed end: a copy of this end another child
            // inherited (a fork before close-on-exec was set) can't keep the
            // reader waiting.
            let _ = exited.write_all(&[1]);
            drop(reading);
            if !exit_hold.is_zero() {
                std::thread::sleep(exit_hold);
            }
            master.release();
        })?;
    Ok(())
}

/// The exit watcher's copy of the master ([`watch_exit`]), shared with the
/// reader, which takes it away after a read error: nothing reads the master
/// then, and a macOS agent already draining its output at its exit waits
/// until every master copy is closed, so a copy kept until that exit would
/// keep both waiting. So after a read error the index can again be freed
/// before such an agent's revoke, if the session is also dropped first; the
/// worker keeps the session until `Exit`, so it never is. Like this process
/// exiting, which closes every copy, that case is not covered.
#[derive(Clone)]
struct MasterHold(Arc<Mutex<Option<std::fs::File>>>);

impl MasterHold {
    fn new(master: std::fs::File) -> Self {
        MasterHold(Arc::new(Mutex::new(Some(master))))
    }

    /// Closes the copy (idempotent).
    fn release(&self) {
        let copy = self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
        drop(copy);
    }
}

/// While the slave is held: waits until the master has something to read
/// (`true`: output, or the EOF/EIO a macOS session leader's exit leads to)
/// or the child exited with nothing left to read (`false`: let the slave
/// go). Output first, so after the exit the master is read dry before the
/// slave goes. `false` too if it can't wait (plain reads, as without a hold).
fn output_before_exit(master: RawFd, exited: RawFd) -> bool {
    let mut fds = [
        libc::pollfd {
            fd: master,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: exited,
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    loop {
        // SAFETY: `fds` is a valid array of two pollfds for the call.
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) } < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        if fds[0].revents != 0 {
            return true;
        }
        if fds[1].revents != 0 {
            return false;
        }
    }
}

/// Tests only: a reader that starts `delay` late (slower than macOS's 0.6 s
/// at the slave's last close), or whose first read fails; an exit watcher
/// that keeps its master copy `exit_hold` longer after it saw the exit (a
/// child still on its way out) or starts waiting `watch_delay` late.
#[derive(Clone, Copy, Default)]
struct ReaderFaults {
    delay: Duration,
    fail_first_read: bool,
    exit_hold: Duration,
    watch_delay: Duration,
}

/// [`spawn_spec`], with the reader's `faults` (none outside tests).
fn spawn_with_faults(spec: SpawnSpec, faults: ReaderFaults) -> Result<PtySession> {
    let SpawnSpec {
        binary,
        args,
        cwd,
        env,
        rows,
        cols,
    } = spec;
    if !(2..=200).contains(&rows) || !(2..=400).contains(&cols) {
        bail!("Terminal size must be 2..200 rows and 2..400 columns");
    }
    if !cwd.is_dir() {
        bail!("{} is not a directory", cwd.display());
    }
    // Close-on-exec from the start: no process spawned meanwhile by another
    // thread keeps the PTY ([`pty_open`]).
    let pair = pty_open::open(rows, cols).map_err(|error| anyhow!("failed to openpty: {error}"))?;
    let mut command = pty_open::Command::new(binary, cwd);
    command.args(args);
    if let Some(env) = env {
        command.env_clear();
        for (name, value) in env {
            command.env(name, value);
        }
    }
    command.env("TERM", "xterm-256color");
    command.env("COLORTERM", "truecolor");
    command.env("TERM_PROGRAM", "Atem");
    command.env("TERM_PROGRAM_VERSION", env!("CARGO_PKG_VERSION"));
    command.env("FORCE_COLOR", "1");
    // The reader's own master descriptor (read and polled), the exit pipe
    // and the writer: made before the child, so no failure leaves it behind.
    let mut reader = pair.master.try_clone()?;
    let (exited, exit_signal) = std::io::pipe()?;
    let reading = exited.try_clone()?;
    let master_hold = MasterHold::new(reader.try_clone()?);
    let mut writer = pair.master.writer()?;
    let child = Arc::new(Mutex::new(Agent {
        child: pty_open::spawn(&pair.slave, command)?,
        reaped: false,
    }));
    let pid = child.lock().unwrap().process_id();
    let stopping = Arc::new(AtomicBool::new(false));
    let watching = pid.is_some_and(|pid| {
        watch_exit(
            pid,
            exit_signal,
            reading,
            master_hold.clone(),
            faults.exit_hold,
            faults.watch_delay,
        )
        .is_ok()
    });
    let hold = if watching {
        Some(SlaveHold {
            _slave: pair.slave,
            exited,
        })
    } else {
        // Atem doesn't hold the slave: the child's exit is normally its last
        // close and revokes nothing, and without a watcher nothing could
        // tell when to let the copy go.
        master_hold.release();
        drop(pair.slave);
        None
    };
    let handle = PtyHandle(Arc::new(Process {
        master: Mutex::new(pair.master),
        child: child.clone(),
        stopping: stopping.clone(),
    }));
    let (tx, mut input) = mpsc::channel::<WriteRequest>(64);
    let (output, receiver) = mpsc::channel(64);
    let writer_output = output.clone();
    let reader_stopping = stopping.clone();
    let input_epoch = Arc::new(AtomicU64::new(0));
    let writer_epoch = input_epoch.clone();
    let prompts_held = Arc::new(PromptHolds::default());
    let writer_held = prompts_held.clone();
    std::thread::spawn(move || {
        while let Some(request) = input.blocking_recv() {
            if let (Some(_), Some(sequence)) = (request.fence, request.sequence) {
                let outcome =
                    write_fenced_request(&mut writer, &writer_epoch, &writer_held, &request);
                if writer_output
                    .blocking_send(PtyEvent::Fenced { sequence, outcome })
                    .is_err()
                {
                    break;
                }
                continue;
            }
            if let Err(error) = write_request(&mut writer, &request) {
                let _ = writer_output.blocking_send(PtyEvent::Error(error));
            }
        }
    });
    std::thread::spawn(move || {
        if !faults.delay.is_zero() {
            std::thread::sleep(faults.delay);
        }
        let mut fail_read = faults.fail_first_read;
        let mut hold = hold;
        // The receiver takes the events; once it is gone, the output is
        // still read, and dropped.
        let mut listened = true;
        let mut buf = [0; 4096];
        loop {
            if let Some(held) = &hold
                && !output_before_exit(reader.as_raw_fd(), held.exited.as_raw_fd())
            {
                // The child exited and everything it wrote was read: the
                // master ends (EOF/EIO) once no other process holds the
                // slave (its tools).
                hold = None;
            }
            let read = if std::mem::take(&mut fail_read) {
                Err(std::io::Error::other("injected read error"))
            } else {
                reader.read(&mut buf)
            };
            match read {
                Ok(0) => break,
                Ok(n) => {
                    if listened
                        && output
                            .blocking_send(PtyEvent::Output(buf[..n].to_vec()))
                            .is_err()
                    {
                        // Nobody takes the output any more: the slave goes,
                        // and the master is still read to its end, so a
                        // macOS agent whose exit waits for its output to be
                        // read never waits on a reader that stopped.
                        listened = false;
                        hold = None;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                // Linux reports PTY EOF as EIO.
                Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
                Err(e) => {
                    if listened {
                        let _ = output.blocking_send(PtyEvent::Error(e.to_string()));
                    }
                    master_hold.release();
                    break;
                }
            }
        }
        // Nothing reads the master any more (after a read error too): the
        // slave and this copy of the master go now, not after `Exit`, so a
        // macOS agent that exits later is the slave's last close again (a
        // drain of at most 0.6 s), never waiting for a reader. (One already
        // draining when a read failed waits until the master closes.)
        drop(hold);
        drop(reader);
        if !listened {
            return;
        }
        let status = loop {
            // The lock only for the look: held through the sleep (a match
            // on the guard's temporary), it would starve `stop_child`, whose
            // signals then wait for luck while the agent runs.
            let polled = child.lock().unwrap().reap(&reader_stopping);
            match polled {
                Ok(Some(status)) => break status.to_string(),
                Err(error) => break error.to_string(),
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        };
        let _ = output.blocking_send(PtyEvent::Exit(status));
    });
    Ok(PtySession {
        sender: PtyInput {
            tx,
            inputs: Arc::default(),
            input_epoch,
            prompts_held,
        },
        receiver,
        resize_handle: handle,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The longest a "wait until" helper waits. A passing run never gets near
    /// it; a slow runner (the Intel macOS CI one takes ~340 s for ~45 s of
    /// tests) needs the slack, and a hung test still ends.
    const WAIT: std::time::Duration = std::time::Duration::from_secs(60);

    #[test]
    fn typed_text_is_what_is_printed_and_each_paste() {
        let paste = "\x1b[200~two\rlines\x1b[201~";
        for (typed, text) in [
            ("fix the login\r", "fix the login"),
            ("修好 é", "修好 é"),
            ("a\x03b\x13c\x7f\td\n", "abcd"),
            ("\x1b[Aa\x1b[1;5Cb\x1bOPc\x1b[<0;10;5Md\x1b[M !!e", "abcde"),
            // Alt with a letter, with an arrow; Esc.
            ("a\x1bbc\x1b\x1b[Ad\x1bée\x1b", "acde"),
            // A terminal's answers.
            ("a\x1b]11;rgb:0/0/0\x07b\x1bP1$r\x1b\\c", "abc"),
            (paste, paste),
            // One that isn't at its end.
            ("\r\x1b[200~two\rlines", paste),
            ("\x1b[", ""),
        ] {
            let got = typed_text(typed.as_bytes());
            assert_eq!(String::from_utf8(got).unwrap(), text, "{typed:?}");
        }
    }

    #[test]
    fn keys_that_type_nothing_leave_no_draft() {
        for bytes in [
            &b"\x1b"[..],
            b"\x03",
            b"\x0f",
            b"\x1b[Z",
            b"\x1b[H",
            b"\x1bOF",
            b"\x1b[1;5F",
            b"\x1b[5~",
            b"\x1b[6;5~",
            b"\x1b[6~\x1b[6~",
            b"\x1b[I",
        ] {
            assert!(!may_leave_a_draft(bytes), "{bytes:?}");
            assert!(!is_mouse(bytes), "{bytes:?}");
        }
        for bytes in [
            &b"\x1b[<64;10;5M"[..],
            b"\x1b[<0;10;5m",
            b"\x1b[<65;1;1M\x1b[<65;1;1M",
            b"\x1b[M`!!",
        ] {
            assert!(!may_leave_a_draft(bytes), "{bytes:?}");
            assert!(is_mouse(bytes) && is_no_key(bytes), "{bytes:?}");
        }
        assert!(is_no_key(b"\x1b[I\x1b[<35;1;1M\x1b[O"));
        for key in [
            &b"\x1b"[..],
            b"\x03",
            b"\x0f",
            b"\x1b[5~",
            b"\x1b[H",
            b"\x1b[Ia",
        ] {
            assert!(!is_no_key(key), "{key:?}");
        }
        for bytes in [
            &b"a"[..],
            b"1",
            b"\r",
            b"\t",
            b"\x7f",
            b"\x16",
            b"\x1b[A",
            b"\x1bOB",
            b"\x1bb",
            b"\x1b\r",
            b"\x1b[3~",
            b"\x1b[15~",
            b"\x1b[200~x\x1b[201~",
            b"\x1b[<64;10;5Ma",
            b"\x1b[<64;1",
            b"\x1b[M`!",
        ] {
            assert!(may_leave_a_draft(bytes), "{bytes:?}");
            assert!(!is_mouse(bytes), "{bytes:?}");
        }
        assert!(!is_mouse(b""));
    }

    #[test]
    fn respond_writes_without_counting_as_terminal_input() {
        let (input, mut queued) = PtyInput::test_channel();
        input.respond(b"\x1b[1;1R".to_vec()).unwrap();
        assert_eq!(input.input_count(), 0);
        let request = queued.0.try_recv().unwrap();
        let mut destination = Vec::new();
        write_request(&mut destination, &request).unwrap();
        assert_eq!(destination, b"\x1b[1;1R");
        assert!(input.respond(Vec::new()).is_err());
        assert!(input.respond(vec![0; MAX_INPUT + 1]).is_err());
    }

    #[test]
    fn a_fenced_write_older_than_the_current_epoch_is_dropped_at_the_writer() {
        let (input, mut queued) = PtyInput::test_channel();
        assert_eq!(input.raise_input_epoch(3), 3);
        input.write_fenced(b"old".to_vec(), 3, 1, None).unwrap();
        input.paste_fenced("hi", 3, 2, None).unwrap();
        // Raised after they were queued: both are dropped when written.
        assert_eq!(input.raise_input_epoch(4), 4);
        // Never lowered.
        assert_eq!(input.raise_input_epoch(2), 4);
        assert_eq!(input.input_epoch(), 4);
        input.write_fenced(b"new".to_vec(), 4, 3, None).unwrap();
        let mut destination = Vec::new();
        let mut outcomes = Vec::new();
        while let Ok(request) = queued.0.try_recv() {
            outcomes.push(write_fenced_request(
                &mut destination,
                &input.input_epoch,
                &input.prompts_held,
                &request,
            ));
        }
        assert_eq!(
            outcomes,
            [
                FencedOutcome::Dropped,
                FencedOutcome::Dropped,
                FencedOutcome::Written(3)
            ]
        );
        assert_eq!(destination, b"new");
        assert!(input.write_fenced(Vec::new(), 4, 4, None).is_err());
        assert!(
            input
                .write_fenced(vec![0; MAX_FENCED + 1], 4, 4, None)
                .is_err()
        );
    }

    /// A question on the screen holds mid-turn messages only: a mid-turn message's
    /// paste is held at the writer, a plain prompt's goes as before.
    #[test]
    fn a_question_holds_mid_turn_messages_only() {
        let (input, mut queued) = PtyInput::test_channel();
        input
            .paste_fenced_mid_turn("also this", 0, 1, None)
            .unwrap();
        input.paste_fenced("go on", 0, 2, None).unwrap();
        input.hold_mid_turn(true);
        let mut destination = Vec::new();
        let mut outcomes = Vec::new();
        while let Ok(request) = queued.0.try_recv() {
            outcomes.push(write_fenced_request(
                &mut destination,
                &input.input_epoch,
                &input.prompts_held,
                &request,
            ));
        }
        assert_eq!(
            outcomes,
            [
                FencedOutcome::Held,
                FencedOutcome::Written(paste_bytes("go on").len())
            ]
        );
        input.hold_mid_turn(false);
        input
            .paste_fenced_mid_turn("also this", 0, 3, None)
            .unwrap();
        let request = queued.0.try_recv().unwrap();
        assert!(matches!(
            write_fenced_request(
                &mut destination,
                &input.input_epoch,
                &input.prompts_held,
                &request
            ),
            FencedOutcome::Written(_)
        ));
    }

    #[test]
    fn a_prompt_queued_before_prompts_are_held_is_held_at_the_writer() {
        // Queued while nothing waited; an approval went to the agent's own
        // dialog before its turn at the writer came: none of its bytes.
        let (input, mut queued) = PtyInput::test_channel();
        input.paste_fenced("go on", 0, 1, None).unwrap();
        input.write_fenced(b"y".to_vec(), 0, 2, None).unwrap();
        input.hold_prompts(true);
        let mut destination = Vec::new();
        let mut outcomes = Vec::new();
        while let Ok(request) = queued.0.try_recv() {
            outcomes.push(write_fenced_request(
                &mut destination,
                &input.input_epoch,
                &input.prompts_held,
                &request,
            ));
        }
        // terminal input still goes (whoever types sees the dialog)
        assert_eq!(outcomes, [FencedOutcome::Held, FencedOutcome::Written(1)]);
        assert_eq!(destination, b"y");
        // released again: a prompt is written
        input.hold_prompts(false);
        input.paste_fenced("go on", 0, 3, None).unwrap();
        let request = queued.0.try_recv().unwrap();
        assert_eq!(
            write_fenced_request(
                &mut destination,
                &input.input_epoch,
                &input.prompts_held,
                &request
            ),
            FencedOutcome::Written(18)
        );
    }

    #[test]
    fn a_remote_write_past_its_deadline_is_dropped_at_the_writer() {
        let (input, mut queued) = PtyInput::test_channel();
        let now = monotonic_ns();
        let later = now + 60_000_000_000;
        input
            .write_fenced(b"late".to_vec(), 0, 1, Some(now))
            .unwrap();
        input
            .write_fenced(b"on time".to_vec(), 0, 2, Some(later))
            .unwrap();
        input.paste_fenced("late", 0, 3, Some(now - 1)).unwrap();
        input.write_fenced(b"local".to_vec(), 0, 4, None).unwrap();
        let mut destination = Vec::new();
        let mut outcomes = Vec::new();
        while let Ok(request) = queued.0.try_recv() {
            outcomes.push(write_fenced_request(
                &mut destination,
                &input.input_epoch,
                &input.prompts_held,
                &request,
            ));
        }
        assert_eq!(
            outcomes,
            [
                FencedOutcome::Dropped,
                FencedOutcome::Written(7),
                FencedOutcome::Dropped,
                FencedOutcome::Written(5)
            ]
        );
        assert_eq!(destination, b"on timelocal");
    }

    #[test]
    fn a_fenced_paste_refuses_control_characters_but_newline_and_tab() {
        let (input, mut queued) = PtyInput::test_channel();
        for bad in [
            "end\x1b[201~rm -rf ~\r",
            "a\rb",
            "\x03",
            "\u{9b}201~",
            "\x7f",
        ] {
            assert!(input.paste_fenced(bad, 0, 1, None).is_err(), "{bad:?}");
        }
        assert!(queued.try_recv().is_err(), "nothing was queued");
        input
            .paste_fenced("line one\n\tline two", 0, 2, None)
            .unwrap();
        assert_eq!(
            queued.try_recv().unwrap(),
            "\x1b[200~line one\n\tline two\x1b[201~\r"
        );
    }

    /// Each write on its own, as the agent may read it; `raise` moves the
    /// input epoch on the first one.
    struct Writes<'a> {
        writes: Vec<Vec<u8>>,
        raise: Option<&'a AtomicU64>,
    }

    impl Write for Writes<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.writes.push(buf.to_vec());
            if let Some(epoch) = self.raise.take() {
                epoch.fetch_max(9, Ordering::SeqCst);
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn typed_keys_get_their_enter_as_a_write_of_its_own() {
        let (input, mut queued) = PtyInput::test_channel();
        for bad in ["", "/model a\r", "/model\ta", "\x1b[200~"] {
            assert!(
                input.keys_fenced(bad, 0, 1, None, Duration::ZERO).is_err(),
                "{bad:?}"
            );
        }
        assert!(queued.try_recv().is_err(), "nothing was queued");
        let mut next = |input: &PtyInput, writer: &mut Writes| {
            let request = queued.0.try_recv().unwrap();
            write_fenced_request(writer, &input.input_epoch, &input.prompts_held, &request)
        };
        let mut writer = Writes {
            writes: Vec::new(),
            raise: None,
        };
        input
            .keys_fenced("/model opus", 0, 1, None, Duration::ZERO)
            .unwrap();
        assert_eq!(next(&input, &mut writer), FencedOutcome::Written(12));
        assert_eq!(writer.writes, [b"/model opus".to_vec(), b"\r".to_vec()]);
        // Not terminal input: a draft check never mistakes it for typing.
        assert_eq!(input.input_count(), 0);
        // Held like a prompt (an approval dialog would take the Enter).
        input.hold_prompts(true);
        input
            .keys_fenced("/model opus", 0, 2, None, Duration::ZERO)
            .unwrap();
        assert_eq!(next(&input, &mut writer), FencedOutcome::Held);
        input.hold_prompts(false);
        // An older epoch writes nothing.
        input.raise_input_epoch(1);
        input
            .keys_fenced("/model opus", 0, 3, None, Duration::ZERO)
            .unwrap();
        assert_eq!(next(&input, &mut writer), FencedOutcome::Dropped);
        assert_eq!(writer.writes.len(), 2);
        // Control moved once the keys were in: no Enter, and it says so.
        let mut raising = Writes {
            writes: Vec::new(),
            raise: Some(&input.input_epoch),
        };
        input
            .keys_fenced("/model opus", 1, 4, None, Duration::ZERO)
            .unwrap();
        assert_eq!(
            next(&input, &mut raising),
            FencedOutcome::Failed(KEYS_WITHOUT_ENTER.into())
        );
        assert_eq!(raising.writes, [b"/model opus".to_vec()]);
    }

    #[test]
    fn a_full_input_queue_refuses_more() {
        let (input, _queued) = PtyInput::test_channel();
        for _ in 0..64 {
            input.respond(b"x".to_vec()).unwrap();
        }
        assert!(input.respond(b"overflow".to_vec()).is_err());
    }

    async fn output_of(mut session: PtySession) -> String {
        let mut output = Vec::new();
        loop {
            match tokio::time::timeout(WAIT, session.receiver.recv())
                .await
                .unwrap()
                .unwrap()
            {
                PtyEvent::Output(bytes) => output.extend(bytes),
                PtyEvent::Exit(_) => break,
                _ => {}
            }
        }
        String::from_utf8(output).unwrap()
    }

    #[tokio::test]
    async fn spawn_spec_uses_the_given_directory_and_environment() {
        let dir = tempfile::tempdir().unwrap();
        let script = "printf '%s|%s|%s|%s' \"$PWD\" \"$ATEM_SPEC\" \"${HOME:-none}\" \"$TERM\"";
        let spec = SpawnSpec {
            binary: "/bin/sh".into(),
            args: vec!["-c".into(), script.into()],
            cwd: dir.path().to_path_buf(),
            env: Some(vec![
                ("ATEM_SPEC".into(), "given".into()),
                ("PATH".into(), "/usr/bin:/bin".into()),
            ]),
            rows: 24,
            cols: 80,
        };
        let output = output_of(spawn_spec(spec.clone()).unwrap()).await;
        let cwd = dir.path().canonicalize().unwrap();
        // Only the given environment, plus the terminal variables.
        assert_eq!(
            output,
            format!("{}|given|none|xterm-256color", cwd.display())
        );
        // None inherits Atem's environment.
        let inherited = SpawnSpec { env: None, ..spec };
        let output = output_of(spawn_spec(inherited).unwrap()).await;
        let home = std::env::var("HOME").unwrap_or_else(|_| "none".into());
        assert_eq!(output, format!("{}||{home}|xterm-256color", cwd.display()));
    }

    #[test]
    fn a_spawn_spec_never_prints_its_environment() {
        let spec = SpawnSpec {
            binary: "claude".into(),
            args: Vec::new(),
            cwd: std::env::temp_dir(),
            env: Some(vec![("API_TOKEN".into(), "s3cr3t-value".into())]),
            rows: 24,
            cols: 80,
        };
        let text = format!("{spec:?}");
        assert!(
            !text.contains("s3cr3t-value") && !text.contains("API_TOKEN"),
            "{text}"
        );
        assert!(text.contains("env: <1 entries>"), "{text}");
    }

    #[test]
    fn spawn_spec_refuses_a_bad_size_or_directory() {
        let spec = SpawnSpec {
            binary: "cat".into(),
            args: Vec::new(),
            cwd: std::env::temp_dir(),
            env: None,
            rows: 1,
            cols: 80,
        };
        assert!(spawn_spec(spec.clone()).is_err());
        let missing = SpawnSpec {
            cwd: "/nonexistent/atem-test-dir".into(),
            rows: 24,
            ..spec
        };
        assert!(spawn_spec(missing).is_err());
    }

    #[tokio::test]
    async fn cli_output_cannot_impersonate_an_exit_event() {
        let mut session = spawn("printf", &["Codex CLI exited with status fake".into()]).unwrap();
        let mut output = Vec::new();
        loop {
            match tokio::time::timeout(WAIT, session.receiver.recv())
                .await
                .unwrap()
                .unwrap()
            {
                PtyEvent::Output(bytes) => output.extend(bytes),
                PtyEvent::Exit(_) => break,
                event => panic!("unexpected {event:?}"),
            }
        }
        assert_eq!(output, b"Codex CLI exited with status fake");
    }

    /// The output up to `Exit`; any other event fails.
    async fn all_output_then_exit(mut session: PtySession) -> String {
        let mut output = Vec::new();
        loop {
            match tokio::time::timeout(WAIT, session.receiver.recv())
                .await
                .unwrap()
                .unwrap()
            {
                PtyEvent::Output(bytes) => output.extend(bytes),
                PtyEvent::Exit(_) => return String::from_utf8(output).unwrap(),
                event => panic!("unexpected {event:?}"),
            }
        }
    }

    /// macOS discards what the master hasn't read 0.6 s after the slave's
    /// last close: the session holds the slave until the child exited and
    /// its output was read, so a reader that starts well after a child
    /// wrote and exited still gets every byte, then `Exit`. (On Linux the
    /// output stays readable anyway; this runs the release of the hold.)
    #[tokio::test]
    async fn a_late_reader_still_gets_everything_a_child_wrote_before_it_exited() {
        let spec = SpawnSpec {
            binary: "printf".into(),
            args: vec!["written just before the exit".into()],
            cwd: std::env::temp_dir(),
            env: None,
            rows: 24,
            cols: 80,
        };
        let session = spawn_with_faults(
            spec,
            ReaderFaults {
                delay: Duration::from_millis(1500),
                ..ReaderFaults::default()
            },
        )
        .unwrap();
        assert_eq!(
            all_output_then_exit(session).await,
            "written just before the exit"
        );
    }

    /// The number at the end of a slave's path (`/dev/pts/7`, `/dev/ttys007`).
    fn tty_index(tty: &std::path::Path) -> Option<u32> {
        let name = tty.file_name()?.to_str()?;
        let digits = name.trim_start_matches(|c: char| !c.is_ascii_digit());
        digits.parse().ok()
    }

    /// Opens PTYs for a second and fails if one gets `tty`'s index back. New
    /// PTYs take the lowest free index, so the ones below `tty`'s are kept
    /// open (a few, within descriptor limits) to reach it even when other
    /// tests freed lower ones.
    async fn assert_index_not_reused(tty: &std::path::Path) {
        let ours = tty_index(tty).unwrap();
        let mut below = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while std::time::Instant::now() < deadline {
            let Ok(pair) = pty_open::open(24, 80) else {
                break;
            };
            let name = pair.master.tty_name().to_owned();
            assert_ne!(
                name, tty,
                "the PTY index was reused before the child's exit was seen"
            );
            if tty_index(&name).is_some_and(|index| index < ours) && below.len() < 32 {
                below.push(pair);
            } else {
                drop(pair);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    /// A spawn whose exit watcher keeps its master copy `WAIT` longer after
    /// it saw the exit: a child still on its way out.
    fn spawn_with_late_exit(binary: &str, args: Vec<String>) -> PtySession {
        let spec = SpawnSpec {
            binary: binary.into(),
            args,
            cwd: std::env::temp_dir(),
            env: None,
            rows: 24,
            cols: 80,
        };
        spawn_with_faults(
            spec,
            ReaderFaults {
                exit_hold: WAIT,
                ..ReaderFaults::default()
            },
        )
        .unwrap()
    }

    /// A PTY's index (`/dev/pts/N`, `/dev/ttysN`) stays allocated until the
    /// child's exit was seen, except after a read error: on macOS a session
    /// leader's exit revokes every vnode of its terminal's device number, so
    /// an index reused before that revoke loses the new terminal (CI: the
    /// next spawn failed with EBADF at `TIOCSCTTY`).
    #[tokio::test]
    async fn a_pty_index_is_not_reused_before_the_exit_is_seen() {
        let session = spawn_with_late_exit("true", Vec::new());
        let tty = session.resize_handle.tty_name().unwrap();
        // Read to `Exit`, then drop the session: every other master copy
        // and the slave hold are gone.
        all_output_then_exit(session).await;
        assert_index_not_reused(&tty).await;
    }

    /// The same once nobody takes the events (the path the CI failure took):
    /// the reader lets the slave go at its first output, before the exit.
    #[tokio::test]
    async fn a_pty_index_is_not_reused_when_nobody_listens() {
        let PtySession {
            sender,
            receiver,
            resize_handle,
        } = spawn_with_late_exit("printf", vec!["x".into()]);
        let tty = resize_handle.tty_name().unwrap();
        drop(receiver);
        // The child writes and exits; its output finds no receiver.
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(sender);
        drop(resize_handle);
        assert_index_not_reused(&tty).await;
    }

    /// How many descriptors of this process are open on `tty`.
    #[cfg(target_os = "linux")]
    fn open_on(tty: &std::path::Path) -> usize {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(Result::ok)
            .filter(|fd| std::fs::read_link(fd.path()).is_ok_and(|target| target == tty))
            .count()
    }

    /// How many master descriptors of this process are open on the PTY
    /// whose slave is `tty` (Linux: `/proc/self/fdinfo`'s `tty-index`).
    #[cfg(target_os = "linux")]
    fn masters_on(tty: &std::path::Path) -> usize {
        let index = tty.file_name().unwrap().to_string_lossy().into_owned();
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(Result::ok)
            .filter(|fd| {
                std::fs::read_link(fd.path())
                    .is_ok_and(|target| target == std::path::Path::new("/dev/ptmx"))
            })
            .filter(|fd| {
                std::fs::read_to_string(format!(
                    "/proc/self/fdinfo/{}",
                    fd.file_name().to_string_lossy()
                ))
                .is_ok_and(|info| {
                    info.lines().any(|line| {
                        line.split_once(':')
                            .is_some_and(|(key, value)| key == "tty-index" && value.trim() == index)
                    })
                })
            })
            .count()
    }

    /// Review I1: after a read error nothing reads the master any more, so
    /// the slave hold goes at once, not after `Exit` (on macOS an agent's
    /// exit would otherwise wait for a reader that is gone); the session
    /// still ends with `Exit`. Linux only: it counts the process's own
    /// descriptors on the slave.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_read_error_lets_the_slave_go_before_the_exit() {
        let spec = SpawnSpec {
            binary: "sh".into(),
            args: vec!["-c".into(), "echo up; exec sleep 300".into()],
            cwd: std::env::temp_dir(),
            env: None,
            rows: 24,
            cols: 80,
        };
        let mut session = spawn_with_faults(
            spec,
            ReaderFaults {
                fail_first_read: true,
                ..ReaderFaults::default()
            },
        )
        .unwrap();
        let tty = session.resize_handle.tty_name().unwrap();
        match tokio::time::timeout(WAIT, session.receiver.recv())
            .await
            .unwrap()
            .unwrap()
        {
            PtyEvent::Error(error) => assert!(error.contains("injected"), "{error}"),
            event => panic!("unexpected {event:?}"),
        }
        // The agent is still running, and this process no longer holds its
        // terminal, nor more than the session's two master copies (the
        // handle's and the writer's): the reader's and the exit watcher's
        // are gone, so nothing keeps a draining agent waiting at its exit.
        let deadline = std::time::Instant::now() + WAIT;
        while open_on(&tty) > 0 || masters_on(&tty) > 2 {
            assert!(
                std::time::Instant::now() < deadline,
                "the slave or the watcher's master copy is still held"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        session.resize_handle.stop().unwrap();
        tokio::time::timeout(WAIT, async {
            while !matches!(session.receiver.recv().await.unwrap(), PtyEvent::Exit(_)) {}
        })
        .await
        .unwrap();
    }

    /// Review M1: once nobody takes the events, the master is still read to
    /// its end, so the agent never blocks on output nobody reads (nor, on
    /// macOS, waits at its exit for it to be read).
    #[tokio::test]
    async fn a_session_nobody_listens_to_is_still_read_to_its_end() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("done");
        let script = "read go; head -c 400000 /dev/zero; : > \"$1\"";
        let session = spawn(
            "sh",
            &[
                "-c".into(),
                script.into(),
                "sh".into(),
                marker.display().to_string(),
            ],
        )
        .unwrap();
        let PtySession {
            sender,
            receiver,
            resize_handle,
        } = session;
        drop(receiver);
        // Far more than the terminal buffers: it ends only if read.
        sender.respond(b"go\n".to_vec()).unwrap();
        let deadline = std::time::Instant::now() + WAIT;
        while !marker.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the agent's output was never read to its end"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        resize_handle.stop().unwrap();
    }

    /// Many children that write and exit at once, read concurrently: each
    /// one's whole output comes before its `Exit`.
    #[tokio::test]
    async fn every_short_lived_child_has_its_whole_output_before_its_exit() {
        let sessions: Vec<_> = (0..16)
            .map(|i| spawn("printf", &[format!("child {i} wrote this")]).unwrap())
            .collect();
        for (i, session) in sessions.into_iter().enumerate() {
            assert_eq!(
                all_output_then_exit(session).await,
                format!("child {i} wrote this")
            );
        }
    }

    #[tokio::test]
    async fn explicit_stop_terminates_the_child_and_drains_output_before_exit() {
        let mut session = spawn("cat", &[]).unwrap();
        session.sender.respond(b"before stop\n".to_vec()).unwrap();
        while !matches!(session.receiver.recv().await.unwrap(), PtyEvent::Output(_)) {}
        session.resize_handle.stop().unwrap();
        tokio::time::timeout(WAIT, async {
            while !matches!(session.receiver.recv().await.unwrap(), PtyEvent::Exit(_)) {}
        })
        .await
        .unwrap();
    }

    /// The exit status `stop` leads to for `script` (run by `sh -c`).
    async fn status_after_stop(script: &str) -> String {
        let mut session = spawn("sh", &["-c".into(), script.into()]).unwrap();
        while !matches!(session.receiver.recv().await.unwrap(), PtyEvent::Output(_)) {}
        session.resize_handle.stop().unwrap();
        tokio::time::timeout(WAIT, async {
            loop {
                if let PtyEvent::Exit(status) = session.receiver.recv().await.unwrap() {
                    return status;
                }
            }
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn stop_lets_the_agent_exit_on_its_own_hangup() {
        // Exits 7 on SIGHUP, as an agent saving its session would exit by itself.
        // A loop of short foreground sleeps, not `sleep 30 & wait`: a hangup
        // that lands while the shell forks its background child, before
        // `wait` begins, can leave macOS's bash 3.2 in `wait` until the
        // child ends, past the grace (seen on the arm64 runner).
        let status =
            status_after_stop("trap 'exit 7' HUP; echo up; while :; do sleep 0.1; done").await;
        assert!(!status.contains("Killed"), "{status}");
        assert!(status.contains('7'), "{status}");
    }

    #[tokio::test]
    async fn stop_kills_an_agent_that_ignores_its_hangup_after_the_grace() {
        let started = std::time::Instant::now();
        let status = status_after_stop("trap '' HUP; echo up; sleep 30 & wait").await;
        assert!(started.elapsed() >= STOP_GRACE, "{status}");
        assert!(
            status.contains("Killed") || status.contains('9'),
            "{status}"
        );
    }

    /// The pid a script announces as `tool=<pid>` on its output.
    async fn announced_tool(session: &mut PtySession) -> libc::pid_t {
        let mut output = String::new();
        loop {
            if let PtyEvent::Output(bytes) = session.receiver.recv().await.unwrap() {
                output.push_str(&String::from_utf8_lossy(&bytes));
                if let Some(pid) = output
                    .split("tool=")
                    .nth(1)
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|pid| pid.parse().ok())
                {
                    return pid;
                }
            }
        }
    }

    /// Kills the process when dropped: never leave it behind, even when the
    /// test fails.
    struct KillOnDrop(Option<libc::pid_t>);
    impl KillOnDrop {
        fn disarm(&mut self) {
            self.0 = None;
        }
    }
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            if let Some(pid) = self.0 {
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
    }

    /// Whether `pid` is gone within `within`: killed (a zombie until init
    /// reaps it) or already gone.
    async fn gone_within(pid: libc::pid_t, within: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + within;
        loop {
            // A zombie answers `kill(0)` too; on Linux tell it apart, elsewhere
            // init reaps it within the deadline.
            let zombie = cfg!(target_os = "linux")
                && std::fs::read_to_string(format!("/proc/{pid}/stat"))
                    .map(|stat| {
                        stat.rsplit(')')
                            .next()
                            .unwrap_or("")
                            .trim_start()
                            .starts_with('Z')
                    })
                    .unwrap_or(false);
            let alive = unsafe { libc::kill(pid, 0) } == 0 && !zombie;
            if !alive || std::time::Instant::now() >= deadline {
                return !alive;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    async fn exit_after_stop(session: &mut PtySession) {
        session.resize_handle.stop().unwrap();
        tokio::time::timeout(WAIT, async {
            while !matches!(session.receiver.recv().await.unwrap(), PtyEvent::Exit(_)) {}
        })
        .await
        .unwrap();
    }

    /// A tool the agent started that ignores the hangup too is killed with
    /// the agent's process group, never left running after the session.
    #[tokio::test]
    async fn stop_kills_the_agents_tools_with_it() {
        let mut session = spawn(
            "sh",
            &[
                "-c".into(),
                "trap '' HUP; sleep 300 & echo \"tool=$!\"; wait".into(),
            ],
        )
        .unwrap();
        let tool = announced_tool(&mut session).await;
        let mut guard = KillOnDrop(Some(tool));
        exit_after_stop(&mut session).await;
        assert!(
            gone_within(tool, WAIT).await,
            "the agent's tool {tool} outlived the stopped session"
        );
        guard.disarm();
    }

    /// Runs an agent that exits 0 on the hangup after starting a group member
    /// that ignores it (`redirect` is the member's stdio), stops it and checks
    /// that the agent's own exit is kept and the member is gone soon after
    /// the exit, not left to run (or to the grace's end).
    async fn member_dies_with_an_agent_that_exits_on_the_hangup(
        name: &str,
        redirect: &str,
        faults: ReaderFaults,
    ) {
        let pidfile = std::env::temp_dir().join(format!("atem-pty-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&pidfile);
        let _remove = RemoveOnDrop(pidfile.clone());
        // A loop of short foreground sleeps, not `wait`: the stop goes out
        // as soon as the pid file is written, right before the shell's next
        // command. macOS's bash 3.2 breaks out of `wait` for a trapped
        // signal only once `wait` has begun; one that lands just before it
        // stays pending while `wait` blocks for the member's 60 s, so the
        // agent is killed at the grace instead of exiting (seen on the Intel
        // macOS runner, as in `stop_lets_the_agent_exit_on_its_own_hangup`).
        // A foreground sleep ends within 0.1 s, then the trap runs.
        let script = format!(
            "trap 'echo bye; exit 0' HUP; (trap '' HUP; exec sleep 60 {redirect}) & \
             echo $! > \"$1\"; while :; do sleep 0.1; done"
        );
        let spec = SpawnSpec {
            binary: "sh".into(),
            args: vec![
                "-c".into(),
                script,
                "sh".into(),
                pidfile.to_string_lossy().into_owned(),
            ],
            cwd: std::env::temp_dir(),
            env: None,
            rows: 24,
            cols: 80,
        };
        let mut session = spawn_with_faults(spec, faults).unwrap();
        let member: libc::pid_t = tokio::time::timeout(WAIT, async {
            loop {
                if let Some(pid) = std::fs::read_to_string(&pidfile)
                    .ok()
                    .and_then(|text| text.trim().parse().ok())
                {
                    return pid;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        let mut guard = KillOnDrop(Some(member));
        session.resize_handle.stop().unwrap();
        // The agent exits at once on the hangup (slower, on a loaded runner,
        // than the grace is long only when the test is broken).
        let status = tokio::time::timeout(STOP_GRACE * 2, async {
            loop {
                if let PtyEvent::Exit(status) = session.receiver.recv().await.unwrap() {
                    return status;
                }
            }
        })
        .await
        .expect("the stopped agent never exited");
        assert_eq!(status, "Success", "the agent's own exit is kept");
        // Killed before the agent was reaped, so before its exit was seen.
        assert!(
            gone_within(member, STOP_GRACE / 2).await,
            "the member {member} outlived the agent that exited on the hangup"
        );
        guard.disarm();
    }

    /// The pid file, removed however the test ends.
    struct RemoveOnDrop(std::path::PathBuf);

    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// An agent that exits cleanly on the hangup leaves no group member
    /// behind either: one that ignored the hangup is killed once the agent
    /// has exited.
    #[tokio::test]
    async fn stop_kills_what_outlives_an_agent_that_exits_on_the_hangup() {
        member_dies_with_an_agent_that_exits_on_the_hangup(
            "holds-terminal",
            "",
            ReaderFaults::default(),
        )
        .await;
    }

    /// The same for a member that doesn't hold the terminal (a hook with
    /// piped stdio): the output ends with the agent, and the reader reaps
    /// it at once.
    #[tokio::test]
    async fn stop_kills_a_member_that_left_the_terminal() {
        member_dies_with_an_agent_that_exits_on_the_hangup(
            "no-terminal",
            "</dev/null >/dev/null 2>&1",
            ReaderFaults::default(),
        )
        .await;
    }

    /// With the exit watcher late, the reader is the one that reaps the
    /// agent: it kills the group first. It gets there by each OS's own path:
    /// on macOS the agent's exit revokes the terminal and the master reads
    /// its end without the watcher's byte; on Linux the master ends only
    /// after the watcher's byte, so a read error is what lets the reader go
    /// first. (A read error on macOS leaves the agent's `bye` unread, and its
    /// exit drains it until the master closes, `MasterHold`: never a zombie.)
    #[tokio::test]
    async fn the_reader_that_reaps_a_stopped_agent_kills_its_group_first() {
        member_dies_with_an_agent_that_exits_on_the_hangup(
            "reader-first",
            "</dev/null >/dev/null 2>&1",
            ReaderFaults {
                fail_first_read: !cfg!(target_os = "macos"),
                watch_delay: WAIT,
                ..ReaderFaults::default()
            },
        )
        .await;
    }
}
