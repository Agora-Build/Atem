//! Commands run with a real `/bin/sh` in a folder of their own: their output
//! in order, how each ends and what a stop takes with it. Then the output by
//! itself: the text made of it, the values taken out however the reads cut
//! it, and what is kept and read of a long one.
use super::*;
use std::time::Instant as Clock;

const GRACE: Duration = Duration::from_millis(400);
const KEY: &str = "sk-proj-abcdef1234567890ABCDEF";

impl Terms {
    /// `/bin/sh` with `home` and little patience.
    pub(in crate::runtime) fn of_a_test(home: &std::path::Path) -> Self {
        let shell = "/bin/sh".into();
        let env = environment(&shell, |name| match name {
            "HOME" => Some(home.into()),
            "PATH" => Some("/usr/bin:/bin".into()),
            _ => None,
        });
        Self {
            shell,
            env,
            longest: Duration::from_secs(20),
            grace: GRACE,
        }
    }
}

struct Host {
    runs: CommandRuns,
    dir: tempfile::TempDir,
}

impl Host {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let runs = CommandRuns {
            terms: Some(Terms::of_a_test(dir.path())),
            ..CommandRuns::marked_in(Some(dir.path().join("marks")))
        };
        Self { runs, dir }
    }

    /// The names of the marks.
    fn marks(&self) -> Vec<String> {
        let files = std::fs::read_dir(self.dir.path().join("marks"));
        let files = files.into_iter().flatten().flatten();
        let names = files.map(|file| file.file_name().into_string().unwrap());
        names.collect()
    }

    fn shell(&self, session: &str, run_id: &str) -> u32 {
        let run = self.runs.find(session, run_id).unwrap();
        until("a shell", || run.shell.get().map(|shell| shell.pid))
    }

    fn terms(&mut self) -> &mut Terms {
        self.runs.terms.as_mut().unwrap()
    }

    fn start(&mut self, run_id: &str, text: &str) -> Result<wire::Run, Busy> {
        self.start_in(self.dir.path().into(), run_id, text)
    }

    fn start_in(&mut self, folder: PathBuf, run_id: &str, text: &str) -> Result<wire::Run, Busy> {
        self.runs.start("s1", new_run(folder, run_id, text))
    }

    fn info(&self, run_id: &str) -> wire::Run {
        let runs = self.runs.list("s1");
        runs.into_iter().find(|run| run.run_id == run_id).unwrap()
    }

    fn text(&self, run_id: &str) -> String {
        self.runs.read("s1", run_id, 0).unwrap().text
    }

    /// The run once it has ended.
    fn ended(&self, run_id: &str) -> wire::Run {
        until("the run's end", || {
            Some(self.info(run_id)).filter(|run| run.state != RunState::Running)
        })
    }

    /// `text` run to its end.
    fn run(&mut self, text: &str) -> (RunState, String) {
        self.start("r", text).unwrap();
        let ended = (self.ended("r").state, self.text("r"));
        self.runs.follow(|_| None);
        ended
    }

    /// The first line it printed: a process's id.
    fn printed_pid(&self, run_id: &str) -> i32 {
        until("a pid", || {
            let text = self.text(run_id);
            text.split_once('\n').map(|(pid, _)| pid.parse().unwrap())
        })
    }
}

fn new_run(folder: PathBuf, run_id: &str, text: &str) -> NewRun {
    NewRun {
        run_id: run_id.into(),
        device_id: "phone".into(),
        text: text.into(),
        folder,
    }
}

fn until<T>(what: &str, mut look: impl FnMut() -> Option<T>) -> T {
    let start = Clock::now();
    loop {
        if let Some(seen) = look() {
            return seen;
        }
        assert!(start.elapsed() < Duration::from_secs(15), "no {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn is_there(pid: i32) -> bool {
    // SAFETY: signal 0 only asks.
    unsafe { libc::kill(pid, 0) == 0 }
}

fn gone(pid: i32) {
    until("end of the process", || (!is_there(pid)).then_some(()));
}

#[test]
fn a_command_prints_in_order_and_ends_with_its_code() {
    let mut host = Host::new();
    assert_eq!(
        host.run("echo one; echo two >&2; printf three"),
        (RunState::Exited(0), "one\ntwo\nthree".into())
    );
    assert_eq!(host.run("exit 3"), (RunState::Exited(3), String::new()));
    assert_eq!(
        host.run("kill -9 $$"),
        (RunState::Exited(137), String::new())
    );
    // Nothing to read, and the session's folder.
    let folder = host.dir.path().canonicalize().unwrap();
    assert_eq!(
        host.run("cat; pwd -P"),
        (RunState::Exited(0), format!("{}\n", folder.display()))
    );
}

#[test]
fn a_run_says_who_started_it_and_when_it_ended() {
    let mut host = Host::new();
    let before = host_now().wall_ms;
    host.start("r1", "sleep 0.2; echo x").unwrap();
    let run = host.info("r1");
    assert_eq!((run.state, run.ended_at), (RunState::Running, None));
    let run = host.ended("r1");
    assert_eq!(
        (&*run.device_id, &*run.text),
        ("phone", "sleep 0.2; echo x")
    );
    assert!((200..5000).contains(&run.elapsed_ms), "{}", run.elapsed_ms);
    assert!((before..before + 5000).contains(&run.started_at));
    assert!(run.ended_at.unwrap() >= run.started_at + 199);
    assert_eq!(run.size, 2);
    assert_eq!(host.info("r1").elapsed_ms, run.elapsed_ms);
}

#[test]
fn it_gets_what_an_agent_gets_of_the_environment() {
    let var = |name: &str| Some(format!("the {name}").into());
    let env = environment(&"/bin/zsh".into(), var);
    assert_eq!(env.len(), BASIC_ENV.len());
    let of = |name: &str| &env.iter().find(|(n, _)| n == name).unwrap().1;
    assert_eq!(of("SHELL"), "/bin/zsh");
    assert_eq!(of("TERM"), "dumb");
    assert_eq!(of("HOME"), "the HOME");

    let mut host = Host::new();
    let (_, text) = host.run("env");
    let has = |name: &str| {
        text.lines()
            .any(|line| line.split_once('=').is_some_and(|l| l.0 == name))
    };
    for name in BASIC_ENV {
        // The login shell's own files may set some more.
        let given = ["HOME", "PATH", "SHELL", "TERM"].contains(&name);
        assert!(
            has(name) == given || name.starts_with("LANG"),
            "{name}: {text}"
        );
    }
}

#[test]
fn one_that_cant_start_has_failed() {
    let mut host = Host::new();
    let folder = host.dir.path().to_path_buf();
    for (shell, folder) in [
        ("/no/such/shell", folder.clone()),
        ("/bin/sh", folder.join("gone")),
    ] {
        host.terms().shell = shell.into();
        host.start_in(folder, "r", "echo x").unwrap();
        let run = host.ended("r");
        assert_eq!((run.state, run.size), (RunState::Failed, 0));
        assert!(run.ended_at.is_some());
        host.runs.follow(|_| None);
    }
}

#[test]
fn a_program_in_the_background_keeps_the_run_while_it_holds_the_output() {
    let mut host = Host::new();
    host.start("r1", "(sleep 0.4; echo late) & echo $!")
        .unwrap();
    host.printed_pid("r1");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(host.info("r1").state, RunState::Running);
    assert_eq!(host.ended("r1").state, RunState::Exited(0));
    assert!(host.text("r1").ends_with("\nlate\n"));

    // One whose output goes elsewhere goes on by itself, and isn't stopped
    // with a run that ended.
    host.start("r2", "sleep 30 >/dev/null 2>&1 & echo $!")
        .unwrap();
    assert_eq!(host.ended("r2").state, RunState::Exited(0));
    let pid = host.printed_pid("r2");
    assert!(host.runs.stop("s1", "r2").is_some());
    std::thread::sleep(2 * GRACE);
    assert!(is_there(pid));
    // SAFETY: the test's own `sleep`.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    assert_eq!(host.info("r2").state, RunState::Exited(0));
}

#[test]
fn a_stop_ends_all_of_the_command() {
    let mut host = Host::new();
    host.start("r1", "sleep 30 & echo $!; echo so far; wait")
        .unwrap();
    let pid = host.printed_pid("r1");
    let asked = Clock::now();
    assert!(host.runs.stop("s1", "r1").is_some());
    assert_eq!(host.ended("r1").state, RunState::Stopped);
    assert!(asked.elapsed() < GRACE, "{:?}", asked.elapsed());
    assert!(host.text("r1").ends_with("\nso far\n"));
    gone(pid);
    assert!(host.runs.stop("s1", "r2").is_none(), "no such run");
    assert!(host.runs.stop("s2", "r1").is_none(), "of another session");
}

#[test]
fn what_ignores_the_stop_is_killed() {
    let mut host = Host::new();
    let ignores = "(trap '' TERM; exec sleep 30)";
    for elsewhere in ["", ">/dev/null 2>&1"] {
        host.start("r", &format!("{ignores} {elsewhere} & echo $!; sleep 30"))
            .unwrap();
        let pid = host.printed_pid("r");
        // Its `trap` was read.
        std::thread::sleep(Duration::from_millis(100));
        let asked = Clock::now();
        host.runs.stop("s1", "r");
        assert_eq!(host.ended("r").state, RunState::Stopped);
        gone(pid);
        assert!(
            asked.elapsed() >= GRACE,
            "{elsewhere}: {:?}",
            asked.elapsed()
        );
        host.runs.follow(|_| None);
    }
}

/// As `timeout 1h sleep 600; echo done` has it: a stop, the time's end and the
/// switch end a program in a process group of its own too, with its output here
/// or elsewhere, by KILL when it ignores TERM.
#[test]
fn a_program_in_a_group_of_its_own_ends_with_the_command() {
    let ways: [fn(&mut Host); 3] = [
        |host| assert!(host.runs.stop("s1", "r").is_some()),
        |host| host.runs.stop_all(),
        |_| {}, // The time's end.
    ];
    for (n, way) in ways.into_iter().enumerate() {
        for (program, elsewhere) in [
            ("sleep 30", ""),
            ("(trap '' TERM; exec sleep 30)", ">/dev/null 2>&1"),
        ] {
            let mut host = Host::new();
            if n == 2 {
                host.terms().longest = Duration::from_millis(500);
            }
            let text = format!("set -m; {program} {elsewhere} & echo $!; wait; echo done");
            let text = format!("bash -c \"{text}\"").replace("$!", "\\$!");
            host.start("r", &text).unwrap();
            let pid = host.printed_pid("r");
            let shell = host.shell("s1", "r") as i32;
            // SAFETY: plain syscalls.
            let (group, session) = unsafe { (libc::getpgid(pid), libc::getsid(pid)) };
            assert_eq!((group, session), (pid, shell), "{text}");
            // Its `trap` was read.
            std::thread::sleep(Duration::from_millis(100));
            way(&mut host);
            let state = host.ended("r").state;
            assert_eq!(state == RunState::TimedOut, n == 2, "{state:?}");
            gone(pid);
            assert!(!host.text("r").contains("done"));
        }
    }
}

/// No signal goes to a session that can't be a command's: not to this
/// process's own, nor to those of the kernel and the first process.
#[test]
fn only_a_commands_session_is_signalled() {
    let pid = std::process::id();
    let started = crate::runtime::adopt::process_start_time(pid).unwrap();
    let own = processes::session_of(pid, started).unwrap();
    for session in [0, 1, own] {
        assert!(!processes::is_there(session), "{session}");
    }
    assert_eq!(processes::session_of(pid, started + 1), None);
}

/// It leads a session of its own, so it has no terminal of this process's, and
/// it holds nothing this process had open.
#[test]
fn it_has_no_terminal_and_nothing_else_open() {
    use std::os::fd::AsRawFd;
    let mut host = Host::new();
    let held = std::fs::File::open("/dev/null").unwrap();
    // SAFETY: plain syscall; the copy isn't close-on-exec, as `dup` makes it.
    let open = unsafe { libc::dup(held.as_raw_fd()) };
    assert!(open > 2);
    let text = format!(
        "echo $$; [ -e /dev/fd/{open} ] && echo held; (: </dev/tty) 2>/dev/null && echo tty; \
         sleep 0.5"
    );
    host.start("r", &text).unwrap();
    let shell = host.printed_pid("r");
    // SAFETY: plain syscall.
    assert_eq!(unsafe { libc::getsid(shell) }, shell);
    #[cfg(target_os = "linux")]
    {
        let fds = std::fs::read_dir(format!("/proc/{shell}/fd")).unwrap();
        let mut fds: Vec<_> = fds.map(|fd| fd.unwrap().file_name()).collect();
        fds.sort();
        assert_eq!(fds, ["0", "1", "2"]);
    }
    assert_eq!(host.ended("r").state, RunState::Exited(0));
    assert_eq!(host.text("r"), format!("{shell}\n"));
    // SAFETY: the copy made above.
    unsafe { libc::close(open) };
}

/// Its mark is there from its start until all of it has ended.
#[test]
fn a_command_that_runs_has_a_mark() {
    use std::os::unix::fs::PermissionsExt;
    let mut host = Host::new();
    host.start("r1", "echo $$; sleep 0.3").unwrap();
    let pid = host.printed_pid("r1") as u32;
    let started = crate::runtime::adopt::process_start_time(pid).unwrap();
    assert_eq!(host.marks(), [format!("{pid}-{started}")]);
    let dir = host.dir.path().join("marks");
    let mode = |path: &std::path::Path| {
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        mode & 0o777
    };
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join(&host.marks()[0])), 0o600);
    host.ended("r1");
    until("no mark", || host.marks().is_empty().then_some(()));

    // Also until what ignores a stop is killed.
    let ignores = "(trap '' TERM; exec sleep 30) >/dev/null 2>&1 & echo $!; sleep 30";
    host.start("r2", ignores).unwrap();
    let pid = host.printed_pid("r2");
    std::thread::sleep(Duration::from_millis(100));
    host.runs.stop("s1", "r2");
    host.ended("r2");
    assert_eq!((is_there(pid), host.marks().len()), (true, 1));
    until("no mark", || host.marks().is_empty().then_some(()));
    gone(pid);
}

/// What a runtime left that was killed: the next one ends it by its mark, with
/// TERM first, also what ignores that or has a group of its own, and no process
/// that only has the pid of one.
#[tokio::test]
async fn what_a_killed_runtime_left_is_ended() {
    let mut host = Host::new();
    let text = "bash -c 'set -m; sleep 30 & echo $!; trap \"\" TERM; wait; sleep 30'";
    host.start("r1", text).unwrap();
    let pid = host.printed_pid("r1");
    let shell = host.shell("s1", "r1") as i32;
    let tidy = "trap 'echo x > tidied' TERM; echo $$; sleep 30";
    let tidied = host.dir.path().join("tidied");
    let new = new_run(host.dir.path().into(), "r2", tidy);
    host.runs.start("s2", new).unwrap();
    until("its trap", || {
        let read = host.runs.read("s2", "r2", 0).unwrap();
        (!read.text.is_empty()).then_some(())
    });
    let mut other = std::process::Command::new("sleep");
    pty_open::on_no_terminal(other.arg("30"));
    let mut other = other.spawn().unwrap();
    let started = crate::runtime::adopt::process_start_time(other.id()).unwrap();
    let marks = host.dir.path().join("marks");
    for name in [format!("{}-{}", other.id(), started + 1), "x".into()] {
        std::fs::write(marks.join(name), "").unwrap();
    }
    let asked = Clock::now();
    CommandRuns::marked_in(Some(marks)).end_left().await;
    assert!(asked.elapsed() < 2 * LAST_GRACE);
    assert!(tidied.exists());
    assert_eq!(host.marks(), Vec::<String>::new());
    gone(pid);
    gone(shell);
    assert!(other.try_wait().unwrap().is_none(), "it runs");
    other.kill().unwrap();
    other.wait().unwrap();

    // With none there is nothing to wait for.
    let asked = Clock::now();
    host.runs.end_left().await;
    assert!(asked.elapsed() < LAST_GRACE / 2);
}

/// The runtime ends without the command that asked for its restart, which has
/// no mark any more; every other one ends.
#[tokio::test]
async fn the_command_that_restarts_the_runtime_goes_on() {
    let mut host = Host::new();
    host.start("r1", "echo $$; sleep 30").unwrap();
    let asks = host.printed_pid("r1");
    let folder = host.dir.path().to_path_buf();
    let new = new_run(folder, "r2", "echo $$; sleep 30");
    host.runs.start("s2", new).unwrap();
    let other = host.shell("s2", "r2") as i32;
    until("both marks", || (host.marks().len() == 2).then_some(()));
    host.runs.end(Some(asks as u32)).await;
    assert!(is_there(asks) && !is_there(other));
    assert_eq!(host.marks(), Vec::<String>::new());
    processes::signal(asks as u32, libc::SIGKILL);
}

/// A program with a session of its own goes on, and keeps no run open.
#[cfg(target_os = "linux")]
#[test]
fn a_stopped_run_ends_without_what_left_its_session() {
    let mut host = Host::new();
    host.start("r1", "setsid sh -c 'echo $$; exec sleep 30' & wait")
        .unwrap();
    let pid = host.printed_pid("r1");
    host.runs.stop("s1", "r1");
    assert_eq!(host.ended("r1").state, RunState::Stopped);
    assert!(is_there(pid));
    // SAFETY: the test's own `sleep`.
    unsafe { libc::kill(pid, libc::SIGKILL) };
}

#[test]
fn a_command_that_takes_too_long_is_stopped() {
    let mut host = Host::new();
    host.terms().longest = Duration::from_millis(200);
    host.start("r1", "sleep 30 & sleep 30").unwrap();
    // The shell and all that it started, however far it got by then.
    let group = -(host.shell("s1", "r1") as i32);
    assert_eq!(host.ended("r1").state, RunState::TimedOut);
    gone(group);
}

#[test]
fn one_command_at_a_time_and_the_last_twenty_kept() {
    let mut host = Host::new();
    host.start("long", "sleep 30").unwrap();
    assert_eq!(host.start("r", "echo x").unwrap_err(), Busy);
    host.runs.stop_all();
    assert_eq!(host.ended("long").state, RunState::Stopped);
    for n in 0..MAX_RUNS {
        host.start(&format!("r{n}"), "true").unwrap();
        host.ended(&format!("r{n}"));
    }
    let ids: Vec<String> = host.runs.list("s1").into_iter().map(|r| r.run_id).collect();
    let newest: Vec<String> = (0..MAX_RUNS).map(|n| format!("r{n}")).collect();
    assert_eq!(ids, newest);
    assert_eq!(host.runs.read("s1", "long", 0), None);
}

#[tokio::test]
async fn a_closed_session_and_the_runtimes_end_stop_the_command() {
    let mut host = Host::new();
    host.start("r1", "echo $$; sleep 30").unwrap();
    let pid = host.printed_pid("r1");
    host.runs.follow(|_| None);
    assert!(host.runs.list("s1").is_empty());
    gone(pid);

    host.start("r2", "trap '' TERM; echo $$; sleep 30").unwrap();
    let pid = host.printed_pid("r2");
    let asked = Clock::now();
    host.runs.end(None).await;
    assert!(!is_there(pid), "killed before the runtime goes");
    assert!((GRACE..LAST_GRACE + GRACE).contains(&asked.elapsed()));
}

#[test]
fn a_command_that_prints_without_end_is_kept_small_and_stops() {
    let mut host = Host::new();
    host.start("r1", "yes 0123456789").unwrap();
    until("more output than is kept", || {
        (host.info("r1").size > 3 * EDGE as u64).then_some(())
    });
    let run = host.runs.find("s1", "r1").unwrap().clone();
    {
        let now = run.now();
        assert!(now.output.head.len() + now.output.tail.len() <= 3 * EDGE);
    }
    host.runs.stop("s1", "r1");
    assert_eq!(host.ended("r1").state, RunState::Stopped);
    let now = run.now();
    assert_eq!(now.output.head.len() + now.output.tail.len(), 2 * EDGE);
}

/// An unfinished line is shown too, but no word that may be a value's start.
#[test]
fn an_unfinished_line_is_shown_while_the_command_waits() {
    let mut host = Host::new();
    let (start, end) = KEY.split_at(12);
    host.start(
        "r1",
        &format!("printf 'key {start}'; sleep 0.7; printf '{end} .. ..'; sleep 30"),
    )
    .unwrap();
    let first = until("text", || Some(host.text("r1")).filter(|t| !t.is_empty()));
    assert_eq!(first, "key ");
    let all = until("the rest", || Some(host.text("r1")).filter(|t| t.len() > 4));
    assert_eq!(all, "key [redacted] .. ..");
    host.runs.follow(|_| None);
}

fn cleaned(parts: &[&[u8]]) -> String {
    let (mut cleaner, mut out) = (Cleaner::default(), String::new());
    for part in parts {
        cleaner.push(part, &mut out);
    }
    cleaner.end(&mut out);
    out
}

#[test]
fn the_output_is_plain_text() {
    let cases: [(&[u8], &str); 17] = [
        (b"\x1b[1;31mred\x1b[0m\tx\n", "red\tx\n"),
        (b"a\r\nb\rc\r\r\nd\n\n", "a\nb\nc\nd\n\n"),
        (b"10%\r\x1b[K20%\r", "10%\n20%\n"),
        (
            b"\x1b]0;title\x07a\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\",
            "alink",
        ),
        (b"\x1bP1$r0m\x1b\\a\x1b(Bb\x1b=c\x1b#8d", "abcd"),
        (b"a\x08\x00\x07\x7fb\xc2\x85c", "abc"),
        (
            "h\u{e9} \u{4f60}\u{1f600}".as_bytes(),
            "h\u{e9} \u{4f60}\u{1f600}",
        ),
        // Latin-1, a line break after it, and a character that never ends.
        (
            b"caf\xe9\nx\xff\xfey\xf0\x9f\x98",
            "caf\u{fffd}\nx\u{fffd}\u{fffd}y\u{fffd}",
        ),
        // A sequence that breaks off takes nothing with it.
        (b"\x1b[31\nx", "\nx"),
        (b"\x1b\nx", "\nx"),
        (b"\x1b[3\x1b[1mx", "x"),
        (b"\x1b]0;title\x1b[1mx", "x"),
        // One without an end takes its line.
        (b"a\x1b]0;title\nx\n", "a\nx\n"),
        (b"\x1bPq#0\r\n\x1b]8;;x\ny", "\n\ny"),
        (b"\x1b]0;title\nx\x07y", "\nxy"),
        (b"a\x1b[", "a"),
        (b"", ""),
    ];
    for (bytes, text) in cases {
        assert_eq!(cleaned(&[bytes]), text, "{bytes:?}");
        // However two reads cut it.
        for cut in 0..bytes.len() {
            let (a, b) = bytes.split_at(cut);
            assert_eq!(cleaned(&[a, b]), text, "{bytes:?} cut at {cut}");
        }
        let single: Vec<&[u8]> = bytes.chunks(1).collect();
        assert_eq!(cleaned(&single), text, "{bytes:?} byte by byte");
    }
}

/// `parts` through the redactor, with a pause after each when `pauses`.
fn redacted(parts: &[&str], pauses: bool) -> String {
    let (mut redactor, mut out) = (Redactor::default(), String::new());
    for part in parts {
        redactor.push(part, &mut out);
        if pauses {
            redactor.idle(&mut out);
        }
    }
    redactor.end(&mut out);
    out
}

#[test]
fn a_value_cut_between_two_reads_is_still_taken_out() {
    let hook = format!("https://hooks.slack.com/services/T0/B0/{}", "x".repeat(24));
    let line = "-----BEGIN RSA PRIVATE KEY-----\\nMIIEabc\\n in one line";
    for text in [
        format!("a key {KEY} b\nAKIAIOSFODNN7EXAMPLE"),
        format!("a=\"{KEY}\",b"),
        "git clone https://alice:pa$$w0rd!@example.com/x\n".into(),
        format!("{hook} end"),
        format!("x {line}\ny"),
        "salt Q4mTLy5h9qtD46vrdMgotPH9WrZxDsLxThPD9vtlf+o=".into(),
    ] {
        let whole = redact(&text);
        assert_ne!(whole, text);
        for cut in (0..text.len()).filter(|at| text.is_char_boundary(*at)) {
            let (a, b) = text.split_at(cut);
            assert_eq!(redacted(&[a, b], false), whole, "{text:?} cut at {cut}");
        }
        for cut in (0..text.len()).step_by(3) {
            let (a, b) = text.split_at(cut);
            let shown = redacted(&[a, b], true);
            assert!(shown.contains("[redacted]"), "{shown:?} cut at {cut}");
            for value in ["1234567", "IOSFODNN", "w0rd", "xxxx", "MIIE", "Ly5h9qt"] {
                assert!(!shown.contains(value), "{shown:?} cut at {cut}");
            }
        }
    }
}

/// A string without an end hides the rest of its line. The next line is judged
/// whole, as any line: however the reads cut it, no part of a value shows.
#[test]
fn a_string_without_an_end_shows_no_part_of_a_value() {
    for start in ["\x1b]", "\x1bP", "\x1b]0;"] {
        let text = format!("a{start}{KEY}\nb {KEY}\n{KEY}{start}{KEY}\n{KEY}");
        for cut in 0..text.len() {
            for pauses in [false, true] {
                let (mut cleaner, mut parts) = (Cleaner::default(), Vec::new());
                for bytes in [&text.as_bytes()[..cut], &text.as_bytes()[cut..]] {
                    let mut out = String::new();
                    cleaner.push(bytes, &mut out);
                    parts.push(out);
                }
                let parts: Vec<&str> = parts.iter().map(|part| &**part).collect();
                let shown = redacted(&parts, pauses);
                let whole = "a\nb [redacted]\n[redacted]\n[redacted]";
                assert!(pauses || shown == whole, "{shown:?} cut at {cut}");
                assert!(shown.starts_with("a\nb "), "{shown:?} cut at {cut}");
                assert!(!shown.contains("1234567"), "{shown:?} cut at {cut}");
            }
        }
    }
}

/// A private key is hidden to its end however the reads cut it, also one that is
/// printed with pauses, and what follows shows.
#[test]
fn no_line_of_a_private_key_shows() {
    let body = "/Ab+".repeat(16);
    let text = format!(
        "a\n-----BEGIN PRIVATE KEY-----\n{body}\n{body}\n/QID==\n-----END PRIVATE KEY-----\nb {KEY}\n"
    );
    let whole = format!("a\n{}b [redacted]\n", "[redacted]\n".repeat(5));
    for cut in 0..text.len() {
        let (a, b) = text.split_at(cut);
        assert_eq!(redacted(&[a, b], false), whole, "cut at {cut}");
        let shown = redacted(&[a, b], true);
        assert!(
            shown.ends_with("\nb [redacted]\n"),
            "{shown:?} cut at {cut}"
        );
        for value in ["Ab+", "QID", "1234567"] {
            assert!(!shown.contains(value), "{shown:?} cut at {cut}");
        }
    }
}

#[test]
fn a_very_long_line_is_shown_in_parts_without_its_values() {
    let filler = "word ".repeat(HELD / 5);
    let json = "{\"a\":1},".repeat(HELD / 8);
    for (long, end) in [
        // Blanks to cut at, then only other characters, then neither.
        (format!("{filler}{KEY}"), " b"),
        (format!("{json}\"{KEY}"), "\" b"),
        (format!("{json}https://u:pa$$w0rd"), "@h.example/ b"),
    ] {
        let whole = redact(&format!("{long}{end}"));
        for back in 1..KEY.len() {
            let (a, b) = long.split_at(long.len() - back);
            assert_eq!(redacted(&[a, b, end], false), whole, "{back}");
        }
        let (mut redactor, mut out) = (Redactor::default(), String::new());
        redactor.push(&long, &mut out);
        assert!(out.len() > HELD / 2, "held back whole");
    }
    // A value and a key's line longer than what is held: one replacement.
    let long = "aB3dE5fG7hJ9kL1mNpQrStUvWx".repeat(HELD / 8);
    let (a, b) = long.split_at(HELD + 5);
    assert_eq!(redacted(&["x ", a, b, " y"], false), "x [redacted] y");
    let key = format!("-----BEGIN PRIVATE KEY-----{}", "\\nMIIE ".repeat(HELD / 4));
    let (a, b) = key.split_at(HELD + 5);
    assert_eq!(redacted(&[a, b, "\ny"], false), "[redacted]\ny");
}

/// All of it, read piece by piece from `from`, with where each started.
fn read_on(output: &Output, mut from: u64) -> (Vec<u64>, String) {
    let (mut starts, mut text) = (Vec::new(), String::new());
    while from < output.size {
        let piece = output.read(from);
        assert!(piece.text.len() <= MAX_READ_BYTES);
        assert_eq!(piece.next, piece.from + piece.text.len() as u64);
        assert!(piece.next > from);
        starts.push(piece.from);
        text.push_str(&piece.text);
        from = piece.next;
    }
    (starts, text)
}

#[test]
fn a_short_output_is_kept_and_read_whole() {
    let mut output = Output::default();
    let empty = Piece {
        from: 0,
        text: String::new(),
        next: 0,
    };
    assert_eq!(output.read(0), empty);
    assert_eq!(output.read(7), empty);
    // Three bytes each, so that no edge falls between two characters.
    let text = "\u{4f60}".repeat(2 * EDGE / 3 - 1);
    for part in text.as_bytes().chunks(3 * 777) {
        output.push(std::str::from_utf8(part).unwrap());
    }
    assert_eq!(output.size, text.len() as u64);
    assert_eq!(read_on(&output, 0).1, text);
    assert_eq!(output.head.len(), EDGE - EDGE % 3);
    // From within a character: from the next one.
    assert_eq!(output.read(4).from, 6);
    let from = output.size - 4;
    assert_eq!(output.read(from).text, "\u{4f60}");
    // From the end on there is nothing more yet.
    for from in [output.size, output.size + 9] {
        let piece = output.read(from);
        assert_eq!((piece.from, piece.next), (output.size, output.size));
    }
}

#[test]
fn of_a_long_output_the_start_and_the_end_are_kept() {
    for (unit, step) in [("x", 1000), ("\u{4f60}", 999), ("\u{e9}", 64 * 1024)] {
        let text = unit.repeat(5 * EDGE / unit.len());
        let mut output = Output::default();
        for part in text.as_bytes().chunks(step * unit.len()) {
            output.push(std::str::from_utf8(part).unwrap());
        }
        let size = text.len();
        assert_eq!(output.size, size as u64);
        let head = EDGE - EDGE % unit.len();
        let tail = size - (size - EDGE).next_multiple_of(unit.len());
        for finished in [false, true] {
            if finished {
                output.finish();
                assert_eq!(output.head.len() + output.tail.len(), head + tail);
            }
            let (starts, kept) = read_on(&output, 0);
            assert_eq!(kept.len(), head + tail);
            assert!(starts.contains(&((size - tail) as u64)), "{starts:?}");
            // The part left out, at both of its edges and within.
            for from in [head, head + unit.len(), size / 2, size - tail - 1] {
                assert_eq!(output.read(from as u64).from, (size - tail) as u64);
            }
            let last = output.read((head - unit.len()) as u64);
            assert_eq!((&*last.text, last.next), (unit, head as u64));
        }
    }
}
