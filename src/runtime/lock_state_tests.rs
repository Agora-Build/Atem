//! The holder's turns, against an agent that only says what it was told:
//! which state a host reports after each of the contract's transitions, and
//! when its keys are locked.
use super::*;
use crate::memory::cred_agent::{AgentStatus, CredAgentApi, Reply, Request};
use crate::session_protocol::membership::r9log::{MAC, TestLog, secret};
use std::sync::Mutex;

const HOST: &str = "host";
const S1: &str = "ses-aaaaaaaaaaaa";
const S2: &str = "ses-bbbbbbbbbbbb";
const PHONE: &str = "dev-phone";

/// What the fake agent holds, and what it was asked to do.
#[derive(Default)]
struct Agent {
    runs: bool,
    unreachable: bool,
    open: Option<Opening>,
    /// A grant it takes before it says its status.
    granted: Option<(CredPaths, Opening)>,
    asked: Vec<String>,
}

impl Agent {
    /// A custodian's grant opens the keys: one for the whole host ends the
    /// lock by command first (`custody_grant::finish`).
    fn open(&mut self, paths: &CredPaths, open: Opening) {
        if open.sessions.is_none() {
            host_lock::update(paths, |kept| kept.command_since = None).unwrap();
        }
        self.open = Some(open);
    }
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Agent>>);

impl CredAgentApi for Fake {
    fn call(&self, _: Request) -> anyhow::Result<Reply> {
        unreachable!("the holder asks by name")
    }

    fn status(&self) -> anyhow::Result<AgentStatus> {
        let mut agent = self.0.lock().unwrap();
        anyhow::ensure!(!agent.unreachable, "no answer");
        if let Some((paths, open)) = agent.granted.take() {
            agent.open(&paths, open);
        }
        Ok(AgentStatus {
            unlocked: agent.open.is_some(),
            open: agent.open.clone(),
            storage_kid: None,
            custodian_held: false,
            older_build: false,
            build: String::new(),
        })
    }

    fn lock_and_stop(&self) -> anyhow::Result<bool> {
        let mut agent = self.0.lock().unwrap();
        agent.open = None;
        agent.asked.push("lock".into());
        Ok(true)
    }

    fn session_ended(&self, session: &str) -> anyhow::Result<()> {
        let mut agent = self.0.lock().unwrap();
        agent.asked.push(format!("ended {session}"));
        if let Some(open) = &mut agent.open
            && let Some(served) = &mut open.sessions
        {
            served.remove(session);
            if served.is_empty() {
                agent.open = None;
            }
        }
        Ok(())
    }

    fn cred_forget(&self) -> anyhow::Result<()> {
        self.0.lock().unwrap().asked.push("forget".into());
        Ok(())
    }
}

impl AgentSource for Fake {
    fn agent(&self) -> Option<Box<dyn CredAgentApi>> {
        let runs = self.0.lock().unwrap().runs;
        runs.then(|| Box::new(self.clone()) as Box<dyn CredAgentApi>)
    }

    fn pid(&self) -> Option<u32> {
        None
    }
}

fn opening(since: u64, sessions: Option<&[&str]>) -> Opening {
    Opening {
        since,
        by: Some(MAC.into()),
        sessions: sessions.map(|ids| ids.iter().map(|id| id.to_string()).collect()),
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    paths: CredPaths,
    agent: Fake,
    holder: Holder,
    log: TestLog,
    running: BTreeSet<String>,
    removed: bool,
    now: u64,
}

impl Rig {
    /// A host that starts at 100, with its cred agent running and locked.
    fn new() -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let mut log = TestLog::genesis("acct", &secret("lock mac"));
        log.add_host(HOST, 1, &secret("lock host"));
        log.add_native(PHONE, &["control", "manage", "view"]);
        log.add_native("dev-viewer", &["view"]);
        let agent = Fake::default();
        agent.0.lock().unwrap().runs = true;
        Rig {
            holder: Holder::new(Arc::new(agent.clone()), Some(paths.clone()), 100),
            _dir: dir,
            paths,
            agent,
            log,
            running: BTreeSet::from([S1.to_string(), S2.to_string()]),
            removed: false,
            now: 100,
        }
    }

    /// The runtime starts again at `now`; the agent stays.
    fn restart(&mut self, now: u64) {
        self.now = now;
        let source = Arc::new(self.agent.clone());
        self.holder = Holder::new(source, Some(self.paths.clone()), now);
    }

    /// One whole turn, begun and finished.
    fn turn(&mut self) -> Passed {
        self.holder.look_now();
        let at = Instant::now();
        loop {
            let running = &self.running;
            let passed = self.holder.pass(&Facts {
                list: &self.log.log,
                host_id: HOST,
                removed: self.removed,
                runs: &|sid| running.contains(sid),
                now: self.now,
                at,
            });
            // The turn begun at `at` ended, and the next isn't due.
            if self.holder.turn.is_none() {
                return passed;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// A custodian's grant opened the keys at `since`.
    fn grant(&mut self, since: u64, sessions: Option<&[&str]>) {
        let open = opening(since, sessions);
        self.agent.0.lock().unwrap().open(&self.paths, open);
    }

    /// `atem cred lock` at `since`, which has the agent wipe its keys too.
    fn command(&mut self, since: u64) {
        host_lock::update(&self.paths, |kept| kept.command_since = Some(since)).unwrap();
        self.agent.0.lock().unwrap().open = None;
    }

    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut self.agent.0.lock().unwrap().asked)
    }

    fn give(&mut self, signed: SignedStatement) -> Answer {
        self.holder.statement(signed, Some(Caller::Client(1)));
        let mut answers = self.turn().answers;
        assert_eq!(answers.len(), 1);
        answers.remove(0).1
    }

    /// `state cause since by lock`, as a native member reads them.
    fn cred(&self) -> String {
        let cred = self.holder.cred(&|sid| self.running.contains(sid));
        let state = match &cred.state {
            LockState::Session { sessions } => format!("session[{}]", sessions.join(",")),
            state => state.as_str().to_string(),
        };
        let by = cred.by.as_deref().unwrap_or("-");
        format!(
            "{state} {} {} {by} {}",
            cred.cause.as_str(),
            cred.since,
            cred.lock
        )
    }
}

#[test]
fn a_host_that_starts_is_locked_until_a_grant() {
    let mut rig = Rig::new();
    assert_eq!(rig.cred(), "locked start 100 - 0");
    let started = Passed {
        started: true,
        ..Passed::default()
    };
    assert_eq!(rig.turn(), started);
    assert_eq!(rig.cred(), "locked start 100 - 0");
    rig.grant(150, None);
    assert_eq!(rig.turn(), Passed::default());
    assert_eq!(rig.cred(), format!("unlocked grant 150 {MAC} 0"));
    assert!(rig.holder.unlocked());

    // The agent went away with its keys.
    rig.agent.0.lock().unwrap().runs = false;
    rig.now = 200;
    assert!(rig.turn().shut, "the proxies drop what they hold");
    assert_eq!(rig.cred(), "locked start 200 - 0");
    assert_eq!(rig.asked(), Vec::<String>::new());
}

/// The host may ask for its unlock by itself once a look found it Locked
/// since its start; it is told of each start.
#[test]
fn a_host_that_starts_may_ask_by_itself() {
    let mut rig = Rig::new();
    assert!(!rig.holder.may_ask(), "before its first look");
    rig.agent.0.lock().unwrap().unreachable = true;
    assert!(!rig.turn().started);
    assert!(!rig.holder.may_ask(), "the look failed");
    rig.agent.0.lock().unwrap().unreachable = false;
    assert!(rig.turn().started);
    assert!(rig.holder.may_ask());
    assert!(!rig.turn().started, "told once");
    assert!(rig.holder.may_ask(), "still Locked since its start");

    rig.grant(150, None);
    rig.turn();
    assert!(!rig.holder.may_ask(), "unlocked");
    rig.agent.0.lock().unwrap().open = None;
    assert!(rig.turn().started, "the agent lost its keys");
    assert!(rig.holder.may_ask());

    rig.grant(160, Some(&[S1]));
    rig.turn();
    rig.running.remove(S1);
    assert!(!rig.turn().started, "a session's end is no start");
    assert!(!rig.holder.may_ask());

    rig.restart(200);
    assert!(rig.turn().started);
    assert!(rig.holder.may_ask());
}

/// A lock by hand forbids it, over a restart too, and so does a statement
/// that switches it off.
#[test]
fn a_lock_or_the_off_switch_keeps_the_host_from_asking() {
    let mut rig = Rig::new();
    let mut asks_with = |counter, flags| {
        let lock = rig.log.host_lock(MAC, HOST, counter, flags);
        assert_eq!(rig.give(lock), Answer::Counter(counter));
        rig.restart(200 + counter);
        rig.turn();
        rig.holder.may_ask()
    };
    assert!(asks_with(1, (false, true)));
    assert!(!asks_with(2, (true, true)));
    assert!(!asks_with(3, (false, false)));
    assert!(!asks_with(4, (true, false)));
    assert!(asks_with(5, (false, true)));

    rig.command(300);
    rig.turn();
    assert!(!rig.holder.may_ask());
    rig.restart(400);
    assert!(!rig.turn().started);
    assert!(!rig.holder.may_ask());
}

/// Nor does it ask while a statement is being judged, which may forbid it.
#[test]
fn a_host_does_not_ask_before_a_statement_is_judged() {
    let mut rig = Rig::new();
    rig.turn();
    assert!(rig.holder.may_ask());
    let given = |rig: &mut Rig, counter, auto| {
        let statement = rig.log.host_lock(MAC, HOST, counter, (false, auto));
        rig.holder.statement(statement, None);
        assert!(!rig.holder.may_ask());
    };
    given(&mut rig, 1, true);
    rig.agent.0.lock().unwrap().unreachable = true;
    rig.turn();
    assert!(!rig.holder.may_ask(), "the look failed");
    rig.agent.0.lock().unwrap().unreachable = false;
    rig.turn();
    assert!(rig.holder.may_ask());
    given(&mut rig, 2, false);
    rig.turn();
    assert!(!rig.holder.may_ask() && !rig.holder.auto());
}

#[test]
fn a_managers_statement_locks_at_once_and_only_a_newer_one_clears_it() {
    let mut rig = Rig::new();
    rig.grant(150, None);
    rig.turn();

    let lock = rig.log.host_lock(PHONE, HOST, 3, (true, true));
    rig.holder.statement(lock.clone(), Some(Caller::Client(1)));
    let passed = rig.turn();
    assert_eq!(
        passed.answers,
        [(Caller::Client(1), Answer::Counter(3))],
        "answered once the keys are locked"
    );
    assert!(passed.shut && passed.ends_unlocks);
    assert_eq!(rig.asked(), ["lock"]);
    let since = host_lock::load(&rig.paths).applied.unwrap().at;
    let locked = format!("locked manager {since} {PHONE} 3");
    assert_eq!(rig.cred(), locked);

    // The same one again, and an older one: the newest's counter, and no
    // unlock is ended for them.
    let older = rig.log.host_lock(MAC, HOST, 2, (false, true));
    for again in [lock, older] {
        rig.holder.statement(again, Some(Caller::Client(1)));
        let passed = rig.turn();
        assert_eq!(passed.answers, [(Caller::Client(1), Answer::Counter(3))]);
        assert!(!passed.ends_unlocks && !passed.shut);
    }

    // Keys that open under it are locked again.
    rig.grant(since + 5, None);
    rig.turn();
    assert_eq!(rig.asked(), ["lock"]);
    assert_eq!(rig.cred(), locked);

    // It stays over a restart.
    rig.restart(since + 10);
    rig.turn();
    assert_eq!(rig.cred(), locked);

    // The statement that clears it opens nothing by itself.
    let clear = rig.log.host_lock(MAC, HOST, 4, (false, true));
    assert_eq!(rig.give(clear), Answer::Counter(4));
    assert_eq!(rig.cred(), format!("locked manager {since} {PHONE} 4"));
    rig.grant(since + 20, None);
    rig.turn();
    let open = format!("unlocked grant {} {MAC} 4", since + 20);
    assert_eq!(rig.cred(), open);
    assert_eq!(rig.asked(), Vec::<String>::new());
}

#[test]
fn a_statement_that_is_not_a_managers_changes_nothing() {
    let mut rig = Rig::new();
    rig.grant(150, None);
    let of_viewer = rig.log.host_lock("dev-viewer", HOST, 1, (true, true));
    assert!(matches!(rig.give(of_viewer), Answer::Refused(_)));
    let other_host = rig.log.host_lock(MAC, "host-2", 1, (true, true));
    assert!(matches!(rig.give(other_host), Answer::Refused(_)));
    let mut forged = rig.log.host_lock(MAC, HOST, 1, (true, true));
    forged.signature[5] ^= 1;
    assert!(matches!(rig.give(forged), Answer::Refused(_)));
    assert_eq!(rig.cred(), format!("unlocked grant 150 {MAC} 0"));
    assert_eq!(host_lock::load(&rig.paths), KeptLock::default());

    // A manager at an earlier entry may only take access away.
    rig.log.remove(PHONE);
    let clears = rig.log.host_lock(PHONE, HOST, 1, (false, true));
    assert!(matches!(rig.give(clears), Answer::Refused(_)));
    let locks = rig.log.host_lock(PHONE, HOST, 1, (true, true));
    assert_eq!(rig.give(locks), Answer::Counter(1));
    assert!(!rig.holder.unlocked());
}

#[test]
fn a_statement_that_cannot_be_written_locks_all_the_same() {
    let mut rig = Rig::new();
    rig.grant(150, None);
    rig.turn();
    // Its folder is a file: nothing is written below it.
    let cred = rig.paths.trust.parent().unwrap().to_path_buf();
    let _ = std::fs::remove_dir_all(&cred);
    std::fs::write(&cred, "").unwrap();
    let lock = rig.log.host_lock(MAC, HOST, 1, (true, true));
    assert_eq!(rig.give(lock), Answer::NotKept);
    assert_eq!(rig.asked(), ["lock"]);
    assert!(!rig.holder.unlocked());
}

#[test]
fn a_lock_by_command_holds_until_a_whole_host_grant_after_it() {
    let mut rig = Rig::new();
    rig.grant(150, None);
    rig.turn();
    rig.command(180);
    assert!(rig.turn().shut);
    assert_eq!(rig.cred(), "locked command 180 - 0");

    // Over a restart too, and when the command didn't reach the agent.
    rig.restart(300);
    assert_eq!(
        rig.cred(),
        "locked command 180 - 0",
        "before its first look"
    );
    rig.agent.0.lock().unwrap().open = Some(opening(150, None));
    assert!(rig.turn().shut);
    assert_eq!(rig.asked(), ["lock"]);
    assert_eq!(rig.cred(), "locked command 180 - 0");

    // A manager's app keeps it outside the host: still the command's.
    let kept = rig.log.host_lock(MAC, HOST, 1, (true, true));
    assert_eq!(rig.give(kept), Answer::Counter(1));
    assert_eq!(rig.cred(), "locked command 180 - 1");
    let clears = rig.log.host_lock(MAC, HOST, 2, (false, true));
    assert_eq!(rig.give(clears), Answer::Counter(2));
    assert_eq!(rig.cred(), "locked command 180 - 2");

    // One session's grant leaves it standing for afterwards.
    rig.grant(400, Some(&[S1]));
    rig.turn();
    assert_eq!(rig.cred(), format!("session[{S1}] grant 400 {MAC} 2"));
    assert_eq!(host_lock::load(&rig.paths).command_since, Some(180));
    rig.grant(500, None);
    rig.turn();
    assert_eq!(rig.cred(), format!("unlocked grant 500 {MAC} 2"));
    assert_eq!(host_lock::load(&rig.paths).command_since, None);
}

/// The first manager's app that reads the lock signs it, to keep it outside
/// the host: the unlock asked for since `atem cred lock` goes on. A lock that
/// a manager gives the host ends it.
#[test]
fn the_copy_of_a_lock_by_command_ends_no_unlock() {
    let mut rig = Rig::new();
    rig.grant(150, None);
    rig.turn();
    let ends = |rig: &mut Rig, counter, locked| {
        let statement = rig.log.host_lock(MAC, HOST, counter, (locked, true));
        rig.holder.statement(statement, None);
        rig.turn().ends_unlocks
    };
    rig.command(180);
    assert!(!rig.turn().ends_unlocks);
    assert!(!ends(&mut rig, 1, true), "the copy");
    assert_eq!(rig.cred(), "locked command 180 - 1");
    assert!(ends(&mut rig, 2, true), "locked again by a manager");

    assert!(!ends(&mut rig, 3, false));
    rig.grant(400, None);
    rig.turn();
    assert!(ends(&mut rig, 4, true), "no lock by command stands");
    assert!(rig.cred().starts_with("locked manager "), "{}", rig.cred());
}

#[test]
fn no_clock_decides_what_a_grant_opens() {
    let mut rig = Rig::new();
    rig.turn();
    // Locked while the clock was fast; the owner approves once it is right.
    rig.command(5000);
    rig.turn();
    rig.now = 1000;
    rig.grant(1100, None);
    assert_eq!(rig.turn(), Passed::default());
    assert_eq!(rig.cred(), format!("unlocked grant 1100 {MAC} 0"));
    assert_eq!(rig.asked(), Vec::<String>::new());

    // A lock after it holds, though its clock says it came before.
    rig.command(900);
    assert!(rig.turn().shut);
    assert_eq!(rig.cred(), "locked command 900 - 0");

    // The grant comes while the turn is under way, its agent asked last.
    let open = opening(950, None);
    rig.agent.0.lock().unwrap().granted = Some((rig.paths.clone(), open));
    rig.turn();
    assert_eq!(rig.cred(), format!("unlocked grant 950 {MAC} 0"));
    assert_eq!(rig.asked(), Vec::<String>::new());
}

#[test]
fn a_lock_by_command_ends_what_is_open_for_sessions() {
    let mut rig = Rig::new();
    rig.command(180);
    rig.turn();
    rig.grant(400, Some(&[S1]));
    rig.turn();
    // A second one, which didn't reach the agent.
    host_lock::update(&rig.paths, |kept| kept.command_since = Some(300)).unwrap();
    assert!(rig.turn().shut);
    assert_eq!(rig.asked(), ["lock"]);
    assert_eq!(rig.cred(), "locked command 300 - 0");
}

#[test]
fn a_statement_is_answered_once_the_keys_are_known_to_be_shut() {
    let mut rig = Rig::new();
    rig.grant(150, None);
    rig.turn();
    let lock = rig.log.host_lock(MAC, HOST, 3, (true, true));
    rig.agent.0.lock().unwrap().unreachable = true;
    rig.holder.statement(lock, Some(Caller::Client(1)));
    assert_eq!(rig.turn(), Passed::default(), "nobody knows yet");
    assert_eq!(rig.cred(), format!("unlocked grant 150 {MAC} 0"));

    rig.agent.0.lock().unwrap().unreachable = false;
    let passed = rig.turn();
    let answers = [(Caller::Client(1), Answer::Counter(3))];
    assert_eq!(passed.answers, answers);
    assert!(passed.shut && passed.ends_unlocks);
    assert!(rig.cred().starts_with("locked manager "), "{}", rig.cred());
    assert_eq!(rig.turn(), Passed::default(), "each once");
}

#[test]
fn a_runtime_that_starts_ends_no_unlock_for_the_lock_it_finds() {
    let mut rig = Rig::new();
    let lock = rig.log.host_lock(MAC, HOST, 3, (true, true));
    rig.give(lock);
    let locked = rig.cred();
    rig.restart(500);
    assert_eq!(rig.cred(), locked, "before its first look");
    // One the owner opened meanwhile waits for the clearing statement.
    assert_eq!(rig.turn(), Passed::default());
    assert_eq!(rig.cred(), locked);
}

#[test]
fn keys_open_for_sessions_go_with_the_last_of_them() {
    let mut rig = Rig::new();
    rig.turn();
    rig.grant(150, Some(&[S1, S2]));
    rig.turn();
    assert_eq!(rig.cred(), format!("session[{S1},{S2}] grant 150 {MAC} 0"));
    assert!(!rig.holder.unlocked());

    rig.running.remove(S1);
    assert!(!rig.turn().shut);
    assert_eq!(rig.asked(), [format!("ended {S1}")]);
    assert_eq!(rig.cred(), format!("session[{S2}] grant 150 {MAC} 0"));

    rig.running.remove(S2);
    rig.now = 700;
    assert!(rig.turn().shut);
    assert_eq!(rig.asked(), [format!("ended {S2}")]);
    assert_eq!(rig.cred(), "locked session_end 700 - 0");
}

#[test]
fn a_restart_ends_what_was_open_for_sessions_alone() {
    let mut rig = Rig::new();
    rig.grant(50, Some(&[S1]));
    assert!(rig.turn().shut);
    assert_eq!(rig.asked(), ["lock"]);
    assert_eq!(rig.cred(), "locked start 100 - 0");
    // The agent outlives the runtime: keys open for everyone stay.
    rig.grant(120, None);
    rig.restart(200);
    rig.turn();
    assert_eq!(rig.asked(), Vec::<String>::new());
    assert_eq!(rig.cred(), format!("unlocked grant 120 {MAC} 0"));
}

/// The device keys and the names, as a paired host has them on its disk.
fn on_disk(rig: &Rig) -> [std::path::PathBuf; 3] {
    let files = [
        rig.paths.device_keys_sealed.clone(),
        rig.paths.cred_names.clone(),
        rig.paths.cred_defaults.clone(),
    ];
    for file in &files {
        crate::paths::write_test_file(file, "x");
    }
    files
}

#[test]
fn station_refusing_the_host_locks_it_once_and_deletes_nothing() {
    let mut rig = Rig::new();
    rig.grant(150, None);
    rig.turn();
    let files = on_disk(&rig);
    rig.holder.refused();
    rig.now = 800;
    let passed = rig.turn();
    assert!(passed.shut && passed.ends_unlocks);
    assert_eq!(rig.cred(), "locked removed 800 - 0");
    assert!(files.iter().all(|file| file.exists()));
    // Its owner may unlock it again when Station was wrong.
    rig.grant(900, None);
    assert_eq!(rig.turn(), Passed::default());
    assert_eq!(rig.cred(), format!("unlocked grant 900 {MAC} 0"));
}

#[test]
fn a_removed_host_locks_and_deletes_its_keys_and_names() {
    let mut rig = Rig::new();
    rig.grant(150, None);
    rig.turn();
    let files = on_disk(&rig);
    rig.removed = true;
    rig.now = 800;
    let passed = rig.turn();
    assert!(passed.shut && passed.ends_unlocks);
    assert_eq!(rig.asked(), ["lock"]);
    assert_eq!(rig.cred(), "locked removed 800 - 0");
    assert!(files.iter().all(|file| !file.exists()));

    assert!(!rig.turn().shut);
    assert_eq!(rig.cred(), "locked removed 800 - 0", "its first time stays");

    // Done once, it isn't done at every look; once more when the runtime
    // starts, and for the next removal of a host paired again.
    let files = on_disk(&rig);
    rig.turn();
    assert!(files.iter().all(|file| file.exists()));
    rig.restart(900);
    rig.turn();
    assert!(files.iter().all(|file| !file.exists()));
    rig.removed = false;
    let files = on_disk(&rig);
    rig.turn();
    assert!(files.iter().all(|file| file.exists()));
    rig.removed = true;
    rig.turn();
    assert!(files.iter().all(|file| !file.exists()));
}

#[test]
fn a_removed_hosts_keys_go_once_the_agent_let_go_of_them_and_the_disk_lets_them() {
    let mut rig = Rig::new();
    rig.grant(150, None);
    rig.turn();
    let files = on_disk(&rig);
    rig.removed = true;
    rig.now = 800;
    rig.agent.0.lock().unwrap().unreachable = true;
    rig.turn();
    assert!(files.iter().all(|file| file.exists()));
    rig.agent.0.lock().unwrap().unreachable = false;

    // A folder in a file's place can't be removed: tried again until it is.
    std::fs::remove_file(&files[0]).unwrap();
    std::fs::create_dir(&files[0]).unwrap();
    assert!(rig.turn().shut);
    assert_eq!(rig.cred(), "locked removed 800 - 0", "it is locked already");
    assert!(files[1].exists());
    std::fs::remove_dir(&files[0]).unwrap();
    rig.turn();
    assert!(files.iter().all(|file| !file.exists()));
}

#[test]
fn leaving_a_group_drops_the_opened_credential_keys() {
    let mut rig = Rig::new();
    rig.holder.forget();
    rig.turn();
    assert_eq!(rig.asked(), Vec::<String>::new(), "locked: none is open");
    rig.grant(150, None);
    rig.holder.forget();
    // An agent that doesn't answer is asked again.
    rig.agent.0.lock().unwrap().unreachable = true;
    rig.turn();
    rig.agent.0.lock().unwrap().unreachable = false;
    rig.turn();
    assert_eq!(rig.asked(), ["forget"]);
    rig.turn();
    assert_eq!(rig.asked(), Vec::<String>::new());
}

#[test]
fn the_defaults_are_told_with_the_state() {
    let mut rig = Rig::new();
    let kept = serde_json::json!({
        "account": "acct",
        "defaults": [
            {"service": "GitHub", "ref": "GitHub:work"},
            {"service": "Agora", "ref": "Agora:A", "session_id": S1},
            {"service": "Agora", "ref": "Agora:B", "session_id": "ses-cccccccccccc"},
        ],
    });
    crate::paths::write_test_file(&rig.paths.cred_defaults, kept.to_string());
    rig.turn();
    let cred = rig.holder.cred(&|sid| rig.running.contains(sid));
    let told: Vec<(String, DefaultScope)> = cred
        .defaults
        .into_iter()
        .map(|d| (d.reference, d.scope))
        .collect();
    let session = DefaultScope::Session {
        session_id: S1.into(),
    };
    assert_eq!(
        told,
        [
            ("Agora:A".to_string(), session),
            ("GitHub:work".to_string(), DefaultScope::Host)
        ],
        "one of a session that ended is left out"
    );
}

/// Which row of the agent tools the host uses, and the tools whose command
/// isn't there, on or not, in the order agents see them: the built-in ones
/// too, also before any row.
#[test]
fn the_agent_tools_are_told_with_the_state() {
    use std::os::unix::fs::PermissionsExt;
    let mut rig = Rig::new();
    let bin = rig.paths.cred_tools.with_file_name("bin");
    let has = |command: &str| {
        crate::paths::write_test_file(&bin.join(command), "");
        let mode = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(bin.join(command), mode).unwrap();
    };
    let keep = |rig: &Rig, version: u64, tools: serde_json::Value| {
        let kept = serde_json::json!({
            "account": "acct", "version": version, "path": bin,
            "tools": {"v": 1, "kind": "tools", "tools": tools, "rules": []},
        });
        crate::paths::write_test_file(&rig.paths.cred_tools, kept.to_string());
    };
    let told = |rig: &mut Rig| {
        rig.turn();
        let cred = rig.holder.cred(&|_| true);
        // What an app reads.
        let read = CredState::from_json(&cred.to_json()).unwrap();
        assert_eq!(read, cred);
        let tools = cred.tools.unwrap();
        (tools.version, tools.missing.join(" "))
    };
    assert_eq!(told(&mut rig).0, 0, "none was read");
    keep(&rig, 0, serde_json::json!([]));
    assert_eq!(told(&mut rig), (0, "dialf audictl".into()));
    has("dialf");
    assert_eq!(told(&mut rig), (0, "audictl".into()));

    let own = |id: &str, on: bool| {
        serde_json::json!({"id": format!("my-{id}"), "name": id, "command": id, "on": on,
            "scopes": [{"scope": "host", "id": "dev-2"}], "text": id})
    };
    has("there");
    let audictl =
        serde_json::json!({"id": "audictl", "on": false, "scopes": [{"scope": "global"}]});
    let row = [own("b", false), audictl, own("there", true), own("a", true)];
    keep(&rig, 7, row.to_vec().into());
    assert_eq!(told(&mut rig), (7, "my-b audictl my-a".into()));
    keep(&rig, 8, serde_json::json!([]));
    assert_eq!(told(&mut rig), (8, "audictl".into()));
    // No app would read this version: it counts as no copy.
    keep(&rig, (1 << 53) - 1, serde_json::json!([]));
    assert_eq!(told(&mut rig).0, (1 << 53) - 1);
    keep(&rig, 1 << 53, serde_json::json!([]));
    assert_eq!(told(&mut rig).0, 0);
}
