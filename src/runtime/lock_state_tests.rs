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
    asked: Vec<String>,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Agent>>);

impl CredAgentApi for Fake {
    fn call(&self, _: Request) -> anyhow::Result<Reply> {
        unreachable!("the holder asks by name")
    }

    fn status(&self) -> anyhow::Result<AgentStatus> {
        let agent = self.0.lock().unwrap();
        anyhow::ensure!(!agent.unreachable, "no answer");
        Ok(AgentStatus {
            unlocked: agent.open.is_some(),
            open: agent.open.clone(),
            storage_kid: None,
            custodian_held: false,
            older_build: false,
            build: String::new(),
            creds: true,
            custody: true,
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
        self.agent.0.lock().unwrap().open = Some(Opening {
            since,
            by: Some(MAC.into()),
            sessions: sessions.map(|ids| ids.iter().map(|id| id.to_string()).collect()),
        });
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
    assert_eq!(rig.turn(), Passed::default());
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
    // The command writes it, then locks the agent itself.
    host_lock::update(&rig.paths, |kept| kept.command_since = Some(180)).unwrap();
    rig.agent.0.lock().unwrap().open = None;
    assert!(rig.turn().shut);
    assert_eq!(rig.cred(), "locked command 180 - 0");

    // Over a restart too, and when the command didn't reach the agent.
    rig.restart(300);
    rig.grant(150, None);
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

    // The keys go only once the agent let go of them.
    let files = on_disk(&rig);
    rig.agent.0.lock().unwrap().unreachable = true;
    rig.now = 900;
    rig.turn();
    assert!(files.iter().all(|file| file.exists()));
    rig.agent.0.lock().unwrap().unreachable = false;
    rig.turn();
    assert!(files.iter().all(|file| !file.exists()));
    assert_eq!(rig.cred(), "locked removed 800 - 0", "its first time stays");
}

#[test]
fn leaving_a_project_drops_the_opened_credential_keys() {
    let mut rig = Rig::new();
    rig.holder.left_project();
    rig.turn();
    assert_eq!(rig.asked(), Vec::<String>::new(), "locked: none is open");
    rig.grant(150, None);
    rig.holder.left_project();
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
