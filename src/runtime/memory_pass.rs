//! Memory and skills that sync by themselves, in the bridge
//! (designs/atem-memory.md "When a sync runs"): on a paired and verified
//! host whose keys are open, with its link to the Station up, a pass syncs
//! the checkouts of the open sessions, and of those that ended since the last
//! one began, when that link came up, when a session began or ended, and
//! [`EVERY`] after the last one. One at a time, on a thread of its own: the
//! runtime never waits for it. A pass begins with the agent tools, which
//! stand in the files it writes (designs/credentials.md "Agent tools").
use super::*;
use crate::memory::unlock::shown;
use std::sync::mpsc;

/// How long after a pass began the next one is due.
const EVERY: Duration = Duration::from_secs(5 * 60);

/// What a pass runs. Blocking.
pub trait Syncer: Send + Sync {
    /// Syncs in the checkouts `folders` are in, or outside any when they are
    /// in none; or why not all of it was synced.
    fn sync(&self, folders: &[PathBuf]) -> Result<(), String>;
}

/// The profile's sync with its Station.
pub struct StationSync;

impl Syncer for StationSync {
    fn sync(&self, folders: &[PathBuf]) -> Result<(), String> {
        let tools = crate::creds::cmd::read_tools()
            .map_err(|failure| format!("agent tools: {}", crate::creds::cmd::message(&failure)));
        let synced = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(anyhow::Error::from)
            .and_then(|runtime| runtime.block_on(crate::memory::cmd::sync_folders(folders)))
            .map_err(|error| format!("{error:#}"));
        synced.and(tools)
    }
}

/// When a pass is due, and the one that runs.
pub struct MemoryPass {
    /// None: nothing syncs (a runtime without a profile, unit tests).
    syncer: Option<Arc<dyn Syncer>>,
    /// The Station link that was up last, and the open sessions at the last
    /// look, each with its folder.
    link: Option<u64>,
    sessions: BTreeMap<SessionId, PathBuf>,
    /// The link came up, or a session began, since the last pass began; and
    /// the folders of the sessions that ended since.
    asked: bool,
    left: BTreeSet<PathBuf>,
    began: Option<Instant>,
    running: Option<mpsc::Receiver<Result<(), String>>>,
    /// Why the last pass didn't sync all, as runtime.log has it.
    failed: Option<String>,
}

impl MemoryPass {
    pub fn new(syncer: Option<Arc<dyn Syncer>>) -> MemoryPass {
        MemoryPass {
            syncer,
            link: None,
            sessions: BTreeMap::new(),
            asked: false,
            left: BTreeSet::new(),
            began: None,
            running: None,
            failed: None,
        }
    }

    /// Whether a pass is due `now`, with the Station link `link` up and these
    /// `sessions` open, on a host that may sync (`ready`).
    fn due(
        &mut self,
        link: Option<u64>,
        sessions: BTreeMap<SessionId, PathBuf>,
        ready: bool,
        now: Instant,
    ) -> bool {
        let before = std::mem::replace(&mut self.sessions, sessions);
        let began = self.sessions.keys().any(|id| !before.contains_key(id));
        let ended = (before.into_iter()).filter(|(id, _)| !self.sessions.contains_key(id));
        self.left.extend(ended.map(|(_, folder)| folder));
        self.asked |= link.is_some() && link != self.link || began;
        self.link = link.or(self.link);
        let again = self.began.is_some_and(|began| now >= began + EVERY);
        let asked = self.asked || !self.left.is_empty() || again;
        ready && link.is_some() && self.running.is_none() && asked
    }

    /// Starts a pass in the folders of the open sessions and of those that
    /// ended.
    fn start(&mut self, now: Instant) {
        let Some(syncer) = self.syncer.clone() else {
            return;
        };
        let mut folders = std::mem::take(&mut self.left);
        folders.extend(self.sessions.values().cloned());
        self.asked = false;
        self.began = Some(now);
        let (tx, rx) = mpsc::channel();
        self.running = Some(rx);
        std::thread::spawn(move || {
            let folders: Vec<PathBuf> = folders.into_iter().collect();
            let _ = tx.send(syncer.sync(&folders));
        });
    }

    /// What runtime.log says of a pass that ended: when it failed for another
    /// reason than the one before, and when one synced again.
    fn poll(&mut self) -> Option<String> {
        let ended = match self.running.as_ref()?.try_recv() {
            Err(mpsc::TryRecvError::Empty) => return None,
            Err(mpsc::TryRecvError::Disconnected) => Err("the sync ended early".into()),
            Ok(ended) => ended,
        };
        self.running = None;
        let failed = ended.err().map(|why| shown(&why));
        if failed == self.failed {
            return None;
        }
        self.failed = failed;
        Some(match &self.failed {
            Some(why) => format!("not all of it synced, tried again by itself: {why}"),
            None => "synced again".into(),
        })
    }
}

impl HostBridge {
    /// Memory's pass (the module docs).
    pub(in crate::runtime::host_bridge) fn memory_pass(&mut self, cx: &Cx) {
        if let Some(line) = self.memory.poll() {
            eprintln!("atem runtime: memory: {line}");
        }
        let ready = self.keys_serving() && self.locks.holder.unlocked();
        let open = cx.sessions.iter().filter(|(_, session)| session.is_live());
        let open = open.map(|(id, session)| (id.clone(), session.cwd.clone()));
        let now = Instant::now();
        if self.memory.due(self.r9_link, open.collect(), ready, now) {
            self.memory.start(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Ends each pass with the next answer, and none while it has none.
    #[derive(Default)]
    struct Scripted {
        answers: Mutex<VecDeque<Result<(), String>>>,
        ran: Mutex<Vec<Vec<PathBuf>>>,
    }

    impl Syncer for Scripted {
        fn sync(&self, folders: &[PathBuf]) -> Result<(), String> {
            self.ran.lock().unwrap().push(folders.to_vec());
            loop {
                if let Some(answer) = self.answers.lock().unwrap().pop_front() {
                    return answer;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    struct Rig {
        syncer: Arc<Scripted>,
        pass: MemoryPass,
        now: Instant,
    }

    impl Rig {
        fn new() -> Rig {
            let syncer = Arc::new(Scripted::default());
            Rig {
                pass: MemoryPass::new(Some(syncer.clone())),
                syncer,
                now: Instant::now(),
            }
        }

        /// Whether a pass is due, on a host that may sync.
        fn due(&mut self, link: Option<u64>, sessions: &[&str]) -> bool {
            self.looks(link, sessions, true)
        }

        fn looks(&mut self, link: Option<u64>, sessions: &[&str], ready: bool) -> bool {
            let sessions = sessions
                .iter()
                .map(|id| (SessionId::parse(id).unwrap(), folder(id)));
            self.pass.due(link, sessions.collect(), ready, self.now)
        }

        fn start(&mut self) {
            self.pass.start(self.now);
        }

        /// The pass that runs ends with `answer`: what the log says.
        fn ends(&mut self, answer: Result<(), &str>) -> Option<String> {
            let answer = answer.map_err(str::to_string);
            self.syncer.answers.lock().unwrap().push_back(answer);
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let line = self.pass.poll();
                if self.pass.running.is_none() {
                    return line;
                }
                assert!(Instant::now() < deadline, "the pass never ended");
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        fn runs(&mut self, answer: Result<(), &str>) -> Option<String> {
            self.start();
            self.ends(answer)
        }
    }

    /// The folder a session is in.
    fn folder(id: &str) -> PathBuf {
        Path::new("/work").join(id)
    }

    const ONE: &str = "ses-aaaaaaaa2222";
    const TWO: &str = "ses-bbbbbbbb3333";

    #[test]
    fn a_pass_is_due_for_the_link_for_a_session_and_after_a_while() {
        let mut rig = Rig::new();
        assert!(!rig.due(None, &[]));
        assert!(rig.due(Some(1), &[]), "the link came up");
        rig.runs(Ok(()));
        assert!(!rig.due(Some(1), &[]));
        // Astation authenticates the same link again.
        assert!(!rig.due(None, &[]) && !rig.due(Some(1), &[]));
        assert!(rig.due(Some(2), &[]), "a new link");
        rig.runs(Ok(()));

        assert!(rig.due(Some(2), &[ONE]), "a session began");
        rig.runs(Ok(()));
        assert!(!rig.due(Some(2), &[ONE]));
        assert!(rig.due(Some(2), &[]), "it ended");
        rig.runs(Ok(()));
        assert!(!rig.due(Some(2), &[]));

        rig.now += EVERY - Duration::from_secs(1);
        assert!(!rig.due(Some(2), &[]));
        rig.now += Duration::from_secs(1);
        assert!(rig.due(Some(2), &[]), "a while after the last began");
    }

    /// What asked for a pass is kept until the host may sync.
    #[test]
    fn nothing_is_due_without_a_link_or_while_the_host_may_not_sync() {
        let mut rig = Rig::new();
        assert!(!rig.looks(Some(1), &[], false), "locked, or not paired");
        assert!(rig.due(Some(1), &[]));
        rig.runs(Ok(()));
        rig.now += EVERY;
        assert!(!rig.due(None, &[ONE]), "the link is down");
        assert!(!rig.looks(Some(1), &[ONE], false));
        assert!(rig.due(Some(1), &[ONE]));
    }

    #[test]
    fn one_pass_at_a_time_and_a_cause_meanwhile_makes_the_next_due() {
        let mut rig = Rig::new();
        assert!(rig.due(Some(1), &[ONE]));
        rig.start();
        assert!(!rig.due(Some(1), &[ONE, TWO]), "one runs");
        rig.now += EVERY;
        assert!(!rig.due(Some(1), &[ONE, TWO]), "it still runs");
        rig.ends(Ok(()));
        assert!(rig.due(Some(1), &[ONE, TWO]), "for the second session");
        rig.runs(Ok(()));
        assert!(!rig.due(Some(1), &[ONE, TWO]));
        assert_eq!(rig.syncer.ran.lock().unwrap().len(), 2);
    }

    /// A note saved until a session's end is in the next pass, and in no
    /// other.
    #[test]
    fn a_pass_syncs_the_folders_of_the_open_and_of_the_ended_sessions() {
        let mut rig = Rig::new();
        assert!(rig.due(Some(1), &[ONE, TWO]));
        rig.start();
        assert!(!rig.due(Some(1), &[TWO]), "one ended while a pass runs");
        rig.ends(Ok(()));
        assert!(!rig.looks(Some(1), &[TWO], false));
        for _ in 0..2 {
            rig.now += EVERY;
            assert!(rig.due(Some(1), &[TWO]));
            rig.runs(Ok(()));
        }
        let both = vec![folder(ONE), folder(TWO)];
        assert_eq!(
            *rig.syncer.ran.lock().unwrap(),
            [both.clone(), both, vec![folder(TWO)]]
        );
    }

    #[test]
    fn the_log_says_a_new_reason_once_and_when_it_syncs_again() {
        let mut rig = Rig::new();
        assert_eq!(rig.runs(Ok(())), None);
        let line = "not all of it synced, tried again by itself: down";
        assert_eq!(rig.runs(Err("down")).as_deref(), Some(line));
        assert_eq!(rig.runs(Err("down")), None);
        let line = "not all of it synced, tried again by itself: locked";
        assert_eq!(rig.runs(Err("locked")).as_deref(), Some(line));
        assert_eq!(rig.runs(Ok(())).as_deref(), Some("synced again"));
        assert_eq!(rig.runs(Ok(())), None);
    }
}
