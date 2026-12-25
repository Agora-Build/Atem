//! The repos documents on the host (designs/projects.md §3): fetched once,
//! kept by digest, opened by the cred agent, accepted by the core's rule;
//! what a missing one says and when it is tried again. The Station and the
//! cred agent are stand-ins; `get` runs against a fake HTTP server.
use super::*;
use crate::creds::fake_http::{Answer, FakeHttp};
use crate::memory::cred_agent::{CredAgentApi, Reply, Request};
use crate::session_protocol::membership::r9log::{TestLog, project_id, secret};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::os::unix::fs::PermissionsExt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const KID: &str = "0123abcd";
const KEY: [u8; 32] = [7; 32];
const HOST: &str = "host";
const ATEM: &str = "github.com/agora-build/atem";

/// A Station's copies by digest, and how often it was asked.
#[derive(Default)]
struct Copies {
    copies: Mutex<BTreeMap<String, String>>,
    asked: AtomicUsize,
}

impl DocumentSource for Copies {
    fn sealed(&self, digest: &Hash32) -> Result<String, String> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let copies = self.copies.lock().unwrap();
        copies
            .get(&digest.to_hex())
            .cloned()
            .ok_or_else(|| "the Station has no copy".into())
    }
}

/// A cred agent holding `KEY` under `KID`, locked or not.
#[derive(Clone, Default)]
struct Agent(Arc<AtomicBool>);

impl CredAgentApi for Agent {
    fn call(&self, request: Request) -> anyhow::Result<Reply> {
        let Request::ProjectRepos { project_id, text } = request else {
            panic!("only repos documents are asked of the agent");
        };
        if !self.0.load(Ordering::SeqCst) {
            return Err(Coded::locked());
        }
        let key_of = |kid: &str| (kid == KID).then_some(&KEY);
        let document = atem_client::project_repos::open(key_of, &project_id, &text)
            .map_err(|refusal| Coded::error(refusal.code(), refusal.to_string()))?;
        Ok(Reply::ProjectRepos {
            document: STANDARD.encode(&*document),
        })
    }
}

impl AgentSource for Agent {
    fn agent(&self) -> Option<Box<dyn CredAgentApi>> {
        Some(Box::new(self.clone()))
    }

    fn pid(&self) -> Option<u32> {
        None
    }
}

struct Rig {
    dir: tempfile::TempDir,
    station: Arc<Copies>,
    agent: Agent,
    documents: ProjectDocuments,
    log: TestLog,
    now: Instant,
}

impl Rig {
    fn new() -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let (station, agent) = (Arc::new(Copies::default()), Agent::default());
        agent.0.store(true, Ordering::SeqCst);
        let mut log = TestLog::genesis("acct", &secret("documents astation"));
        log.add_host(HOST, 1, &secret("documents host"));
        Rig {
            documents: ProjectDocuments::new(dir.path(), station.clone(), Arc::new(agent.clone())),
            dir,
            station,
            agent,
            log,
            now: Instant::now(),
        }
    }

    /// A project at `address` on this host with `repos`, its sealed copy at
    /// the Station when `served`.
    fn project(&mut self, address: &str, repos: &[&str], served: bool) -> ReposDocument {
        let document = ReposDocument::build(&project_id(address), repos).unwrap();
        if served {
            self.serve(&document);
        }
        self.log
            .set_project_repos(address, &[HOST], false, Some(document.repos_hash()));
        document
    }

    fn serve(&self, document: &ReposDocument) {
        self.station.copies.lock().unwrap().insert(
            document.repos_hash().to_hex(),
            document.seal(KID, &KEY).unwrap(),
        );
    }

    /// One pass, and those after it until its fetch, if any, came back.
    fn pass(&mut self) {
        let unlocked = self.agent.0.load(Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            self.documents
                .pass(Some(&self.log.log), HOST, unlocked, self.now);
            if self.documents.job.is_none() {
                return;
            }
            assert!(Instant::now() < deadline, "the fetch didn't end");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn status(&self) -> String {
        self.documents.status(&self.log.log, HOST)
    }

    fn asked(&self) -> usize {
        self.station.asked.load(Ordering::SeqCst)
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.dir.path().join(DIR))
            .into_iter()
            .flatten()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

/// A document is fetched once and kept by its digest, private; a new
/// runtime reads the kept file, checked against its name, and asks no
/// Station; a file that isn't what its name says is fetched again.
#[test]
fn a_document_is_fetched_once_and_kept_by_its_digest() {
    let mut rig = Rig::new();
    assert_eq!(rig.status(), "none");
    let web = rig.project("web", &[ATEM, "github.com/agora-build/site"], true);
    rig.log.set_project("app", &[HOST], false);
    rig.pass();
    assert_eq!(rig.asked(), 1);
    assert_eq!(rig.files(), [web.repos_hash().to_hex()]);
    let path = rig.dir.path().join(DIR).join(web.repos_hash().to_hex());
    assert_eq!(std::fs::read(&path).unwrap(), web.bytes());
    let mode = path.metadata().unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let mut lines: Vec<String> = rig.status().split(", ").map(str::to_string).collect();
    lines.sort();
    assert_eq!(lines, ["app (no repos)", "web (2 repos)"]);

    // Every later pass, and a new runtime, reads nothing from the Station.
    rig.now += RETRY * 2;
    rig.pass();
    let again = |rig: &mut Rig| {
        rig.documents = ProjectDocuments::new(
            rig.dir.path(),
            rig.station.clone(),
            Arc::new(rig.agent.clone()),
        );
        rig.pass();
    };
    again(&mut rig);
    assert_eq!(rig.asked(), 1);
    assert!(rig.status().contains("web (2 repos)"));

    // Another document's bytes under that name: not taken.
    let other = ReposDocument::build(&project_id("web"), &[ATEM]).unwrap();
    std::fs::write(&path, other.bytes()).unwrap();
    again(&mut rig);
    assert_eq!(rig.asked(), 2);
    assert!(rig.status().contains("web (2 repos)"));
    assert_eq!(std::fs::read(&path).unwrap(), web.bytes());
}

/// A missing document is tried again when the head moves, at an unlock and
/// every 10 minutes, and at no other pass.
#[test]
fn a_missing_document_is_tried_again() {
    let mut rig = Rig::new();
    let web = rig.project("web", &[ATEM], false);
    rig.pass();
    let missing = "web (no repos: not fetched: the Station has no copy)";
    assert_eq!((rig.asked(), rig.status()), (1, missing.into()));
    rig.now += RETRY - Duration::from_secs(1);
    rig.pass();
    assert_eq!(rig.asked(), 1, "not due");
    rig.now += Duration::from_secs(1);
    rig.pass();
    assert_eq!(rig.asked(), 2, "10 minutes");
    rig.log.add_native("dev-phone", &["view"]);
    rig.pass();
    assert_eq!(rig.asked(), 3, "the head moved");

    // Served, but the agent is locked: nothing is held until it is unlocked.
    rig.serve(&web);
    rig.agent.0.store(false, Ordering::SeqCst);
    rig.now += RETRY;
    rig.pass();
    assert_eq!(rig.status(), "web (no repos: locked)");
    rig.pass();
    assert_eq!(rig.asked(), 4);
    rig.agent.0.store(true, Ordering::SeqCst);
    rig.pass();
    assert_eq!((rig.asked(), rig.status()), (5, "web (1 repo)".into()));
}

/// A copy that doesn't open, and a document that isn't the one the entry
/// names, are refused by the core's code and not kept.
#[test]
fn a_refused_document_is_not_kept() {
    let mut rig = Rig::new();
    let web = rig.project("web", &[ATEM], false);
    let other = ReposDocument::build(&project_id("web"), &["github.com/a/b"]).unwrap();
    for (sealed, code) in [
        (web.seal(KID, &[8; 32]).unwrap(), "auth_failed"),
        (web.seal("89abcdef", &KEY).unwrap(), "unavailable_kid"),
        (other.seal(KID, &KEY).unwrap(), "digest_mismatch"),
    ] {
        let name = web.repos_hash().to_hex();
        rig.station.copies.lock().unwrap().insert(name, sealed);
        rig.now += RETRY;
        rig.pass();
        assert_eq!(rig.status(), format!("web (no repos: refused: {code})"));
        assert!(rig.files().is_empty());
        assert_eq!(**rig.documents.held(), ProjectRepos::default());
    }
}

/// A kept file goes once no live project names it: replaced, its project
/// removed. This host leaving a project keeps the file while another host
/// has it, and nothing is held for a list that is gone.
#[test]
fn kept_files_follow_the_projects() {
    let mut rig = Rig::new();
    rig.log.add_host("other", 1, &secret("other host"));
    rig.project("web", &[ATEM], true);
    rig.pass();
    let second = rig.project("web", &["github.com/a/b"], true);
    rig.pass();
    assert_eq!(rig.files(), [second.repos_hash().to_hex()]);
    rig.log
        .set_project_repos("web", &["other"], false, Some(second.repos_hash()));
    rig.pass();
    assert_eq!(rig.status(), "none");
    assert_eq!(rig.files().len(), 1);
    assert_eq!(**rig.documents.held(), ProjectRepos::default());
    rig.project("web", &["github.com/a/b"], true);
    rig.pass();
    assert_eq!(rig.status(), "web (1 repo)");
    assert!(rig.documents.pass(None, HOST, true, rig.now));
    assert_eq!(**rig.documents.held(), ProjectRepos::default());
    rig.log.remove_project("web");
    rig.pass();
    assert!(rig.files().is_empty());
}

/// The Station's call: its path, the vault's authentication, no redirect
/// followed, 128 KiB read at most.
#[tokio::test]
async fn a_sealed_copy_is_read_as_a_vault_call() {
    let digest = Hash32([0xab; 32]);
    let ask = async |answer: Answer| {
        let server = FakeHttp::start(move |_| Some(answer.clone()));
        let got = get(&format!("{}/", server.base), "id 1", "s-1", &digest).await;
        (got, server.asked())
    };
    let (got, asked) = ask(Answer::new(200, "e1.text")).await;
    assert_eq!(got, Ok("e1.text".into()));
    let [asked] = &asked[..] else { panic!() };
    assert_eq!(asked.method, "GET");
    assert_eq!(
        asked.path,
        format!("/api/project-repos/{}", "ab".repeat(32))
    );
    assert_eq!(asked.query, "id=id%201");
    assert_eq!(asked.header("authorization"), Some("session s-1"));
    let (got, _) = ask(Answer::new(404, "")).await;
    assert_eq!(got, Err("the Station has no copy".into()));
    let (got, _) = ask(Answer::new(302, "").header("Location", "/elsewhere")).await;
    assert_eq!(got, Err("the Station answered 302".into()));
    let full = "x".repeat(MAX_SEALED_BYTES);
    let (got, _) = ask(Answer::new(200, full.clone())).await;
    assert_eq!(got, Ok(full.clone()));
    let (got, _) = ask(Answer::new(200, full + "x")).await;
    assert_eq!(got, Err("the Station's copy is over 128 KiB".into()));
}
