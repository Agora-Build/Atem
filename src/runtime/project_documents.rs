//! The repos documents of this host's projects (designs/projects.md §3, the
//! host's side): which repos each project has here.
//!
//! - An accepted document's plaintext is kept in `<config>/runtime/project-repos/`,
//!   a private file named by its digest (the entry's `repos_hash`). The
//!   digest fixes the plaintext, so a kept file is checked against its name
//!   when it is read and never fetched again; a file no live project names
//!   any more is removed.
//! - A missing one is read from the host's Station by its digest
//!   ([`StationDocuments`], authenticated as the vault calls are), opened by
//!   the running cred agent (`K` never leaves it) and accepted by the shared
//!   core's rule, on a thread of its own, one at a time.
//! - When that fails the project has no repos here ([`Missing`] says why,
//!   in runtime.log at most once an hour per project and reason, and in
//!   `atem status`), and it is tried again when the committed head moves,
//!   when the cred agent holds an account key it didn't (unlocked, or the
//!   key arrived), and every [`RETRY`].
use super::custody::jobs::AgentSource;
use crate::memory::cred_keys::{CRED_LOCKED, Coded};
use atem_client::encoding::Hash32;
use atem_client::membership::Membership;
use atem_client::project_repos::{MAX_SEALED_BYTES, ReposDocument, accept};
use atem_client::session_project::ProjectRepos;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

/// The kept documents' directory, under the runtime's state directory.
pub const DIR: &str = "project-repos";
/// How often a missing document is tried again.
pub const RETRY: Duration = Duration::from_secs(600);
/// How long a project's reason isn't logged again.
const LOG_EVERY: Duration = Duration::from_secs(3600);

/// Why a project with a `repos_hash` has no repos on this host.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Missing {
    /// The Station didn't give it, or it couldn't be opened for a reason of
    /// this host's own: why.
    NotFetched(String),
    /// The cred agent is locked, or none runs.
    Locked,
    /// The copy doesn't open, or the opened document isn't accepted: the
    /// shared core's code.
    Refused(String),
}

impl fmt::Display for Missing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Missing::NotFetched(why) => write!(f, "not fetched: {why}"),
            Missing::Locked => f.write_str("locked"),
            Missing::Refused(code) => write!(f, "refused: {code}"),
        }
    }
}

/// Where a sealed document is read by its digest: the `e1.` text, or why
/// not. Blocking.
pub trait DocumentSource: Send + Sync {
    fn sealed(&self, digest: &Hash32) -> Result<String, String>;
}

/// The host's Station: `GET /api/project-repos/<repos_hash>`.
#[cfg_attr(test, allow(dead_code))]
pub struct StationDocuments;

impl DocumentSource for StationDocuments {
    fn sealed(&self, digest: &Hash32) -> Result<String, String> {
        let src = crate::profile::Sources::current().map_err(|e| format!("{e:#}"))?;
        let paired = crate::auth::pairing_session_in(&src)
            .map_err(|_| "no usable Astation session".to_string())?;
        let id = crate::memory::crypto::require_verified(&src.paths.cred, &paired.astation_id)
            .map_err(|e| format!("{e:#}"))?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?
            .block_on(get(&paired.relay_base, &id, &paired.session_id, digest))
    }
}

/// No Station (unit tests that give none).
#[cfg(test)]
pub struct NoStation;

#[cfg(test)]
impl DocumentSource for NoStation {
    fn sealed(&self, _: &Hash32) -> Result<String, String> {
        Err("no Station".into())
    }
}

/// The sealed copy named `digest` from the Station at `base`, as
/// `client_id` on Astation session `session_id` (a vault call's
/// authentication). No redirect is followed; a body over 128 KiB is refused
/// while it is read.
async fn get(
    base: &str,
    client_id: &str,
    session_id: &str,
    digest: &Hash32,
) -> Result<String, String> {
    let unreachable = |_| "the Station can't be reached".to_string();
    let mut response = crate::creds::station::wire::http_client()
        .map_err(|e| e.to_string())?
        .get(format!(
            "{}/api/project-repos/{}?id={}",
            base.trim_end_matches('/'),
            digest.to_hex(),
            urlencoding::encode(client_id)
        ))
        .header("Authorization", format!("session {session_id}"))
        .send()
        .await
        .map_err(unreachable)?;
    match response.status().as_u16() {
        200 => {}
        404 => return Err("the Station has no copy".into()),
        status => return Err(format!("the Station answered {status}")),
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(unreachable)? {
        if body.len() + chunk.len() > MAX_SEALED_BYTES {
            return Err("the Station's copy is over 128 KiB".into());
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_| "the Station's copy isn't text".into())
}

/// A document a live project of this host names.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Wanted {
    project_id: String,
    address: String,
    digest: Hash32,
}

/// The documents host `host_id`'s live projects in `list` name.
fn wanted(list: &Membership, host_id: &str) -> Vec<Wanted> {
    list.host_projects(host_id)
        .into_iter()
        .filter_map(|project| {
            Some(Wanted {
                project_id: project.id.clone(),
                address: project.address.clone(),
                digest: project.repos_hash?,
            })
        })
        .collect()
}

/// Those of `wanted` kept in `dir`, each checked against its name.
fn kept(dir: &Path, wanted: &[Wanted]) -> ProjectRepos {
    wanted
        .iter()
        .filter_map(|w| {
            let bytes = super::worker::read_private(&dir.join(w.digest.to_hex())).ok()?;
            accept(&bytes, &w.digest, &w.project_id).ok()
        })
        .collect()
}

/// The documents of host `host_id`'s projects in `list` that are kept under
/// the runtime's state directory `state`, for a command outside the runtime.
pub fn kept_documents(state: &Path, list: &Membership, host_id: &str) -> ProjectRepos {
    kept(&state.join(DIR), &wanted(list, host_id))
}

type Fetched = Vec<(Wanted, Result<ReposDocument, Missing>)>;

/// The documents this host holds, and those it lacks (the module docs).
pub struct ProjectDocuments {
    dir: PathBuf,
    station: Arc<dyn DocumentSource>,
    agent: Arc<dyn AgentSource>,
    held: Arc<ProjectRepos>,
    /// Why each project (by id) whose document isn't held lacks it; none
    /// for one not tried yet.
    missing: BTreeMap<String, Missing>,
    /// The committed head the documents were last looked at for.
    head: Option<Hash32>,
    /// The account keys' kids the cred agent held at the last pass.
    kids: Vec<String>,
    /// When the missing ones are tried next.
    due: Instant,
    job: Option<mpsc::Receiver<Fetched>>,
    logged: HashMap<(String, Missing), Instant>,
}

impl ProjectDocuments {
    /// The documents under the runtime's state directory `state`.
    pub fn new(
        state: &Path,
        station: Arc<dyn DocumentSource>,
        agent: Arc<dyn AgentSource>,
    ) -> ProjectDocuments {
        ProjectDocuments {
            dir: state.join(DIR),
            station,
            agent,
            held: Default::default(),
            missing: BTreeMap::new(),
            head: None,
            kids: Vec::new(),
            due: Instant::now(),
            job: None,
            logged: HashMap::new(),
        }
    }

    /// The accepted documents.
    pub fn held(&self) -> &Arc<ProjectRepos> {
        &self.held
    }

    /// One pass on the committed `list` of host `host_id` (none: nothing is
    /// held), the cred agent holding the account keys `kids` as the runtime
    /// last read it: a moved head's documents taken from the kept files,
    /// what a fetch brought accepted, and, when it `may_fetch`, a fetch of
    /// the missing ones started when due.
    /// True when the documents held changed.
    pub fn pass(
        &mut self,
        list: Option<&Membership>,
        host_id: &str,
        kids: &[String],
        may_fetch: bool,
        now: Instant,
    ) -> bool {
        let before = self.held.clone();
        let Some(list) = list else {
            self.held = Default::default();
            self.missing.clear();
            self.head = None;
            return before != self.held;
        };
        let wanted = wanted(list, host_id);
        let moved = self.head != Some(list.head().hash);
        if moved {
            self.head = Some(list.head().hash);
            self.missing.clear();
            self.held = Arc::new(kept(&self.dir, &wanted));
            self.tidy(list);
        }
        if let Some(job) = &self.job {
            match job.try_recv() {
                Ok(fetched) => {
                    self.job = None;
                    for (what, result) in fetched {
                        // One no entry names any more is dropped.
                        if wanted.contains(&what) {
                            self.fetched(what, result, now);
                        }
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => self.job = None,
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if moved || kids.iter().any(|kid| !self.kids.contains(kid)) {
            self.due = now;
        }
        self.kids = kids.to_vec();
        let lacking: Vec<Wanted> = wanted
            .into_iter()
            .filter(|w| {
                list.project(&w.project_id)
                    .is_some_and(|project| self.held.of(project).is_none())
            })
            .collect();
        if may_fetch && !lacking.is_empty() && self.job.is_none() && now >= self.due {
            self.due = now + RETRY;
            self.start(lacking);
        }
        before != self.held
    }

    /// `atem status`'s `Projects:` line: each project of `list` this host is
    /// in by its address, with its repo count, or `no repos` and why.
    pub fn status(&self, list: &Membership, host_id: &str) -> String {
        let projects: Vec<String> = list
            .host_projects(host_id)
            .into_iter()
            .map(|project| {
                let repos = match (self.held.of(project), project.repos_hash) {
                    (Some(document), _) => match document.repos().len() {
                        1 => "1 repo".to_string(),
                        n => format!("{n} repos"),
                    },
                    (None, None) => "no repos".to_string(),
                    (None, Some(_)) => match self.missing.get(&project.id) {
                        Some(why) => format!("no repos: {why}"),
                        None => "no repos: not fetched: being read".to_string(),
                    },
                };
                format!("{} ({repos})", project.address)
            })
            .collect();
        match projects.is_empty() {
            true => "none".to_string(),
            false => projects.join(", "),
        }
    }

    fn file(&self, digest: &Hash32) -> PathBuf {
        self.dir.join(digest.to_hex())
    }

    /// Removes the kept files no live project of `list` names.
    fn tidy(&self, list: &Membership) {
        let named: Vec<String> = list
            .projects()
            .filter_map(|project| project.repos_hash.map(|digest| digest.to_hex()))
            .collect();
        for entry in std::fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            if !named.iter().any(|name| entry.file_name() == name.as_str()) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    /// What reading `wanted` gave: held and kept, or missing.
    fn fetched(&mut self, wanted: Wanted, result: Result<ReposDocument, Missing>, now: Instant) {
        match result {
            Ok(document) => {
                let kept = super::worker::private_dir(&self.dir).and_then(|()| {
                    super::worker::write_atomic(&self.file(&wanted.digest), document.bytes())
                });
                if let Err(error) = kept {
                    eprintln!(
                        "atem runtime: project {}: its repos document can't be kept ({error})",
                        wanted.address
                    );
                }
                self.missing.remove(&wanted.project_id);
                Arc::make_mut(&mut self.held).insert(document);
            }
            Err(why) => {
                self.logged
                    .retain(|_, at| now.duration_since(*at) < LOG_EVERY);
                let line = (wanted.project_id.clone(), why.clone());
                if let std::collections::hash_map::Entry::Vacant(first) = self.logged.entry(line) {
                    first.insert(now);
                    eprintln!(
                        "atem runtime: project {} has no repos on this host ({why}); tried again when the device list moves, when the cred agent gets a key and every 10 minutes",
                        wanted.address
                    );
                }
                self.missing.insert(wanted.project_id, why);
            }
        }
    }

    /// Reads `lacking` off the pass.
    fn start(&mut self, lacking: Vec<Wanted>) {
        let (tx, rx) = mpsc::channel();
        let (station, agent) = (self.station.clone(), self.agent.clone());
        #[cfg(test)]
        let carried = crate::test_profile::carry();
        std::thread::spawn(move || {
            #[cfg(test)]
            let _scope = carried.enter();
            let fetched = lacking
                .into_iter()
                .map(|wanted| {
                    let document = fetch(station.as_ref(), agent.as_ref(), &wanted);
                    (wanted, document)
                })
                .collect();
            let _ = tx.send(fetched);
        });
        self.job = Some(rx);
    }
}

/// `wanted`'s document: fetched, opened, accepted.
fn fetch(
    station: &dyn DocumentSource,
    agent: &dyn AgentSource,
    wanted: &Wanted,
) -> Result<ReposDocument, Missing> {
    let sealed = station
        .sealed(&wanted.digest)
        .map_err(Missing::NotFetched)?;
    let agent = agent.agent().ok_or(Missing::Locked)?;
    let opened = agent
        .project_repos(&wanted.project_id, &sealed)
        .map_err(|error| match error.downcast_ref::<Coded>() {
            Some(coded) if coded.code == CRED_LOCKED => Missing::Locked,
            Some(coded) => Missing::Refused(coded.code.clone()),
            None => Missing::NotFetched(format!("the cred agent failed: {error:#}")),
        })?;
    accept(&opened, &wanted.digest, &wanted.project_id)
        .map_err(|refusal| Missing::Refused(refusal.code().to_string()))
}

#[cfg(test)]
#[path = "project_documents_tests.rs"]
pub(in crate::runtime) mod tests;
