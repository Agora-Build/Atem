//! Service `projects` scopes (atem-session-v1.md §R9.6): a session is in a
//! scope's `projects` when the keyed hash of its launch project key, under
//! the kid the scope entry names (`h1.<kid>.<hash>`), is listed.
//!
//! The launch project key is recorded with the session at launch
//! (`WorkerSpec::project_key`). Its hashes are made by the cred agent
//! (`K` never leaves it), in batched `Crypt` requests, on a background
//! thread, and cached: the runtime's pass never waits for the agent. Until
//! a hash is known (the agent is locked or absent, the account isn't
//! encrypting, the kid isn't held) the comparison is pending and the
//! session out of scope (fail closed). A known hash stays known while
//! its generation is retained: a lock or an absent agent never drops it
//! (the spec's "until the first unlock"), but every [`REVALIDATE`] each
//! cached kid is hashed again, and when the agent answers that it no
//! longer retains that `K` generation (`account_keys::NOT_RETAINED`) or
//! that encryption is off for the account (`account_keys::ENCRYPTION_OFF`:
//! no hash will be made again, so fail closed as a fresh runtime would),
//! every hash under it is dropped at once (the sessions leave the scopes that name
//! it; asked again like a kid never held). A kid no scope names any more
//! is forgotten too, so it is learned (and its retention checked) afresh.
use crate::memory::account_keys::CryptOp;
use crate::session_protocol::r9::ProjectScope;
use anyhow::{Result, anyhow};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// While a hash is missing, the agent is asked again this often (an
/// unlock, a newly granted `K`).
pub const RETRY: Duration = Duration::from_secs(5);
/// How often a cached kid is checked to still be retained by the agent.
pub const REVALIDATE: Duration = Duration::from_secs(10);
use crate::memory::account_keys::{ENCRYPTION_OFF, NOT_RETAINED};
/// Hashes per `Crypt` request.
const BATCH: usize = 64;

/// Makes `h1.<kid>.<hash>` of each (project key, kid), in order.
pub trait ProjectHasher: Send + Sync {
    fn hash(&self, items: &[(String, String)]) -> Result<Vec<String>>;
}

/// The running cred agent of this profile (never started for this), for
/// the paired Astation's account.
pub struct AgentHasher {
    pub src: crate::profile::Sources,
}

impl ProjectHasher for AgentHasher {
    fn hash(&self, items: &[(String, String)]) -> Result<Vec<String>> {
        let state = crate::pairing::load(&self.src)?;
        let astation = state
            .binding
            .as_ref()
            .ok_or_else(|| anyhow!("not paired"))?
            .astation_id
            .clone();
        let agent = crate::memory::cred_agent::running_agent()
            .ok_or_else(|| anyhow!("the cred agent isn't running (locked)"))?;
        hash_with(agent.as_ref(), &astation, items)
    }
}

/// The kids the device list's services name in their `projects` scopes,
/// of the services that can be admitted now (in the list, not expired):
/// their hashes are made before a service even connects, so its first
/// `list` already sees its sessions (with the agent unlocked).
pub fn project_kids_of(m: &atem_client::membership::Membership, now_wall: u64) -> BTreeSet<String> {
    use atem_client::membership::entry::MemberKind;
    m.members()
        .into_iter()
        .filter_map(|id| match &m.member(id)?.member.kind {
            MemberKind::Service { scope, expires_at } if *expires_at > now_wall => {
                scope.projects.clone()
            }
            _ => None,
        })
        .flatten()
        .filter_map(|e| kid_of(&e).map(str::to_string))
        .collect()
}

/// `items` hashed by `agent` for the account of `astation_id`, in batched
/// `Crypt` requests (`K` stays in the agent).
pub fn hash_with(
    agent: &dyn crate::memory::cred_agent::CredAgentApi,
    astation_id: &str,
    items: &[(String, String)],
) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(items.len());
    for chunk in items.chunks(BATCH) {
        let ops = chunk
            .iter()
            .map(|(key, kid)| CryptOp::keyed_hash_under(key.as_bytes(), kid))
            .collect();
        for (result, (_, kid)) in agent.crypt(astation_id, ops)?.into_iter().zip(chunk) {
            let hash = result.into_text()?;
            // An agent that ignored the kid (an older build) hashed under
            // its current key: never cached as this kid's answer.
            if !hash.starts_with(&format!("h1.{kid}.")) {
                anyhow::bail!(
                    "the cred agent hashed under another key than {kid} (an older cred agent may be running: atem cred lock, then atem cred unlock)"
                );
            }
            out.push(hash);
        }
    }
    Ok(out)
}

/// Debug builds, the r9 fixtures against the real runtime
/// (`ATEM_TEST_PROJECT_HASHES`): each (project key, kid)'s hash read from a
/// table file (`{"<project key>": {"<kid>": "h1.<kid>.<hash>"}}`) instead
/// of the cred agent; a pair the table lacks fails like an agent that
/// doesn't hold the kid.
#[cfg(debug_assertions)]
pub struct TableHasher {
    pub file: std::path::PathBuf,
}

#[cfg(debug_assertions)]
impl ProjectHasher for TableHasher {
    fn hash(&self, items: &[(String, String)]) -> Result<Vec<String>> {
        let table: serde_json::Value = serde_json::from_slice(&std::fs::read(&self.file)?)?;
        items
            .iter()
            .map(|(key, kid)| {
                table[key][kid]
                    .as_str()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow!("{NOT_RETAINED} {kid} (test table)"))
            })
            .collect()
    }
}

/// A hasher over a given cred agent (tests: an injected or fake agent on
/// the same `Crypt` requests as [`AgentHasher`]).
#[cfg(test)]
pub struct CredAgentHasher {
    pub agent: Arc<dyn crate::memory::cred_agent::CredAgentApi>,
    pub astation_id: String,
}

#[cfg(test)]
impl ProjectHasher for CredAgentHasher {
    fn hash(&self, items: &[(String, String)]) -> Result<Vec<String>> {
        hash_with(self.agent.as_ref(), &self.astation_id, items)
    }
}

/// Tests: a cred agent that answers `Crypt` keyed hashes from a table
/// ((project key, kid) → `h1.` value) while "unlocked", and refuses as a
/// locked agent does otherwise; it counts the requests.
#[cfg(test)]
pub struct TableAgent {
    pub table: std::sync::Mutex<HashMap<Pair, String>>,
    pub unlocked: std::sync::Mutex<bool>,
    pub requests: std::sync::Mutex<usize>,
    /// When set, every `Crypt` is refused with this text (an account
    /// switched off, a grant gap).
    pub refusal: std::sync::Mutex<Option<String>>,
}

#[cfg(test)]
impl TableAgent {
    pub fn new(unlocked: bool) -> Arc<Self> {
        Arc::new(TableAgent {
            table: Default::default(),
            unlocked: std::sync::Mutex::new(unlocked),
            requests: Default::default(),
            refusal: Default::default(),
        })
    }
}

#[cfg(test)]
impl crate::memory::cred_agent::CredAgentApi for TableAgent {
    fn call(
        &self,
        request: crate::memory::cred_agent::Request,
    ) -> Result<crate::memory::cred_agent::Reply> {
        use crate::memory::account_keys::CryptOut;
        use crate::memory::cred_agent::{Reply, Request};
        *self.requests.lock().unwrap() += 1;
        let Request::Crypt { ops, .. } = request else {
            anyhow::bail!("not a crypt request");
        };
        if !*self.unlocked.lock().unwrap() {
            anyhow::bail!("the cred agent is locked; run atem cred unlock");
        }
        if let Some(why) = self.refusal.lock().unwrap().clone() {
            anyhow::bail!(why);
        }
        let table = self.table.lock().unwrap();
        let results = ops
            .into_iter()
            .map(|op| match op {
                CryptOp::KeyedHash { value, kid } => {
                    let key = String::from_utf8(value.to_vec())?;
                    let kid = kid.ok_or_else(|| anyhow!("no kid"))?;
                    table
                        .get(&(key, kid.clone()))
                        .cloned()
                        .map(CryptOut::Hashed)
                        .ok_or_else(|| anyhow!("{NOT_RETAINED} {kid}"))
                }
                _ => Err(anyhow!("unexpected op")),
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Reply::Crypted { results })
    }
}

type Pair = (String, String);
/// A job's kid, whether it re-checks cached hashes, and its outcome.
type Done = (String, bool, Result<Vec<(Pair, String)>, String>);

/// The launch projects of the sessions and their known hashes.
pub struct ProjectScopes {
    hasher: Arc<dyn ProjectHasher>,
    keys: BTreeMap<String, String>,
    /// Sessions recorded with no launch project (their workspace's project
    /// couldn't be read, ruling R10): known, in no `projects` scope.
    keyless: BTreeSet<String>,
    /// Per session, its known hash under each kid (session → kid →
    /// `h1.<kid>.<hash>`): a session's are read in O(kids).
    hashes: HashMap<String, BTreeMap<String, String>>,
    /// The kid of the job that is out (one at a time, one kid per job:
    /// a kid the agent can't hash never holds another back).
    pending: Option<String>,
    /// Per kid, after a failure: not asked again before then.
    retry_at: HashMap<String, Instant>,
    tx: mpsc::Sender<Done>,
    rx: mpsc::Receiver<Done>,
    /// Per kid, the last failure, logged once until it changes.
    failure: HashMap<String, String>,
    /// Per cached kid, when the agent last confirmed it retains it.
    checked: HashMap<String, Instant>,
}

/// The key a delegated task's launch project is hashed under in
/// [`ProjectScopes`] (Task 20 re-review M1, ruling T20c): the project key
/// itself stays host-private, kept with the task's record (`project`), and
/// its hashes outlive the task's session, so a grant re-issued under a kid
/// the task's admission didn't see (a `K` rotation) is still compared.
/// Never a session id (`ses-…`) or a profile's scope key (`profile:…`).
pub fn task_project_key(project: &str) -> String {
    format!(
        "delegated:{}",
        atem_client::session::host_work::digest(project.as_bytes())
    )
}

/// The kid of a `projects` entry (`h1.<kid>.<hash>`).
pub fn kid_of(entry: &str) -> Option<&str> {
    entry
        .strip_prefix("h1.")?
        .split_once('.')
        .map(|(kid, _)| kid)
}

impl ProjectScopes {
    pub fn key_of(&self, sid: &str) -> Option<&str> {
        self.keys.get(sid).map(String::as_str)
    }

    /// A session's launch project as its record says: `Some(Some(key))`;
    /// `Some(None)` for one recorded with none (in no `projects` scope);
    /// `None` while it isn't known (its record not read yet).
    pub fn project_of(&self, sid: &str) -> Option<Option<&str>> {
        match self.key_of(sid) {
            Some(key) => Some(Some(key)),
            None => self.keyless.contains(sid).then_some(None),
        }
    }

    pub fn new(hasher: Arc<dyn ProjectHasher>) -> Self {
        let (tx, rx) = mpsc::channel();
        ProjectScopes {
            hasher,
            keys: BTreeMap::new(),
            keyless: BTreeSet::new(),
            hashes: HashMap::new(),
            pending: None,
            retry_at: HashMap::new(),
            tx,
            rx,
            failure: HashMap::new(),
            checked: HashMap::new(),
        }
    }

    /// A session and its recorded launch project key (none: never in a
    /// `projects` scope, and known so: [`ProjectScopes::project_of`]).
    pub fn session(&mut self, sid: &str, key: Option<String>) {
        match key {
            Some(key) => {
                self.keyless.remove(sid);
                if self.keys.insert(sid.to_string(), key).is_none() {
                    // A new session is hashed at once.
                    self.retry_at.clear();
                }
            }
            None => {
                self.forget(sid);
                self.keyless.insert(sid.to_string());
            }
        }
    }

    pub fn forget(&mut self, sid: &str) {
        self.keys.remove(sid);
        self.keyless.remove(sid);
        self.hashes.remove(sid);
    }

    /// The scope kids in use now (`kids`): results that arrived (the
    /// sessions whose hashes became known: their scope may have changed),
    /// then a job for what is still missing.
    pub fn pass(&mut self, kids: &BTreeSet<String>, now: Instant) -> Vec<String> {
        let mut fresh = BTreeSet::new();
        // A kid no scope names any more: forgotten (learned afresh if
        // named again).
        let unused: Vec<String> = self
            .checked
            .keys()
            .filter(|kid| !kids.contains(*kid))
            .cloned()
            .collect();
        for kid in unused {
            fresh.extend(self.drop_kid(&kid));
        }
        while let Ok((kid, recheck, done)) = self.rx.try_recv() {
            self.pending = None;
            if recheck {
                match done {
                    Ok(results) => {
                        // The same answer: still retained. Another (the
                        // generation's key changed under its kid): relearn.
                        if results.iter().any(|((sid, kid), hash)| {
                            self.hash(sid, kid).is_some_and(|h| h != hash)
                        }) {
                            fresh.extend(self.drop_kid(&kid));
                        } else if self.checked.contains_key(&kid) {
                            self.checked.insert(kid, now);
                        }
                    }
                    Err(why) if why.contains(NOT_RETAINED) || why.contains(ENCRYPTION_OFF) => {
                        eprintln!(
                            "atem runtime: project scopes: the cred agent no longer hashes under {kid} ({why}); its hashes are dropped (sessions leave the services that name it)"
                        );
                        fresh.extend(self.drop_kid(&kid));
                    }
                    // Locked, absent, or the current kid not granted yet
                    // (`MISSING_KEY`): kept (never dropped by a lock or a
                    // grant gap), checked again later.
                    Err(_) => {
                        if self.checked.contains_key(&kid) {
                            self.checked.insert(kid, now);
                        }
                    }
                }
                continue;
            }
            match done {
                Ok(results) => {
                    if self.failure.remove(&kid).is_some() {
                        eprintln!(
                            "atem runtime: project scopes: the cred agent hashes under {kid} again"
                        );
                    }
                    self.retry_at.remove(&kid);
                    if kids.contains(&kid) {
                        self.checked.entry(kid.clone()).or_insert(now);
                        for ((sid, kid), hash) in results {
                            if self.keys.contains_key(&sid) {
                                fresh.insert(sid.clone());
                                self.hashes.entry(sid).or_default().insert(kid, hash);
                            }
                        }
                    }
                }
                Err(why) => {
                    if self.failure.get(&kid) != Some(&why) {
                        eprintln!(
                            "atem runtime: project scopes under {kid} pending (sessions stay out of the services that name it): {why}"
                        );
                        self.failure.insert(kid.clone(), why);
                    }
                    self.retry_at.insert(kid, now + RETRY);
                }
            }
        }
        if self.pending.is_none() {
            let due = kids.iter().find_map(|kid| {
                if self.retry_at.get(kid).is_some_and(|at| now < *at) {
                    return None;
                }
                let missing: Vec<(Pair, String)> = self
                    .keys
                    .iter()
                    .map(|(sid, key)| ((sid.clone(), kid.clone()), key.clone()))
                    .filter(|((sid, kid), _)| self.hash(sid, kid).is_none())
                    .collect();
                (!missing.is_empty()).then(|| (kid.clone(), missing))
            });
            if let Some((kid, missing)) = due {
                self.pending = Some(kid.clone());
                self.spawn(kid, false, missing);
            }
        }
        if self.pending.is_none() {
            // A cached kid due for its retention check: one of its hashes
            // made again.
            let due = self.checked.iter().find_map(|(kid, at)| {
                if now < *at + REVALIDATE {
                    return None;
                }
                let (sid, _) = self
                    .hashes
                    .iter()
                    .find(|(_, by_kid)| by_kid.contains_key(kid))?;
                let key = self.keys.get(sid)?;
                Some((kid.clone(), ((sid.clone(), kid.clone()), key.clone())))
            });
            if let Some((kid, item)) = due {
                self.pending = Some(kid.clone());
                self.spawn(kid, true, vec![item]);
            }
        }
        fresh.into_iter().collect()
    }

    /// Drops every hash under `kid`: the sessions that had one (their
    /// scopes may have changed).
    fn drop_kid(&mut self, kid: &str) -> Vec<String> {
        self.checked.remove(kid);
        let mut sessions = Vec::new();
        self.hashes.retain(|sid, by_kid| {
            if by_kid.remove(kid).is_some() {
                sessions.push(sid.clone());
            }
            !by_kid.is_empty()
        });
        sessions
    }

    /// Session `sid`'s hash under `kid`, if known.
    fn hash(&self, sid: &str, kid: &str) -> Option<&String> {
        self.hashes.get(sid)?.get(kid)
    }

    fn spawn(&self, kid: String, recheck: bool, missing: Vec<(Pair, String)>) {
        let hasher = self.hasher.clone();
        let tx = self.tx.clone();
        #[cfg(test)]
        let carried = crate::test_profile::carry();
        std::thread::spawn(move || {
            #[cfg(test)]
            let _scope = carried.enter();
            let items: Vec<(String, String)> = missing
                .iter()
                .map(|((_, kid), key)| (key.clone(), kid.clone()))
                .collect();
            let done =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hasher.hash(&items)))
                    .map_err(|_| "the hash job failed".to_string())
                    .and_then(|r| r.map_err(|e| e.to_string()))
                    .and_then(|hashes| {
                        if hashes.len() != missing.len() {
                            return Err(
                                "the cred agent answered a different number of hashes".into()
                            );
                        }
                        Ok(missing
                            .into_iter()
                            .map(|(pair, _)| pair)
                            .zip(hashes)
                            .collect())
                    });
            let _ = tx.send((kid, recheck, done));
        });
    }

    /// Whether a comparison under `kid` is pending (session-v1 R9.6): some
    /// session with a launch project has no hash under it yet (the cred
    /// agent locked or absent, the account not encrypting, the kid not
    /// held). A delegated task whose scope it decides waits, `waiting for
    /// unlock`, and is never failed as narrowed (design I.4.3, "Locked
    /// credentials").
    pub fn pending_for(&self, kid: &str) -> bool {
        self.keys.keys().any(|sid| self.hash(sid, kid).is_none())
    }

    /// Session `sid`'s hashes known now (`h1.<kid>.<hash>`, one per kid):
    /// what the session host compares a `projects` scope with when it
    /// decides who a session's changes go to
    /// (`SessionHost::registry_rescope`).
    pub fn hashes_of(&self, sid: &str) -> BTreeSet<String> {
        self.hashes
            .get(sid)
            .map(|by_kid| by_kid.values().cloned().collect())
            .unwrap_or_default()
    }

    /// The hashes known now, by (session, kid): what the delegated start
    /// check compares a scope's `projects` entries with (`StartView`).
    pub fn known_hashes(&self) -> HashMap<(String, String), String> {
        self.hashes
            .iter()
            .flat_map(|(sid, by_kid)| {
                by_kid
                    .iter()
                    .map(|(kid, hash)| ((sid.clone(), kid.clone()), hash.clone()))
            })
            .collect()
    }

    /// The last failure of `kid`, if its hashes are pending (tests).
    #[cfg(test)]
    pub fn failure_of(&self, kid: &str) -> Option<&str> {
        self.failure.get(kid).map(String::as_str)
    }

    /// No job out and nothing missing for `kids` (tests).
    #[cfg(test)]
    pub fn idle(&self, kids: &BTreeSet<String>) -> bool {
        self.pending.is_none()
            && self
                .keys
                .keys()
                .all(|sid| kids.iter().all(|kid| self.hash(sid, kid).is_some()))
    }
}

impl ProjectScope for ProjectScopes {
    fn matches(&self, session_id: &str, entry: &str) -> Option<bool> {
        let kid = kid_of(entry)?;
        self.hash(session_id, kid).map(|hash| hash == entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A hasher answering from a table while "unlocked".
    pub(crate) struct Table {
        pub unlocked: Mutex<bool>,
        pub calls: Mutex<usize>,
    }

    impl ProjectHasher for Table {
        fn hash(&self, items: &[(String, String)]) -> Result<Vec<String>> {
            *self.calls.lock().unwrap() += 1;
            if !*self.unlocked.lock().unwrap() {
                anyhow::bail!("locked");
            }
            Ok(items
                .iter()
                .map(|(key, kid)| format!("h1.{kid}.{}", key.len()))
                .collect())
        }
    }

    fn settle(p: &mut ProjectScopes, kids: &BTreeSet<String>, now: Instant) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let fresh = p.pass(kids, now);
            if !fresh.is_empty() || p.pending.is_none() {
                return fresh;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Review N1: a kid the agent doesn't hold (pruned after a rotation, a
    /// typo) never holds another kid back: the held kid's sessions come
    /// into scope, the unheld one stays out, with its own failure.
    #[test]
    fn an_unheld_kid_never_blocks_a_held_one() {
        let agent = TableAgent::new(true);
        agent
            .table
            .lock()
            .unwrap()
            .insert(("proj".into(), "k1".into()), "h1.k1.aa".into());
        let mut p = ProjectScopes::new(Arc::new(CredAgentHasher {
            agent: agent.clone(),
            astation_id: "astation-1".into(),
        }));
        p.session("ses-a", Some("proj".into()));
        let kids: BTreeSet<String> = ["k0-unheld".to_string(), "k1".to_string()].into();
        let deadline = Instant::now() + Duration::from_secs(5);
        while p.matches("ses-a", "h1.k1.aa").is_none() {
            assert!(Instant::now() < deadline, "the held kid was never hashed");
            p.pass(&kids, Instant::now());
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(p.matches("ses-a", "h1.k1.aa"), Some(true));
        assert_eq!(p.matches("ses-a", "h1.k0-unheld.aa"), None);
        assert!(
            p.failure
                .get("k0-unheld")
                .is_some_and(|why| why.contains(NOT_RETAINED)),
            "{:?}",
            p.failure
        );
    }

    /// §R9.6 "any retained K generation": a cached hash keeps matching
    /// across a lock, but once the agent answers that it no longer retains
    /// the kid (the generation was dropped), every hash under it is
    /// dropped at the next retention check: the session leaves the scope
    /// (fail closed), comes back as pending, and is learned again if the
    /// kid is retained again. A kid no scope names is forgotten.
    #[test]
    fn a_kid_the_agent_no_longer_retains_stops_matching() {
        let agent = TableAgent::new(true);
        let insert = |kid: &str, hash: &str| {
            agent
                .table
                .lock()
                .unwrap()
                .insert(("proj".into(), kid.into()), hash.into());
        };
        insert("k-old", "h1.k-old.aa");
        insert("k-new", "h1.k-new.bb");
        let mut p = ProjectScopes::new(Arc::new(CredAgentHasher {
            agent: agent.clone(),
            astation_id: "astation-1".into(),
        }));
        p.session("ses-a", Some("proj".into()));
        let kids: BTreeSet<String> = ["k-new".to_string(), "k-old".to_string()].into();
        let t0 = Instant::now();
        let run = |p: &mut ProjectScopes, now: Instant, until: &dyn Fn(&ProjectScopes) -> bool| {
            let mut fresh = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(5);
            while !until(p) || p.pending.is_some() {
                assert!(Instant::now() < deadline, "never settled");
                fresh.extend(p.pass(&kids, now));
                std::thread::sleep(Duration::from_millis(5));
            }
            fresh
        };
        run(&mut p, t0, &|p| {
            p.matches("ses-a", "h1.k-old.aa").is_some()
                && p.matches("ses-a", "h1.k-new.bb").is_some()
        });
        assert_eq!(p.matches("ses-a", "h1.k-old.aa"), Some(true));
        assert_eq!(
            p.hashes_of("ses-a"),
            ["h1.k-new.bb", "h1.k-old.aa"].map(String::from).into()
        );
        assert!(p.hashes_of("ses-b").is_empty());

        // Locked: the retention check fails without an answer; kept.
        *agent.unlocked.lock().unwrap() = false;
        let checks = *agent.requests.lock().unwrap();
        run(&mut p, t0 + REVALIDATE, &|_| true);
        let deadline = Instant::now() + Duration::from_secs(5);
        while *agent.requests.lock().unwrap() == checks || p.pending.is_some() {
            assert!(Instant::now() < deadline, "no retention check");
            p.pass(&kids, t0 + REVALIDATE);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            p.matches("ses-a", "h1.k-old.aa"),
            Some(true),
            "a lock drops nothing"
        );

        // Unlocked, the old generation dropped: its hashes go at the next
        // check, the session is reported (its scopes changed).
        *agent.unlocked.lock().unwrap() = true;
        agent
            .table
            .lock()
            .unwrap()
            .remove(&("proj".into(), "k-old".into()));
        let mut fresh = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut now = t0 + REVALIDATE * 2;
        while p.matches("ses-a", "h1.k-old.aa").is_some() {
            assert!(Instant::now() < deadline, "the old kid kept matching");
            fresh.extend(p.pass(&kids, now));
            std::thread::sleep(Duration::from_millis(5));
            now += REVALIDATE;
        }
        assert!(fresh.contains(&"ses-a".to_string()), "{fresh:?}");
        assert_eq!(
            p.matches("ses-a", "h1.k-new.bb"),
            Some(true),
            "the retained kid stays"
        );
        assert_eq!(p.hashes_of("ses-a"), ["h1.k-new.bb".to_string()].into());
        // Asked again as a kid never held: pending, with its failure.
        let deadline = Instant::now() + Duration::from_secs(5);
        while p.failure_of("k-old").is_none() {
            assert!(Instant::now() < deadline, "no pending failure for k-old");
            p.pass(&kids, now);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(p.matches("ses-a", "h1.k-old.aa"), None);

        // A kid no scope names any more is forgotten.
        let only_old: BTreeSet<String> = ["k-old".to_string()].into();
        p.pass(&only_old, now);
        assert_eq!(p.matches("ses-a", "h1.k-new.bb"), None);
    }

    /// Re-review R2: a grant gap (`MISSING_KEY`: the signed state's current
    /// kid isn't held yet) keeps cached hashes; encryption switched off for
    /// the account (`ENCRYPTION_OFF`) drops them (fail closed: no hash will
    /// be made again, and a fresh runtime would leave the session out).
    #[test]
    fn encryption_off_drops_cached_hashes_and_a_grant_gap_keeps_them() {
        use crate::memory::account_keys::MISSING_KEY;
        let agent = TableAgent::new(true);
        agent
            .table
            .lock()
            .unwrap()
            .insert(("proj".into(), "k1".into()), "h1.k1.aa".into());
        let mut p = ProjectScopes::new(Arc::new(CredAgentHasher {
            agent: agent.clone(),
            astation_id: "astation-1".into(),
        }));
        p.session("ses-a", Some("proj".into()));
        let kids: BTreeSet<String> = ["k1".to_string()].into();
        let t0 = Instant::now();
        let deadline = Instant::now() + Duration::from_secs(5);
        while p.matches("ses-a", "h1.k1.aa").is_none() || p.pending.is_some() {
            assert!(Instant::now() < deadline, "never learned");
            p.pass(&kids, t0);
            std::thread::sleep(Duration::from_millis(5));
        }
        // One retention check at `now` under `refusal`; settled.
        let check = |p: &mut ProjectScopes, now: Instant| {
            let before = *agent.requests.lock().unwrap();
            let mut fresh = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(5);
            while *agent.requests.lock().unwrap() == before || p.pending.is_some() {
                assert!(Instant::now() < deadline, "no retention check");
                fresh.extend(p.pass(&kids, now));
                std::thread::sleep(Duration::from_millis(5));
            }
            fresh
        };
        *agent.refusal.lock().unwrap() = Some(MISSING_KEY.to_string());
        assert!(check(&mut p, t0 + REVALIDATE).is_empty());
        assert_eq!(
            p.matches("ses-a", "h1.k1.aa"),
            Some(true),
            "a grant gap keeps it"
        );
        *agent.refusal.lock().unwrap() = Some(ENCRYPTION_OFF.to_string());
        assert_eq!(
            check(&mut p, t0 + REVALIDATE * 2),
            vec!["ses-a".to_string()]
        );
        assert_eq!(p.matches("ses-a", "h1.k1.aa"), None, "off: dropped");
    }

    /// Review N2: an agent answering under another key than the one asked
    /// (an older build ignoring `kid`) is a failure, never cached.
    #[test]
    fn a_hash_under_another_kid_is_refused() {
        let agent = TableAgent::new(true);
        agent
            .table
            .lock()
            .unwrap()
            .insert(("proj".into(), "k1".into()), "h1.k2.aa".into());
        let error = hash_with(
            agent.as_ref(),
            "astation-1",
            &[("proj".into(), "k1".into())],
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("older cred agent"), "{error}");
    }

    /// Pending while locked (no answer, never a guess), retried every
    /// `RETRY`, known after the unlock; only the named kid counts. Then
    /// asked again only for its retention check, once due.
    #[test]
    fn hashes_are_pending_while_locked_and_known_after_an_unlock() {
        let table = Arc::new(Table {
            unlocked: Mutex::new(false),
            calls: Mutex::new(0),
        });
        let mut p = ProjectScopes::new(table.clone());
        p.session("ses-a", Some("github.com/agora/atem".into()));
        p.session("ses-b", None);
        let kids: BTreeSet<String> = ["k1".to_string()].into();
        let t0 = Instant::now();
        p.pass(&kids, t0);
        while p.pending.is_some() {
            std::thread::sleep(Duration::from_millis(5));
            p.pass(&kids, t0);
        }
        assert_eq!(p.matches("ses-a", "h1.k1.21"), None, "locked: pending");
        // Not asked again before RETRY.
        p.pass(&kids, t0 + Duration::from_secs(1));
        assert!(p.pending.is_none());
        *table.unlocked.lock().unwrap() = true;
        p.pass(&kids, t0 + RETRY);
        assert!(p.pending.is_some());
        let fresh = settle(&mut p, &kids, t0 + RETRY);
        assert_eq!(fresh, vec!["ses-a".to_string()]);
        assert_eq!(p.matches("ses-a", "h1.k1.21"), Some(true));
        assert_eq!(p.matches("ses-a", "h1.k1.99"), Some(false));
        assert_eq!(
            p.matches("ses-a", "h1.k2.21"),
            None,
            "another kid: not asked yet"
        );
        assert_eq!(p.matches("ses-b", "h1.k1.21"), None, "no launch project");
        assert_eq!(p.matches("ses-a", "not-h1"), None);
        // Nothing missing: no job, so no call, until the retention check is
        // due (`REVALIDATE` after the hash was learned at `t0 + RETRY`).
        // Checked before then: at the due time a job starts at once, on
        // its own thread, and a count read right after it races that call.
        let calls = *table.calls.lock().unwrap();
        let due = t0 + RETRY + REVALIDATE;
        p.pass(&kids, due - Duration::from_millis(1));
        assert!(p.pending.is_none(), "no job before the check is due");
        assert_eq!(*table.calls.lock().unwrap(), calls);
        // Then one retention check: the same answer, still known.
        p.pass(&kids, due);
        assert!(p.pending.is_some(), "the retention check is due");
        assert!(settle(&mut p, &kids, due).is_empty());
        assert_eq!(*table.calls.lock().unwrap(), calls + 1);
        assert_eq!(p.matches("ses-a", "h1.k1.21"), Some(true));
        p.forget("ses-a");
        assert_eq!(p.matches("ses-a", "h1.k1.21"), None);
    }
}
