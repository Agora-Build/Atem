//! Which project a session belongs to (designs/projects.md §4), and the
//! repo key each session's launch recorded.
use std::collections::{BTreeMap, BTreeSet};

/// The project a session belongs to, as the project's id on the committed
/// device list: the host decides it from the repo key of the session's
/// workspace (`repo_key`; none for a workspace that has none) and the
/// projects' repos documents. A host reads no repos document yet, so a
/// session belongs to no project: a caller whose scope has `projects`
/// reaches no session.
pub fn session_project(repo_key: Option<&str>) -> Option<String> {
    let _ = repo_key;
    None
}

/// [`session_project`] for a record's repo key, `""` when its workspace
/// had none.
pub fn recorded_project(repo_key: &str) -> Option<String> {
    session_project(Some(repo_key).filter(|key| !key.is_empty()))
}

/// The sessions' repo keys, as their launch records say
/// (`WorkerSpec::project_key`).
#[derive(Default)]
pub struct SessionRepos {
    keys: BTreeMap<String, String>,
    /// Sessions recorded with no repo key (their workspace's couldn't be
    /// read, ruling R10): known, with none.
    keyless: BTreeSet<String>,
}

impl SessionRepos {
    pub fn key_of(&self, sid: &str) -> Option<&str> {
        self.keys.get(sid).map(String::as_str)
    }

    /// A session's repo key as its record says: `Some(Some(key))`;
    /// `Some(None)` for one recorded with none; `None` while it isn't
    /// known (its record not read yet).
    pub fn repo_of(&self, sid: &str) -> Option<Option<&str>> {
        match self.key_of(sid) {
            Some(key) => Some(Some(key)),
            None => self.keyless.contains(sid).then_some(None),
        }
    }

    /// The project session `sid` belongs to ([`session_project`]).
    pub fn project_of(&self, sid: &str) -> Option<String> {
        session_project(self.key_of(sid))
    }

    /// A session and its recorded repo key.
    pub fn session(&mut self, sid: &str, key: Option<String>) {
        self.forget(sid);
        match key {
            Some(key) => {
                self.keys.insert(sid.to_string(), key);
            }
            None => {
                self.keyless.insert(sid.to_string());
            }
        }
    }

    pub fn forget(&mut self, sid: &str) {
        self.keys.remove(sid);
        self.keyless.remove(sid);
    }
}
