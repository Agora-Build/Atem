//! The `target` of a task or a message on a channel
//! (designs/messages-and-tasks.md §4.2): the host triple with either one
//! session named directly, or a project with an optional repo and session
//! (an address the host resolves).

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Value, json};

use super::address::repo_part_ok;
use super::{object, text};
use crate::session::host_work::HostTarget;
use crate::session::wire::{is_session_id, is_uuid_v4};

/// What a [`Target`] names on its host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Aim {
    /// One session, named directly: `session_id` and `process_gen`.
    Session {
        session_id: String,
        process_gen: String,
    },
    /// An address: `project_id` (the project's id, a UUID v4) with the
    /// address's repo part and session part, each optional.
    Project {
        project_id: String,
        repo: Option<String>,
        session: Option<String>,
    },
}

/// A channel request's `target`. Only [`Target::new`] and [`Target::read`]
/// (its `Deserialize` too) make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    host: HostTarget,
    aim: Aim,
}

impl Target {
    pub fn new(host: HostTarget, aim: Aim) -> Result<Target, &'static str> {
        if !host.valid() {
            return Err("host");
        }
        match &aim {
            Aim::Session {
                session_id,
                process_gen,
            } => {
                if !is_session_id(session_id) {
                    return Err("session_id");
                }
                if !is_uuid_v4(process_gen) {
                    return Err("process_gen");
                }
            }
            Aim::Project {
                project_id,
                repo,
                session,
            } => {
                if !is_uuid_v4(project_id) {
                    return Err("project_id");
                }
                if repo.as_deref().is_some_and(|r| !repo_part_ok(r)) {
                    return Err("repo");
                }
                if session.as_deref().is_some_and(|s| !is_session_id(s)) {
                    return Err("session");
                }
            }
        }
        Ok(Target { host, aim })
    }

    pub fn host(&self) -> &HostTarget {
        &self.host
    }
    pub fn aim(&self) -> &Aim {
        &self.aim
    }

    /// The wire object: the triple's three members beside the aim's.
    pub fn to_json(&self) -> Value {
        let mut o = json!({
            "account_id": self.host.account_id,
            "atem_device_id": self.host.atem_device_id,
            "host_trust_gen": self.host.host_trust_gen,
        });
        match &self.aim {
            Aim::Session {
                session_id,
                process_gen,
            } => {
                o["session_id"] = json!(session_id);
                o["process_gen"] = json!(process_gen);
            }
            Aim::Project {
                project_id,
                repo,
                session,
            } => {
                o["project_id"] = json!(project_id);
                if let Some(repo) = repo {
                    o["repo"] = json!(repo);
                }
                if let Some(session) = session {
                    o["session"] = json!(session);
                }
            }
        }
        o
    }

    /// Reads a `target`: exactly the triple with one of the two forms,
    /// nothing else and no `null`.
    pub fn read(value: &Value) -> Result<Target, &'static str> {
        const TRIPLE: [&str; 3] = ["account_id", "atem_device_id", "host_trust_gen"];
        let direct = value.get("session_id").is_some();
        let o = if direct {
            object(
                value,
                &[TRIPLE.as_slice(), &["session_id", "process_gen"]].concat(),
                &[],
            )?
        } else {
            object(
                value,
                &[TRIPLE.as_slice(), &["project_id"]].concat(),
                &["repo", "session"],
            )?
        };
        let host = HostTarget {
            account_id: text(o, "account_id")?.to_owned(),
            atem_device_id: text(o, "atem_device_id")?.to_owned(),
            host_trust_gen: super::number(o, "host_trust_gen")?,
        };
        let part = |key: &'static str| -> Result<Option<String>, &'static str> {
            o.get(key)
                .map(|v| v.as_str().map(str::to_owned).ok_or(key))
                .transpose()
        };
        let aim = if direct {
            Aim::Session {
                session_id: text(o, "session_id")?.to_owned(),
                process_gen: text(o, "process_gen")?.to_owned(),
            }
        } else {
            Aim::Project {
                project_id: text(o, "project_id")?.to_owned(),
                repo: part("repo")?,
                session: part("session")?,
            }
        };
        Target::new(host, aim)
    }
}

impl Serialize for Target {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Target {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Target, D::Error> {
        Target::read(&Value::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}
