//! The four scope fields of a row (memory-and-vault-scopes.md, "The scope on
//! a row"): the one field the scope names is set, the others are `""`.
use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize};

use super::{RowRefusal, keyed_hash};
use crate::identity::atem_id_ok;
use crate::repo::{is_repo_key, is_repo_key_hash};
use crate::session::wire::is_uuid_v4;

/// A row's scope. It serializes as the contract's four members, and is read
/// from them strictly (all four present; a row's other members are not
/// looked at).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct RowScope {
    scope: &'static str,
    host: String,
    project: String,
    repo: String,
}

impl<'de> Deserialize<'de> for RowScope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Members {
            scope: String,
            host: String,
            project: String,
            repo: String,
        }
        let m = Members::deserialize(deserializer)?;
        RowScope::read(&m.scope, &m.host, &m.project, &m.repo).map_err(D::Error::custom)
    }
}

impl RowScope {
    fn with(scope: &'static str, host: &str, project: &str, repo: &str) -> Self {
        RowScope {
            scope,
            host: host.into(),
            project: project.into(),
            repo: repo.into(),
        }
    }

    pub fn global() -> Self {
        Self::with("global", "", "", "")
    }

    /// A host's, by its `atem_id` ([`atem_id_ok`]).
    pub fn for_host(atem_id: &str) -> Result<Self, RowRefusal> {
        if !atem_id_ok(atem_id) {
            return Err(RowRefusal::BadRow("a host scope's host isn't an atem_id"));
        }
        Ok(Self::with("host", atem_id, "", ""))
    }

    /// A project's, by its id (a lowercase UUID v4, projects.md §2).
    pub fn for_project(id: &str) -> Result<Self, RowRefusal> {
        if !is_uuid_v4(id) {
            return Err(RowRefusal::BadRow(
                "a project scope's project isn't a lowercase UUID v4",
            ));
        }
        Ok(Self::with("project", "", id, ""))
    }

    /// A repo's, by its repo key ([`is_repo_key`]: a `local:` key names no
    /// repo) hashed under `key`, the `K` generation `kid`.
    pub fn for_repo(kid: &str, key: &[u8; 32], repo_key: &str) -> Result<Self, RowRefusal> {
        if !is_repo_key(repo_key) {
            return Err(RowRefusal::BadRow("a repo scope needs a repo key"));
        }
        Self::for_repo_hash(&keyed_hash(kid, key, repo_key.as_bytes())?)
    }

    /// A repo's, by the hash another row or the directory
    /// ([`super::directory`]) names it by.
    pub fn for_repo_hash(hash: &str) -> Result<Self, RowRefusal> {
        if !is_repo_key_hash(hash) {
            return Err(RowRefusal::BadRow(
                "a repo scope's repo isn't h1.<kid>.<64 hex>",
            ));
        }
        Ok(Self::with("repo", "", "", hash))
    }

    /// The four members of a row, read strictly by the contract's table.
    pub fn read(scope: &str, host: &str, project: &str, repo: &str) -> Result<Self, RowRefusal> {
        match (scope, host, project, repo) {
            ("global", "", "", "") => Ok(Self::global()),
            ("host", id, "", "") => Self::for_host(id),
            ("project", "", id, "") => Self::for_project(id),
            ("repo", "", "", hash) => Self::for_repo_hash(hash),
            ("global" | "host" | "project" | "repo", ..) => Err(RowRefusal::BadRow(
                "a row sets a field its scope doesn't name",
            )),
            _ => Err(RowRefusal::BadRow(
                "a row's scope is global, host, project or repo",
            )),
        }
    }

    /// `global`, `host`, `project` or `repo`.
    pub fn scope(&self) -> &'static str {
        self.scope
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn project(&self) -> &str {
        &self.project
    }

    pub fn repo(&self) -> &str {
        &self.repo
    }
}
