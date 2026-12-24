//! An item's address (designs/messages-and-tasks.md §3):
//! `project[/host[/repo[/session]]]`, or the word `astation` for the people
//! in Astation. Parsing and formatting only: resolving an address against
//! the device list is the sender's.

use crate::membership::entry::id_ok;
use crate::session::framing::{is_format, is_white_space};
use crate::session::wire::is_session_id;

/// A project's address (designs/projects.md §2): at most 32 bytes.
pub const MAX_PROJECT_ADDRESS_BYTES: usize = 32;
/// An address's repo part: a repo's short name or its full key.
pub const MAX_REPO_PART_BYTES: usize = 256;
/// The longest address: every part at its bound and the `/` between them
/// (a host part of 128 bytes, a session id of 16).
pub const MAX_ADDRESS_BYTES: usize =
    MAX_PROJECT_ADDRESS_BYTES + 1 + 128 + 1 + MAX_REPO_PART_BYTES + 1 + 16;

/// The word that addresses the people in Astation, reserved in any case:
/// no project has it as its address.
const ASTATION: &str = "astation";

/// A project's address: 1 to 32 of `[A-Za-z0-9-]`, never `astation` in any
/// case. Two addresses are the same project's when they are equal ignoring
/// ASCII case.
pub fn project_address_ok(address: &str) -> bool {
    (1..=MAX_PROJECT_ADDRESS_BYTES).contains(&address.len())
        && address
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !address.eq_ignore_ascii_case(ASTATION)
}

/// An address's repo part, also a target's `repo`: 1 to 256 bytes, split at
/// `/` into parts none of which is empty (a full repo key keeps its own
/// `/`), with no control or format character (Cc, Cf) and no White_Space
/// (Unicode 18.0.0, the framing's data), as a repo key holds none
/// (designs/projects.md §3).
pub fn repo_part_ok(repo: &str) -> bool {
    (1..=MAX_REPO_PART_BYTES).contains(&repo.len())
        && repo.split('/').all(|part| !part.is_empty())
        && !repo
            .chars()
            .any(|c| c.is_control() || is_format(c) || is_white_space(c))
}

/// Where an item goes, as its sender wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// The word `astation`: the people in Astation (§4.3).
    Astation,
    /// Agents of a project.
    Project(ProjectAddress),
}

/// `project[/host[/repo[/session]]]`. Only [`ProjectAddress::new`] and
/// [`Address::parse`] make one, so each part is within its rule and the
/// address reads back as itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectAddress {
    project: String,
    host: Option<String>,
    repo: Option<String>,
    session: Option<String>,
}

impl ProjectAddress {
    /// An address from its parts: a project's address
    /// ([`project_address_ok`]); a host part of 1 to 128 bytes of the device
    /// list's id rule (a host id or a start of one); a repo part
    /// ([`repo_part_ok`]); a session id. A repo or session part needs the
    /// host part. A repo part whose last part is in the form of a session id
    /// is refused with no session after it: the address would read as that
    /// session.
    pub fn new(
        project: &str,
        host: Option<&str>,
        repo: Option<&str>,
        session: Option<&str>,
    ) -> Result<ProjectAddress, &'static str> {
        if !project_address_ok(project) {
            return Err("project");
        }
        if host.is_some_and(|h| !id_ok(h))
            || host.is_none() && (repo.is_some() || session.is_some())
        {
            return Err("host");
        }
        if repo.is_some_and(|r| !repo_part_ok(r)) {
            return Err("repo");
        }
        if session.is_some_and(|s| !is_session_id(s)) {
            return Err("session");
        }
        if session.is_none()
            && repo.is_some_and(|r| r.rsplit('/').next().is_some_and(is_session_id))
        {
            return Err("repo");
        }
        Ok(ProjectAddress {
            project: project.to_owned(),
            host: host.map(str::to_owned),
            repo: repo.map(str::to_owned),
            session: session.map(str::to_owned),
        })
    }

    /// The project's address as written (compare ignoring ASCII case).
    pub fn project(&self) -> &str {
        &self.project
    }
    /// A host id of the project, or a start of one. None: every host of the
    /// project but the sender's own.
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }
    /// A repo's short name, or its full key.
    pub fn repo(&self) -> Option<&str> {
        self.repo.as_deref()
    }
    pub fn session(&self) -> Option<&str> {
        self.session.as_deref()
    }
}

impl Address {
    /// Reads an address by §3's splitting rule: split at `/`, first the
    /// project, then the host; a last part after them in the form of a
    /// session id is the session; what lies between is the repo part. The
    /// word `astation` alone, in any case, is [`Address::Astation`].
    pub fn parse(text: &str) -> Result<Address, &'static str> {
        if text.len() > MAX_ADDRESS_BYTES {
            return Err("too long");
        }
        if text.eq_ignore_ascii_case(ASTATION) {
            return Ok(Address::Astation);
        }
        let mut parts = text.split('/');
        let project = parts.next().unwrap_or_default();
        let host = parts.next();
        let mut rest: Vec<&str> = parts.collect();
        let session = rest.pop_if(|last| is_session_id(last));
        let repo = (!rest.is_empty()).then(|| rest.join("/"));
        ProjectAddress::new(project, host, repo.as_deref(), session).map(Address::Project)
    }

    /// The address as text: [`Address::parse`] reads it back as this.
    pub fn format(&self) -> String {
        let Address::Project(a) = self else {
            return ASTATION.to_owned();
        };
        [a.host(), a.repo(), a.session()]
            .into_iter()
            .flatten()
            .fold(a.project.clone(), |text, part| text + "/" + part)
    }
}
