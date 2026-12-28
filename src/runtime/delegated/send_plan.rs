//! Where an address leads, on the host that sends (designs/messages-and-tasks.md
//! §3). Pure: it reads this host's committed device list and the repos
//! documents it holds (`project_documents.rs`).
//!
//! - **project**: a live project by its address, ASCII case ignored, that
//!   holds this host and has `messaging` on.
//! - **host**: a host of the project by its id, or by a start of it that no
//!   other host of the project has. With no host part, every host of the
//!   project but this one: a message goes to each that has an encryption key,
//!   the others named as left out; a task goes to one, so there must be one.
//! - **repo**: a repo of the project's document by its short name (the last
//!   part of it), or in full, ASCII case ignored. The host that takes the item finds
//!   its sessions there (`delegated_target.rs`).
//! - **session**: by its form only; that host knows its sessions.
//!
//! A part that matches nothing, or several, refuses the send with the
//! choices.
use atem_client::host_mail::HostRef;
use atem_client::membership::Membership;
use atem_client::membership::projects::Project;
use atem_client::session::items::{Kind, ProjectAddress};
use atem_client::session_project::ProjectRepos;

/// This host as the plan reads it.
#[derive(Debug, Clone, Copy)]
pub struct Me<'a> {
    pub host_id: &'a str,
    /// Its own trust generation, from its pairing.
    pub host_trust_gen: u64,
}

/// Where a send goes: its hosts, and what narrows the agents there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The project it is sent under.
    pub project_id: String,
    /// Its hosts at their current generation: other hosts, which have an
    /// encryption key, or this one alone. One for a task.
    pub hosts: Vec<HostRef>,
    /// The hosts of the project left out, for they have no encryption key.
    pub left_out: Vec<String>,
    pub repo: Option<String>,
    pub session: Option<String>,
}

/// Where an item of `kind` to `address` leads from `me`; why it can't be sent
/// otherwise.
pub fn plan(
    list: &Membership,
    repos: &ProjectRepos,
    me: Me<'_>,
    address: &ProjectAddress,
    kind: Kind,
) -> Result<Plan, String> {
    let project = project(list, me, address.project())?;
    let (mut hosts, mut left_out) = (Vec::new(), Vec::new());
    for host_id in to_hosts(project, me, address.host(), kind)? {
        let entry = list
            .host(host_id)
            .ok_or_else(|| format!("{host_id} isn't a current host of the device list"))?;
        if host_id != me.host_id && list.host_enc_key(host_id).is_none() {
            left_out.push(host_id.to_owned());
            continue;
        }
        hosts.push(HostRef {
            host_id: host_id.to_owned(),
            host_trust_gen: entry.host_trust_gen,
        });
    }
    match hosts.as_slice() {
        [] => {
            return Err(format!(
                "{} no encryption key in the device list yet; nothing can be sent there",
                match left_out.as_slice() {
                    [one] => format!("host {one} has"),
                    several => format!("hosts {} have", several.join(", ")),
                }
            ));
        }
        [own] if own.host_id == me.host_id => {}
        _ => signs(list, me)?,
    }
    if let Some(part) = address.repo() {
        repo(project, repos, part)?;
    }
    Ok(Plan {
        project_id: project.id.clone(),
        hosts,
        left_out,
        repo: address.repo().map(str::to_owned),
        session: address.session().map(str::to_owned),
    })
}

fn project<'a>(list: &'a Membership, me: Me<'_>, address: &str) -> Result<&'a Project, String> {
    let holds_me = |p: &&Project| p.hosts.iter().any(|h| h == me.host_id);
    let project = list
        .project_by_address(address)
        .filter(holds_me)
        .ok_or_else(|| {
            let mine = list.host_projects(me.host_id);
            format!(
                "no project {address} of this host; {}",
                choices("its projects", mine.iter().map(|p| p.address.as_str()))
            )
        })?;
    if !project.messaging {
        return Err(format!("messaging is off in project {}", project.address));
    }
    Ok(project)
}

/// The hosts of `project` that `part` names, for an item of `kind`.
fn to_hosts<'a>(
    project: &'a Project,
    me: Me<'_>,
    part: Option<&str>,
    kind: Kind,
) -> Result<Vec<&'a str>, String> {
    let ids = || project.hosts.iter().map(String::as_str);
    if let Some(host) = ids().find(|h| Some(*h) == part) {
        return Ok(vec![host]);
    }
    let found: Vec<&str> = match part {
        Some(part) => ids().filter(|h| h.starts_with(part)).collect(),
        None => ids().filter(|h| *h != me.host_id).collect(),
    };
    let address = &project.address;
    match (found.as_slice(), part) {
        ([one], _) => Ok(vec![one]),
        ([], Some(part)) => Err(format!(
            "no host {part} in project {address}; {}",
            choices("its hosts", ids())
        )),
        ([], None) => Err(format!(
            "project {address} has no other host; name this one: {address}/{}",
            me.host_id
        )),
        (_, Some(part)) => Err(format!(
            "{part} is the start of several hosts of project {address}: {}",
            found.join(", ")
        )),
        (_, None) if kind == Kind::Message => Ok(found),
        (_, None) => Err(format!(
            "a task goes to one host; name one of project {address}'s: {}",
            found.join(", ")
        )),
    }
}

/// Checks that `part` names one repo of `project`.
fn repo(project: &Project, repos: &ProjectRepos, part: &str) -> Result<(), String> {
    let address = &project.address;
    let labels: &[String] = match (repos.of(project), project.repos_hash) {
        (Some(document), _) => document.labels(),
        (None, None) => &[],
        (None, Some(_)) => {
            return Err(format!(
                "the repos of project {address} aren't read on this host yet; `atem status` says why"
            ));
        }
    };
    let found: Vec<&str> = labels
        .iter()
        .map(String::as_str)
        .filter(|label| names_repo(part, label))
        .collect();
    match found.as_slice() {
        [_] => Ok(()),
        [] => Err(format!(
            "no repo {part} in project {address}; {}",
            choices("its repos", labels.iter().map(String::as_str))
        )),
        several if several.iter().any(|label| part.eq_ignore_ascii_case(label)) => Ok(()),
        several => Err(format!(
            "{part} names several repos of project {address}; use a full name: {}",
            several.join(", ")
        )),
    }
}

/// Whether an address's repo part names `repo`, a key or a label: in full, or
/// by its short name (its last part).
pub fn names_repo(part: &str, repo: &str) -> bool {
    let short = repo.rsplit('/').next().unwrap_or(repo);
    part.eq_ignore_ascii_case(repo) || part.eq_ignore_ascii_case(short)
}

fn choices<'a>(what: &str, of: impl Iterator<Item = &'a str>) -> String {
    let mut of: Vec<&str> = of.collect();
    of.sort_unstable();
    if of.is_empty() {
        format!("{what}: none")
    } else {
        format!("{what}: {}", of.join(", "))
    }
}

/// This host may sign envelopes: a current host at its own trust generation
/// (host-work-v1 §11.5's sender rule).
pub fn signs(list: &Membership, me: Me<'_>) -> Result<(), String> {
    if list
        .host(me.host_id)
        .is_none_or(|h| h.host_trust_gen != me.host_trust_gen)
    {
        return Err(format!(
            "this host isn't a current host of its device list at trust generation {}; it can't send to other hosts",
            me.host_trust_gen
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "send_plan_tests.rs"]
pub(crate) mod tests;
