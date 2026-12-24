//! The sending host's plan of a message to other hosts (designs/projects.md
//! §6; host-work-v1 §11.5, "`select` from host senders"). Pure: it reads
//! only this host's committed device list.
//!
//! - **`atem:<atem_id>[/<route_id>]`** names one host: this host when the
//!   id is its own (stage 1's local match), else the current host of the
//!   list whose `host_id` is that `atem_id` (a host's `host_id` is its
//!   `atem_id`). An id no current host has is refused.
//! - **`project:<address>` terms** name projects by their address: they
//!   reach the hosts every named project holds, other than this host, when
//!   each of those projects is live, has `messaging` on and holds this
//!   host too; one that doesn't reaches no other host, and the selector
//!   stays a local one. `tag:` and `self:` terms ride along for each
//!   receiver to expand against its own labels.
//! - **Who can be a target:** a current host with a current `host_enc_key`
//!   that this host may message (a live project whose `messaging` is
//!   `true` holds both). A host an `atem:` selector names that isn't one
//!   refuses the send with the reason; a `project:` fan-out skips one, the
//!   reason kept for the send's output and its message's record (ruling
//!   R40; §11.5: "in each case only hosts with a current `host_enc_key`").
//! - **This host signs only while its own list shows it** a current host
//!   at its trust generation (§11.5's sender rule).
//! - **One budget of 32 agents** across every part, local and remote (the
//!   hosts skipped take none): the
//!   local part (when a selector can reach this host's agents) first, then
//!   each planned host by `host_id`, each the same share, the remainder one
//!   each to the first.
use atem_client::membership::Membership;
use atem_client::session::select::{Label, MAX_AGENTS, Selector};
use std::collections::BTreeMap;

/// This host as the plan reads it.
#[derive(Debug, Clone, Copy)]
pub struct Me<'a> {
    /// Its `host_id` in the device list (its `atem_device_id`).
    pub host_id: &'a str,
    /// Its `atem_id`, what stage 1's `atem:` selectors match (the same id
    /// on a verified host).
    pub atem_id: &'a str,
    /// Its own trust generation, from its pairing.
    pub host_trust_gen: u64,
}

impl Me<'_> {
    fn is(&self, id: &str) -> bool {
        id == self.host_id || id == self.atem_id
    }
}

/// One planned host: where the message's `select` recipient goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host_id: String,
    /// Its newest `add_host`'s generation.
    pub host_trust_gen: u64,
    /// The selectors that planned it, in the send's order.
    pub selectors: Vec<String>,
    /// Its share of the message's 32 agents.
    pub budget: u32,
}

/// A host a `project:` fan-out planned but can't send to (ruling R40),
/// and why.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Skipped {
    pub host_id: String,
    pub host_trust_gen: u64,
    pub reason: String,
}

/// A send's plan: the local part's budget (none: no selector can reach
/// this host's agents), the other hosts' recipients, and the hosts a
/// fan-out skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub local: Option<u32>,
    pub remote: Vec<Target>,
    pub skipped: Vec<Skipped>,
}

/// The plan of `to` (already valid selectors) from `me` on `list`; why it
/// can't be sent otherwise.
pub fn plan(list: &Membership, me: Me<'_>, to: &[String]) -> Result<Plan, String> {
    let selectors: Vec<Selector> = to
        .iter()
        .map(|s| s.parse::<Selector>())
        .collect::<Result<_, _>>()
        .map_err(str::to_owned)?;
    let mut local = false;
    let mut hosts: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    // Hosts an `atem:` selector names (refused when unusable; a fan-out's
    // are skipped).
    let mut named = std::collections::BTreeSet::new();
    for (i, selector) in selectors.iter().enumerate() {
        match selector {
            Selector::Instance { atem_id, .. } if me.is(atem_id) => local = true,
            Selector::Instance { atem_id, .. } => {
                if list.host(atem_id).is_none() {
                    return Err(format!(
                        "atem:{atem_id}: no current host of this account's device list has that id"
                    ));
                }
                hosts.entry(atem_id.clone()).or_default().push(i);
                named.insert(atem_id.clone());
            }
            Selector::All(labels) => {
                local = true;
                for host in project_hosts(list, me.host_id, labels) {
                    hosts.entry(host).or_default().push(i);
                }
            }
        }
    }
    if hosts.is_empty() {
        return Ok(Plan {
            local: Some(MAX_AGENTS),
            remote: Vec::new(),
            skipped: Vec::new(),
        });
    }
    signs(list, me)?;
    // Each planned host as a target, or skipped (a fan-out's that can't be
    // one; ruling R40), or the send refused (a named one that can't).
    let mut targets = Vec::new();
    let mut skipped = Vec::new();
    for (host_id, picked) in hosts {
        match target(list, me, &host_id) {
            Ok(t) => targets.push(t.with(picked.iter().map(|&i| to[i].clone()).collect(), 0)),
            Err(reason) if !named.contains(&host_id) => skipped.push(Skipped {
                host_trust_gen: list.host(&host_id).map_or(0, |h| h.host_trust_gen),
                host_id,
                reason,
            }),
            Err(reason) => return Err(reason),
        }
    }
    let parts = usize::from(local) + targets.len();
    if parts > MAX_AGENTS as usize {
        return Err(format!(
            "a message reaches the agents of at most {MAX_AGENTS} hosts; this one plans {parts}"
        ));
    }
    let mut shares = (0..parts)
        .map(|i| MAX_AGENTS / parts as u32 + u32::from((i as u32) < MAX_AGENTS % parts as u32));
    let local = local.then(|| shares.next().unwrap());
    let remote = targets
        .into_iter()
        .zip(shares)
        .map(|(t, budget)| Target { budget, ..t })
        .collect();
    Ok(Plan {
        local,
        remote,
        skipped,
    })
}

/// The hosts a label selector's `project:` terms reach: those every named
/// project (by its address) holds, other than `me`, when each is live, has
/// `messaging` on and holds `me` too.
fn project_hosts(list: &Membership, me: &str, labels: &[Label]) -> Vec<String> {
    let mut addresses = labels.iter().filter_map(|l| match l {
        Label::Project(p) => p.strip_prefix("project:"),
        _ => None,
    });
    // The hosts of the project at `address` when it lets `me` message
    // them.
    let hosts_of = |address: &str| {
        list.project_by_address(address)
            .filter(|p| p.messaging && p.hosts.iter().any(|h| h == me))
            .map(|p| &p.hosts)
    };
    let Some(first) = addresses.next() else {
        return Vec::new();
    };
    let Some(first) = hosts_of(first) else {
        return Vec::new();
    };
    let mut hosts: Vec<String> = first.iter().filter(|h| *h != me).cloned().collect();
    for address in addresses {
        let Some(theirs) = hosts_of(address) else {
            return Vec::new();
        };
        hosts.retain(|h| theirs.contains(h));
    }
    hosts
}

/// This host may sign envelopes: a current host at its own trust
/// generation (§11.5's sender rule).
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

/// `host_id` as a target: a current host with a current key that this
/// host may message (designs/projects.md §6).
fn target(list: &Membership, me: Me<'_>, host_id: &str) -> Result<Target, String> {
    let host = list.host(host_id).ok_or_else(|| {
        format!("{host_id}: no current host of this account's device list has that id")
    })?;
    // A current key is needed now; the envelope is sealed to the key the
    // committed list names when the message is accepted (review L6).
    list.host_enc_key(host_id).ok_or_else(|| {
        format!(
            "host {host_id} has no encryption key in the device list yet; it can't receive messages from other hosts"
        )
    })?;
    if !list.may_message(me.host_id, host_id) {
        return Err(format!(
            "no project with messaging on holds both this host and {host_id}"
        ));
    }
    Ok(Target {
        host_id: host_id.to_owned(),
        host_trust_gen: host.host_trust_gen,
        selectors: Vec::new(),
        budget: 0,
    })
}

impl Target {
    fn with(mut self, selectors: Vec<String>, budget: u32) -> Target {
        self.selectors = selectors;
        self.budget = budget;
        self
    }
}

#[cfg(test)]
#[path = "send_plan_tests.rs"]
pub(crate) mod tests;
