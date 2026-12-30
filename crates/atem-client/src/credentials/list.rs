//! The list of names (credentials.md "The list of names"): what the
//! `atem.names` row in the `global` scope holds, and what a service alone
//! means by it ("Lookup").
//!
//! ```json
//! {"v":1,"kind":"names",
//!  "entries":[{"ref","service"?,"description","scopes":[{"scope","id"?}]}],
//!  "defaults":[{"service","ref","group_id"?}]}
//! ```
//!
//! - `entries`: 0 to 1,024; no two entries with the same `ref` share a
//!   scope, and an entry with no scope is its `ref`'s only entry. `ref` is a
//!   named value's or a connection's reference. `service` is only on a
//!   named value, by the service rule. `description` is 0 to 256 bytes with
//!   no control or format character. `scopes` are 0 to 64 scopes, each
//!   once, a named value exactly one. A connection's entry with no scope
//!   has no row anywhere: every host reads its name and description, and
//!   none can use it. An MCP server's entry has at least one, and no two
//!   MCP servers have the same name for agents
//!   ([`super::mcp::agent_name`]).
//! - `defaults`: 0 to 256; a service, the `ref` of an entry of that service
//!   and an optional `group_id`; at most one for each service and
//!   group, and one for each service with no group.
//!
//! References and services are the same when they differ only in ASCII
//! case. An entry's service is its connection's, or its `service` member.
use super::index::Scope;
use super::json::{Json, Sink};
use super::names::{RefKind, Reference, service_ok};
use super::{CredResult, Refusal, mcp};
use crate::session::framing::is_format;
use crate::session::wire::is_uuid_v4;
use std::collections::BTreeSet;

/// The list holds 0 to 1,024 entries.
pub const MAX_LIST_ENTRIES: usize = 1024;
/// A description is 0 to 256 bytes.
pub const MAX_DESCRIPTION_BYTES: usize = 256;
/// An entry names at most 64 scopes.
pub const MAX_ENTRY_SCOPES: usize = 64;
/// The list holds 0 to 256 defaults.
pub const MAX_DEFAULTS: usize = 256;

/// 0 to 256 bytes with no control (Cc) or format (Cf) character.
pub fn description_ok(text: &str) -> bool {
    text.len() <= MAX_DESCRIPTION_BYTES && !text.chars().any(|c| c.is_control() || is_format(c))
}

/// One credential the list names: where its rows are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    reference: Reference,
    service: Option<String>,
    description: String,
    scopes: Vec<Scope>,
}

impl Entry {
    /// An entry by the table's rules for one entry; `service` is the
    /// `service` member (a named value's only). Refused `malformed`.
    pub fn new(
        reference: Reference,
        service: Option<&str>,
        description: &str,
        scopes: Vec<Scope>,
    ) -> CredResult<Entry> {
        if !reference.kind().is_credential() {
            return Err(Refusal::malformed(
                "a names-list entry's ref is a named value's or a connection's reference",
            ));
        }
        if service.is_some_and(|s| reference.kind() != RefKind::Value || !service_ok(s)) {
            return Err(Refusal::malformed(
                "a names-list entry's service is on a named value only, by the service rule",
            ));
        }
        if !description_ok(description) {
            return Err(Refusal::malformed(
                "a description is 0 to 256 bytes with no control or format character",
            ));
        }
        if scopes.len() > MAX_ENTRY_SCOPES || !each_once(&scopes) {
            return Err(Refusal::malformed(
                "a names-list entry's scopes are 0 to 64, each once",
            ));
        }
        if reference.kind() == RefKind::Value && scopes.len() != 1 {
            return Err(Refusal::malformed("a named value is in one scope"));
        }
        if scopes.is_empty() && mcp::server_name(&reference).is_some() {
            return Err(Refusal::malformed("an MCP server is in at least one scope"));
        }
        Ok(Entry {
            reference,
            service: service.map(str::to_owned),
            description: description.to_owned(),
            scopes,
        })
    }

    pub fn reference(&self) -> &Reference {
        &self.reference
    }

    /// The `service` member: a named value's, when it has one.
    pub fn service_member(&self) -> Option<&str> {
        self.service.as_deref()
    }

    /// The entry's service: its connection's, or its `service` member.
    pub fn service(&self) -> Option<&str> {
        self.reference.service().or(self.service.as_deref())
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    /// Where the credential's rows are; none for a connection that has no
    /// row anywhere.
    pub fn scopes(&self) -> &[Scope] {
        &self.scopes
    }

    fn of_service(&self, service: &str) -> bool {
        self.service()
            .is_some_and(|own| own.eq_ignore_ascii_case(service))
    }
}

/// A default the apps set: what a service alone means, in one group
/// (order 3 of "Lookup") or everywhere (order 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultFor {
    service: String,
    reference: Reference,
    group_id: Option<String>,
}

impl DefaultFor {
    /// Refused `malformed`: a service outside the service rule, the list's
    /// own name, a group id that isn't a lowercase UUID v4.
    pub fn new(
        service: &str,
        reference: Reference,
        group_id: Option<&str>,
    ) -> CredResult<DefaultFor> {
        if !service_ok(service) {
            return Err(Refusal::malformed(
                "a default's service is outside the service rule",
            ));
        }
        if group_id.is_some_and(|id| !is_uuid_v4(id)) {
            return Err(Refusal::malformed(
                "a default's group_id is a lowercase UUID v4",
            ));
        }
        Ok(DefaultFor {
            service: service.to_owned(),
            reference,
            group_id: group_id.map(str::to_owned),
        })
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    pub fn reference(&self) -> &Reference {
        &self.reference
    }

    pub fn group_id(&self) -> Option<&str> {
        self.group_id.as_deref()
    }
}

/// What a service alone means by the list (the list's part of "Lookup": the
/// host's own defaults, orders 1, 2 and 4, come before and between).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAlone<'a> {
    /// Order 3: the default for this service in the asked group.
    pub group_default: Option<&'a Reference>,
    /// Order 5: the default for this service everywhere.
    pub default: Option<&'a Reference>,
    /// The service's credentials in the list, each reference once, in the
    /// list's order: the choices.
    pub credentials: Vec<&'a Reference>,
}

impl<'a> ServiceAlone<'a> {
    /// With no default at any order: the service's one credential, when it
    /// has exactly one. Otherwise the host refuses and lists the choices.
    pub fn only(&self) -> Option<&'a Reference> {
        match self.credentials[..] {
            [one] => Some(one),
            _ => None,
        }
    }
}

/// The list of names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NamesList {
    entries: Vec<Entry>,
    defaults: Vec<DefaultFor>,
}

impl NamesList {
    /// What a host reads when it finds no `atem.names` row, or no directory
    /// yet.
    pub fn empty() -> NamesList {
        NamesList::default()
    }

    /// A list by the table's rules across its entries and defaults. Refused
    /// `malformed`.
    pub fn new(entries: Vec<Entry>, defaults: Vec<DefaultFor>) -> CredResult<NamesList> {
        if entries.len() > MAX_LIST_ENTRIES {
            return Err(Refusal::malformed(
                "the names list holds 0 to 1,024 entries",
            ));
        }
        let mut places: Vec<(String, &Scope)> = entries
            .iter()
            .flat_map(|e| e.scopes.iter().map(|scope| (e.reference.key(), scope)))
            .collect();
        places.sort_unstable();
        if places.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Refusal::malformed(
                "two names-list entries with the same ref share a scope",
            ));
        }
        // By `ref`, an entry with scopes before one with none.
        let mut unscoped: Vec<(String, bool)> = entries
            .iter()
            .map(|e| (e.reference.key(), e.scopes.is_empty()))
            .collect();
        unscoped.sort_unstable();
        if unscoped
            .windows(2)
            .any(|pair| pair[0].0 == pair[1].0 && pair[1].1)
        {
            return Err(Refusal::malformed(
                "a names-list entry with no scope is its ref's only entry",
            ));
        }
        // By the name agents see, each server once.
        let servers: BTreeSet<(String, String)> = entries
            .iter()
            .filter_map(|e| {
                let name = mcp::server_name(&e.reference)?;
                Some((mcp::agent_name(name), e.reference.key()))
            })
            .collect();
        let names: BTreeSet<&String> = servers.iter().map(|(name, _)| name).collect();
        if names.len() != servers.len() {
            return Err(Refusal::malformed(
                "two MCP servers have the same name for agents",
            ));
        }
        if defaults.len() > MAX_DEFAULTS {
            return Err(Refusal::malformed("the names list holds 0 to 256 defaults"));
        }
        for default in &defaults {
            let listed = entries
                .iter()
                .any(|e| e.reference.same(&default.reference) && e.of_service(&default.service));
            if !listed {
                return Err(Refusal::malformed(
                    "a default's ref is an entry's of its service",
                ));
            }
        }
        let mut targets: Vec<(String, Option<&str>)> = defaults
            .iter()
            .map(|d| (d.service.to_ascii_lowercase(), d.group_id.as_deref()))
            .collect();
        targets.sort_unstable();
        if targets.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Refusal::malformed(
                "two defaults are for the same service and group",
            ));
        }
        Ok(NamesList { entries, defaults })
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn defaults(&self) -> &[DefaultFor] {
        &self.defaults
    }

    /// The entry that lists `reference` in `scope`.
    pub fn entry(&self, reference: &Reference, scope: &Scope) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|e| e.reference.same(reference) && e.scopes.contains(scope))
    }

    /// "A word with no `:` is a named value when the list has that name,
    /// else a service."
    pub fn has_name(&self, word: &str) -> bool {
        Reference::parse(word).is_ok_and(|reference| {
            reference.kind() == RefKind::Value
                && self.entries.iter().any(|e| e.reference.same(&reference))
        })
    }

    /// What `service` alone means by the list, for a session of
    /// `group_id` (none: a session in no group).
    pub fn service_alone(&self, service: &str, group_id: Option<&str>) -> ServiceAlone<'_> {
        let default = |group: Option<&str>| {
            self.defaults
                .iter()
                .find(|d| d.service.eq_ignore_ascii_case(service) && d.group_id.as_deref() == group)
                .map(|d| &d.reference)
        };
        let mut credentials: Vec<&Reference> = Vec::new();
        for entry in self.entries.iter().filter(|e| e.of_service(service)) {
            if !credentials.iter().any(|seen| seen.same(&entry.reference)) {
                credentials.push(&entry.reference);
            }
        }
        ServiceAlone {
            group_default: group_id.and_then(|id| default(Some(id))),
            default: default(None),
            credentials,
        }
    }

    pub(super) fn read(entries: &Json, defaults: &Json) -> CredResult<NamesList> {
        let (Json::Array(entries), Json::Array(defaults)) = (entries, defaults) else {
            return Err(Refusal::malformed(
                "the names list's entries and defaults are arrays",
            ));
        };
        if entries.len() > MAX_LIST_ENTRIES {
            return Err(Refusal::malformed(
                "the names list holds 0 to 1,024 entries",
            ));
        }
        if defaults.len() > MAX_DEFAULTS {
            return Err(Refusal::malformed("the names list holds 0 to 256 defaults"));
        }
        let entries = entries.iter().map(read_entry).collect::<CredResult<_>>()?;
        let defaults = defaults
            .iter()
            .map(read_default)
            .collect::<CredResult<_>>()?;
        NamesList::new(entries, defaults)
    }

    pub(super) fn write(&self, out: &mut dyn Sink) {
        out.raw("\"entries\":[");
        for (i, entry) in self.entries.iter().enumerate() {
            if i > 0 {
                out.raw(",");
            }
            out.raw("{\"ref\":");
            out.string(entry.reference.as_str());
            if let Some(service) = &entry.service {
                out.raw(",\"service\":");
                out.string(service);
            }
            out.raw(",\"description\":");
            out.string(&entry.description);
            out.raw(",");
            write_scopes(&entry.scopes, out);
            out.raw("}");
        }
        out.raw("],\"defaults\":[");
        for (i, default) in self.defaults.iter().enumerate() {
            if i > 0 {
                out.raw(",");
            }
            out.raw("{\"service\":");
            out.string(&default.service);
            out.raw(",\"ref\":");
            out.string(default.reference.as_str());
            if let Some(id) = &default.group_id {
                out.raw(",\"group_id\":");
                out.string(id);
            }
            out.raw("}");
        }
        out.raw("]");
    }
}

/// The `scopes` member of an entry, of this list or of the agent tools.
pub(super) fn write_scopes(scopes: &[Scope], out: &mut dyn Sink) {
    out.raw("\"scopes\":[");
    for (i, scope) in scopes.iter().enumerate() {
        if i > 0 {
            out.raw(",");
        }
        out.raw("{\"scope\":");
        out.string(scope.kind());
        if let Some(id) = scope.id() {
            out.raw(",\"id\":");
            out.string(id);
        }
        out.raw("}");
    }
    out.raw("]");
}

/// One scope as [`write_scopes`] writes it, or none.
pub(super) fn read_scope(json: &Json) -> Option<Scope> {
    let ([kind], [id]) = json.members(["scope"], ["id"])?;
    let id = match id {
        Some(id) => Some(id.as_str()?),
        None => None,
    };
    Scope::of(kind.as_str()?, id).ok()
}

/// Whether every scope is there once.
pub(super) fn each_once(scopes: &[Scope]) -> bool {
    scopes.iter().collect::<BTreeSet<_>>().len() == scopes.len()
}

fn read_entry(json: &Json) -> CredResult<Entry> {
    let shape = || {
        Refusal::malformed(
            "a names-list entry has ref, description, scopes and, on a named value, service",
        )
    };
    let ([reference, description, scopes], [service]) = json
        .members(["ref", "description", "scopes"], ["service"])
        .ok_or_else(shape)?;
    let (Some(reference), Some(description), Json::Array(scopes)) =
        (reference.as_str(), description.as_str(), scopes)
    else {
        return Err(shape());
    };
    let service = match service {
        Some(service) => Some(service.as_str().ok_or_else(shape)?),
        None => None,
    };
    let reference = Reference::parse(reference).map_err(|_| {
        Refusal::malformed(
            "a names-list entry's ref is a named value's or a connection's reference",
        )
    })?;
    if scopes.len() > MAX_ENTRY_SCOPES {
        return Err(Refusal::malformed(
            "a names-list entry's scopes are 0 to 64, each once",
        ));
    }
    let scopes = scopes
        .iter()
        .map(|scope| {
            read_scope(scope)
                .ok_or_else(|| Refusal::malformed("a names-list entry's scope isn't a scope"))
        })
        .collect::<CredResult<_>>()?;
    Entry::new(reference, service, description, scopes)
}

fn read_default(json: &Json) -> CredResult<DefaultFor> {
    let shape = || Refusal::malformed("a default has service, ref and, for one group, group_id");
    let ([service, reference], [group_id]) = json
        .members(["service", "ref"], ["group_id"])
        .ok_or_else(shape)?;
    let (Some(service), Some(reference)) = (service.as_str(), reference.as_str()) else {
        return Err(shape());
    };
    let group_id = match group_id {
        Some(id) => Some(id.as_str().ok_or_else(shape)?),
        None => None,
    };
    let reference = Reference::parse(reference)
        .map_err(|_| Refusal::malformed("a default's ref is an entry's of its service"))?;
    DefaultFor::new(service, reference, group_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: &str = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3";
    const OTHER: &str = "9b2e4c10-5a6f-4d3e-8c7b-1f0a2b3c4d5e";

    fn r(text: &str) -> Reference {
        Reference::parse(text).unwrap()
    }

    fn entry(reference: &str, service: Option<&str>, scopes: Vec<Scope>) -> Entry {
        Entry::new(r(reference), service, "", scopes).unwrap()
    }

    fn group(id: &str) -> Scope {
        Scope::group(id).unwrap()
    }

    #[test]
    fn an_entry_follows_the_table() {
        let global = vec![Scope::Global];
        assert!(Entry::new(r("NAME"), None, "", global.clone()).is_ok());
        assert!(Entry::new(r("NAME"), Some("Fish Audio"), "Voices", global.clone()).is_ok());
        assert!(Entry::new(r("Agora:dev"), None, "", vec![Scope::Global, group(GROUP)]).is_ok());
        for (refused, reason) in [
            (
                Entry::new(r("atem.names"), None, "", global.clone()),
                "a names-list entry's ref is a named value's or a connection's reference",
            ),
            (
                Entry::new(r("Agora:dev"), Some("Agora"), "", global.clone()),
                "a names-list entry's service is on a named value only, by the service rule",
            ),
            (
                Entry::new(r("NAME"), Some(" Fish"), "", global.clone()),
                "a names-list entry's service is on a named value only, by the service rule",
            ),
            (
                Entry::new(r("NAME"), None, "a\u{7}b", global.clone()),
                "a description is 0 to 256 bytes with no control or format character",
            ),
            (
                Entry::new(r("NAME"), None, "a\u{200b}b", global.clone()),
                "a description is 0 to 256 bytes with no control or format character",
            ),
            (
                Entry::new(r("NAME"), None, &"d".repeat(257), global.clone()),
                "a description is 0 to 256 bytes with no control or format character",
            ),
            (
                Entry::new(r("NAME"), None, "", vec![]),
                "a named value is in one scope",
            ),
            (
                Entry::new(r("Agora:dev"), None, "", vec![Scope::Global, Scope::Global]),
                "a names-list entry's scopes are 0 to 64, each once",
            ),
            (
                Entry::new(r("Agora:dev"), None, "", vec![Scope::Global; 65]),
                "a names-list entry's scopes are 0 to 64, each once",
            ),
            (
                Entry::new(r("NAME"), None, "", vec![Scope::Global, group(GROUP)]),
                "a named value is in one scope",
            ),
        ] {
            let refused = refused.unwrap_err();
            assert_eq!(
                (refused.code(), refused.reason.as_str()),
                ("malformed", reason)
            );
        }
        assert!(Entry::new(r("NAME"), None, &"d".repeat(256), global).is_ok());
        // A connection with no scope: listed, with no row anywhere.
        let ticked = Entry::new(r("Agora:dev"), None, "Test calls", vec![]).unwrap();
        assert!(ticked.scopes().is_empty());
    }

    #[test]
    fn a_list_follows_the_table_across_its_entries() {
        // Copy To: the same name in two scopes, an entry each.
        let copies = vec![
            entry("NAME", None, vec![Scope::Global]),
            entry("name", None, vec![group(GROUP)]),
        ];
        assert!(NamesList::new(copies, vec![]).is_ok());
        let shared = vec![
            entry("NAME", None, vec![Scope::Global]),
            entry("name", None, vec![Scope::Global]),
        ];
        assert_eq!(
            NamesList::new(shared, vec![]).unwrap_err().reason,
            "two names-list entries with the same ref share a scope"
        );
        // An entry with no scope is its connection's only entry.
        let ticked = vec![
            entry("Agora:dev", None, vec![]),
            entry("Agora:prod", None, vec![Scope::Global]),
        ];
        let list = NamesList::new(ticked, vec![]).unwrap();
        assert_eq!(list.entry(&r("Agora:dev"), &Scope::Global), None);
        for beside in [vec![], vec![Scope::Global]] {
            for first in [true, false] {
                let mut entries = vec![
                    entry("Agora:dev", None, vec![]),
                    entry("agora:dev", None, beside.clone()),
                ];
                if !first {
                    entries.reverse();
                }
                assert_eq!(
                    NamesList::new(entries, vec![]).unwrap_err().reason,
                    "a names-list entry with no scope is its ref's only entry"
                );
            }
        }
        let entries = || {
            vec![
                entry("Agora:dev", None, vec![Scope::Global]),
                entry("FISH", Some("Fish Audio"), vec![Scope::Global]),
                entry("PLAIN", None, vec![Scope::Global]),
            ]
        };
        let default = |service: &str, reference: &str, group: Option<&str>| {
            DefaultFor::new(service, r(reference), group).unwrap()
        };
        assert!(
            NamesList::new(
                entries(),
                vec![
                    default("Agora", "agora:dev", None),
                    default("agora", "Agora:dev", Some(GROUP)),
                    default("Agora", "Agora:dev", Some(OTHER)),
                    default("fish audio", "FISH", None),
                ]
            )
            .is_ok()
        );
        for (defaults, reason) in [
            (
                vec![default("Agora", "Agora:prod", None)],
                "a default's ref is an entry's of its service",
            ),
            (
                vec![default("Agora", "FISH", None)],
                "a default's ref is an entry's of its service",
            ),
            (
                vec![default("Fish Audio", "PLAIN", None)],
                "a default's ref is an entry's of its service",
            ),
            (
                vec![
                    default("Agora", "Agora:dev", None),
                    default("AGORA", "Agora:dev", None),
                ],
                "two defaults are for the same service and group",
            ),
            (
                vec![
                    default("Agora", "Agora:dev", Some(GROUP)),
                    default("Agora", "Agora:dev", Some(GROUP)),
                ],
                "two defaults are for the same service and group",
            ),
        ] {
            assert_eq!(
                NamesList::new(entries(), defaults).unwrap_err().reason,
                reason
            );
        }
        assert_eq!(
            DefaultFor::new("Agora", r("Agora:dev"), Some("not-a-uuid"))
                .unwrap_err()
                .reason,
            "a default's group_id is a lowercase UUID v4"
        );
        assert_eq!(
            DefaultFor::new("-Agora", r("Agora:dev"), None)
                .unwrap_err()
                .reason,
            "a default's service is outside the service rule"
        );
    }

    #[test]
    fn a_service_alone_is_its_default_or_its_one_credential() {
        let list = NamesList::new(
            vec![
                entry("Agora:dev", None, vec![Scope::Global, group(GROUP)]),
                entry("Agora:prod", None, vec![group(OTHER)]),
                entry("FISH", Some("Fish Audio"), vec![Scope::Global]),
                entry("fish", Some("Fish Audio"), vec![group(GROUP)]),
                entry("PLAIN", None, vec![Scope::Global]),
            ],
            vec![
                DefaultFor::new("Agora", r("Agora:dev"), None).unwrap(),
                DefaultFor::new("Agora", r("Agora:prod"), Some(OTHER)).unwrap(),
            ],
        )
        .unwrap();
        let agora = list.service_alone("agora", Some(OTHER));
        assert_eq!(agora.group_default, Some(&r("Agora:prod")));
        assert_eq!(agora.default, Some(&r("Agora:dev")));
        assert_eq!(agora.credentials, [&r("Agora:dev"), &r("Agora:prod")]);
        assert_eq!(agora.only(), None);
        let agora = list.service_alone("Agora", Some(GROUP));
        assert_eq!(agora.group_default, None);
        assert_eq!(agora.default, Some(&r("Agora:dev")));
        assert_eq!(list.service_alone("Agora", None).group_default, None);
        // One reference in two scopes is one choice.
        let fish = list.service_alone("Fish Audio", None);
        assert_eq!((fish.group_default, fish.default), (None, None));
        assert_eq!(fish.only(), Some(&r("FISH")));
        let none = list.service_alone("OpenRouter", None);
        assert!(none.credentials.is_empty());
        assert_eq!(none.only(), None);
        // A connection with no scope is a credential in the list: a choice,
        // and a default's target.
        let ticked = NamesList::new(
            vec![entry("OpenRouter:work", None, vec![])],
            vec![DefaultFor::new("OpenRouter", r("OpenRouter:work"), None).unwrap()],
        )
        .unwrap();
        let router = ticked.service_alone("OpenRouter", None);
        assert_eq!(router.default, Some(&r("OpenRouter:work")));
        assert_eq!(router.only(), Some(&r("OpenRouter:work")));
        // A word with no `:`.
        assert!(list.has_name("plain"));
        assert!(list.has_name("FISH"));
        assert!(!list.has_name("Agora"));
        assert!(!list.has_name("Agora:dev"));
        assert!(!list.has_name("atem.names"));
        assert!(!list.has_name("not a name"));
        assert!(!NamesList::empty().has_name("PLAIN"));
    }
}
