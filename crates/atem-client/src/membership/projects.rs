//! Projects (designs/projects.md §2, §6, §10): the `project_set` and
//! `project_remove` entries of the device list, the project state that
//! follows from them on a verifier, their typed builders, and the address a
//! manager's app makes from a name.
//!
//! A project is the state its newest `project_set` gives it: an id that
//! never changes, a name, an address, the hosts in it, whether those hosts
//! may message each other, and the digest of its repos document. It is a
//! device-list entry signed by a native manager, so it shares the log's
//! signing, carriage, durable head, deferred entries, fences and freeze
//! rules (§R9.2–§R9.5).
//!
//! **Live.** A project is live from its first `project_set` to its
//! `project_remove`. A removed id is never set again; its address is free.
//!
//! **Hosts.** Every listed host is a current host when the entry is
//! verified. A `remove_host` takes the host out of every live project at
//! once, so a live project's `hosts` are always current hosts. A newer
//! `add_host` of a current host (it paired again) changes no project; a
//! host added after its removal is in no project until a `project_set`
//! lists it.
//!
//! **Messaging** ([`Membership::messaging_projects`]). Two hosts may send
//! each other messages and tasks when both are in one live project whose
//! `messaging` is `true`. Nothing else grants it.
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::encoding::Hash32;
use crate::session::wire::is_uuid_v4;

use super::draft::verified;
use super::entry::{Action, id_ok, only_fields};
use super::{Invalid, Membership};

/// A project's `name` is at most this many bytes of UTF-8.
pub const MAX_PROJECT_NAME_BYTES: usize = 256;
/// A project's `address` is at most this many characters.
pub const MAX_PROJECT_ADDRESS: usize = 32;
/// A project lists at most this many hosts (as many as a log holds).
pub const MAX_PROJECT_HOSTS: usize = 64;
/// A list holds at most this many live projects.
pub const MAX_PROJECTS: usize = 64;
/// No project has this address, in any ASCII case: the word addresses the
/// people in Astation.
pub const RESERVED_ADDRESS: &str = "astation";
/// The address made from a name that keeps no character.
pub const DEFAULT_ADDRESS: &str = "project";

/// A project as a `project_set` signs it, and as a verifier holds it: its
/// whole state. `hosts` is a set (sorted by bytes, no duplicates, §R9.2
/// "Arrays"), as every parsed entry and [`project_set`] hold it; on a
/// verifier it names the hosts in the project now (a `remove_host` since
/// took its host out).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    /// UUID v4, lowercase. It never changes.
    pub id: String,
    pub name: String,
    pub address: String,
    pub hosts: Vec<String>,
    /// Whether the project's hosts may message each other.
    pub messaging: bool,
    /// The SHA-256 of the repos document's exact bytes; `None`: the project
    /// has no repos.
    pub repos_hash: Option<Hash32>,
}

impl Project {
    /// The `project` object, `hosts` as held.
    pub fn to_json(&self) -> Value {
        let mut object = Map::new();
        object.insert("id".into(), json!(self.id));
        object.insert("name".into(), json!(self.name));
        object.insert("address".into(), json!(self.address));
        object.insert("hosts".into(), json!(self.hosts));
        object.insert("messaging".into(), json!(self.messaging));
        if let Some(repos_hash) = &self.repos_hash {
            object.insert("repos_hash".into(), json!(repos_hash.to_hex()));
        }
        Value::Object(object)
    }

    /// The rules of the `project` object alone (the signed-object parse
    /// already checked that `hosts` is a canonical set): exactly its six
    /// fields, each as designs/projects.md §2's table says. A field it
    /// doesn't have is `unknown_field`, as everywhere in a signed body;
    /// anything else is `bad_project`. Whether the id was removed, each
    /// host is current and the address is free is the chain's rule.
    pub(super) fn parse(value: &Value) -> Result<Project, Invalid> {
        let object = value.as_object().ok_or(Invalid::BadProject)?;
        only_fields(
            object,
            &["id", "name", "address", "hosts", "messaging", "repos_hash"],
        )?;
        let text = |name: &str, ok: &dyn Fn(&str) -> bool| {
            object
                .get(name)
                .and_then(Value::as_str)
                .filter(|text| ok(text))
                .map(str::to_owned)
                .ok_or(Invalid::BadProject)
        };
        let id = text("id", &is_uuid_v4)?;
        let name = text("name", &project_name_ok)?;
        let address = text("address", &project_address_ok)?;
        let hosts = object
            .get("hosts")
            .and_then(Value::as_array)
            .ok_or(Invalid::BadProject)?
            .iter()
            .map(|host| host.as_str().filter(|h| id_ok(h)).map(str::to_owned))
            .collect::<Option<Vec<_>>>()
            .filter(|hosts| hosts.len() <= MAX_PROJECT_HOSTS)
            .ok_or(Invalid::BadProject)?;
        let messaging = object
            .get("messaging")
            .and_then(Value::as_bool)
            .ok_or(Invalid::BadProject)?;
        let repos_hash = object
            .get("repos_hash")
            .map(|hash| {
                hash.as_str()
                    .and_then(|hex| Hash32::from_hex(hex).ok())
                    .ok_or(Invalid::BadProject)
            })
            .transpose()?;
        Ok(Project {
            id,
            name,
            address,
            hosts,
            messaging,
            repos_hash,
        })
    }
}

/// A project's `id`: a lowercase UUID v4.
pub fn project_id_ok(id: &str) -> bool {
    is_uuid_v4(id)
}

/// A `project_remove`'s `project_id`, or `bad_project`.
pub(super) fn project_id(value: &Value) -> Result<String, Invalid> {
    value
        .as_str()
        .filter(|id| project_id_ok(id))
        .map(str::to_owned)
        .ok_or(Invalid::BadProject)
}

/// A project's `name`: 1 to 256 bytes of UTF-8 with no control character
/// (U+0000 to U+001F, U+007F to U+009F). Nothing more: the verdict must not
/// depend on a Unicode version. The apps apply the display-name rule
/// ([`crate::identity::DisplayName`]) before they sign a name and when they
/// show one.
pub fn project_name_ok(name: &str) -> bool {
    (1..=MAX_PROJECT_NAME_BYTES).contains(&name.len())
        && !name
            .chars()
            .any(|c| matches!(c, '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}'))
}

/// A project's `address`: 1 to 32 of `[A-Za-z0-9-]`, and not `astation` in
/// any ASCII case. That no other live project has it is the chain's rule.
pub fn project_address_ok(address: &str) -> bool {
    (1..=MAX_PROJECT_ADDRESS).contains(&address.len())
        && address
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !address.eq_ignore_ascii_case(RESERVED_ADDRESS)
}

/// The projects at a chain position (part of the derived state: a pure
/// function of the entries, replayed like the rest): the live ones by id,
/// and every id a `project_remove` ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Projects {
    live: BTreeMap<String, Project>,
    removed: BTreeSet<String>,
}

impl Projects {
    /// The chain's rules for a `project_set`, in designs/projects.md §2's
    /// order: its id isn't a removed project's (`project_removed`), every
    /// listed host is current (`not_a_host`), no other live project has its
    /// address (`address_taken`), and at most [`MAX_PROJECTS`] are live
    /// after it (`too_many_projects`).
    pub(super) fn check_set(
        &self,
        project: &Project,
        current_host: impl Fn(&str) -> bool,
    ) -> Result<(), Invalid> {
        if self.removed.contains(&project.id) {
            return Err(Invalid::ProjectRemoved);
        }
        if !project.hosts.iter().all(|host| current_host(host)) {
            return Err(Invalid::NotAHost);
        }
        if self.address_taken(&project.address, Some(&project.id)) {
            return Err(Invalid::AddressTaken);
        }
        if !self.live.contains_key(&project.id) && self.live.len() >= MAX_PROJECTS {
            return Err(Invalid::TooManyProjects);
        }
        Ok(())
    }

    /// The chain's rule for a `project_remove`: its id names a live project
    /// (`not_a_project`).
    pub(super) fn check_remove(&self, project_id: &str) -> Result<(), Invalid> {
        if self.live.contains_key(project_id) {
            Ok(())
        } else {
            Err(Invalid::NotAProject)
        }
    }

    /// `project_set`: the project's whole new state.
    pub(super) fn set(&mut self, project: &Project) {
        self.live.insert(project.id.clone(), project.clone());
    }

    /// `project_remove`: no longer live, its address free, its id never set
    /// again.
    pub(super) fn remove(&mut self, project_id: &str) {
        if self.live.remove(project_id).is_some() {
            self.removed.insert(project_id.to_owned());
        }
    }

    /// `remove_host`: out of every live project at once; only a later
    /// `project_set` that lists it brings it back.
    pub(super) fn host_removed(&mut self, host_id: &str) {
        for project in self.live.values_mut() {
            project.hosts.retain(|host| host != host_id);
        }
    }

    /// Whether a live project other than `except` has `address`, ignoring
    /// ASCII case.
    fn address_taken(&self, address: &str, except: Option<&str>) -> bool {
        self.live
            .values()
            .any(|p| Some(p.id.as_str()) != except && p.address.eq_ignore_ascii_case(address))
    }

    fn live(&self) -> impl Iterator<Item = &Project> {
        self.live.values()
    }

    fn project(&self, project_id: &str) -> Option<&Project> {
        self.live.get(project_id)
    }

    fn by_address(&self, address: &str) -> Option<&Project> {
        self.live
            .values()
            .find(|p| p.address.eq_ignore_ascii_case(address))
    }

    fn of_host(&self, host_id: &str) -> Vec<&Project> {
        self.live
            .values()
            .filter(|p| p.hosts.iter().any(|host| host == host_id))
            .collect()
    }

    fn messaging(&self, a: &str, b: &str) -> Vec<&Project> {
        if a == b {
            return Vec::new();
        }
        self.live
            .values()
            .filter(|p| {
                p.messaging
                    && p.hosts.iter().any(|host| host == a)
                    && p.hosts.iter().any(|host| host == b)
            })
            .collect()
    }
}

/// The project state of a verified list, at its head ([`Membership`]) or as
/// of one of its entries ([`super::ListAsOf`]): one definition for both.
macro_rules! project_queries {
    ($list:ty) => {
        impl $list {
            /// The live projects, by id, each as it stands: its newest
            /// `project_set`'s state, without the hosts removed since.
            pub fn projects(&self) -> impl Iterator<Item = &Project> {
                self.derived.projects.live()
            }

            /// The live project `project_id`.
            pub fn project(&self, project_id: &str) -> Option<&Project> {
                self.derived.projects.project(project_id)
            }

            /// The live project with `address`, ignoring ASCII case.
            pub fn project_by_address(&self, address: &str) -> Option<&Project> {
                self.derived.projects.by_address(address)
            }

            /// Whether a `project_remove` ended `project_id` (its id is
            /// never set again).
            pub fn project_removed(&self, project_id: &str) -> bool {
                self.derived.projects.removed.contains(project_id)
            }

            /// The live projects `host_id` is in, by id.
            pub fn host_projects(&self, host_id: &str) -> Vec<&Project> {
                self.derived.projects.of_host(host_id)
            }

            /// The projects under which `a` and `b` may send each other
            /// messages and tasks (designs/projects.md §6): the live ones
            /// whose `messaging` is `true` and that hold both, by id. Empty
            /// when `a` is `b`. A live project's hosts are current hosts,
            /// so no removed host is ever in one.
            pub fn messaging_projects(&self, a: &str, b: &str) -> Vec<&Project> {
                self.derived.projects.messaging(a, b)
            }

            /// Whether `a` and `b` may message each other: some project of
            /// [`messaging_projects`](Self::messaging_projects).
            pub fn may_message(&self, a: &str, b: &str) -> bool {
                !self.derived.projects.messaging(a, b).is_empty()
            }
        }
    };
}

project_queries!(Membership);
project_queries!(super::ListAsOf);

impl Membership {
    /// An address for a project named `name` that no live project of this
    /// list has ([`address_from_name`]).
    pub fn project_address(&self, name: &str) -> String {
        address_from_name(name, self.projects().map(|p| p.address.as_str()))
    }
}

/// A `project_set` of `project`, as the verifier parses it (its shape only;
/// that its id wasn't removed, each host is current and its address is free
/// is checked against the chain). `hosts` is a set: any order, duplicates
/// collapse. `signed_at` is the time the manager signs it (display only).
pub fn project_set(mut project: Project, signed_at: u64) -> Result<Action, Invalid> {
    let hosts: BTreeSet<String> = std::mem::take(&mut project.hosts).into_iter().collect();
    project.hosts = hosts.into_iter().collect();
    verified(Action::ProjectSet { project }, signed_at)
}

/// A `project_remove` of `project_id`, as the verifier parses it (that the
/// id names a live project is checked against the chain).
pub fn project_remove(project_id: &str, signed_at: u64) -> Result<Action, Invalid> {
    verified(
        Action::ProjectRemove {
            project_id: project_id.to_owned(),
        },
        signed_at,
    )
}

/// The address a manager's app gives a project named `name`: its ASCII
/// letters and digits kept as written, every other run of characters one
/// `-`, no `-` at either end, cut to 32 characters ([`DEFAULT_ADDRESS`]
/// when nothing is left). When that is one of `taken` (the addresses of the
/// list's live projects, compared ignoring ASCII case) or is `astation`, the
/// first free of `<address>-2`, `<address>-3`, …, the address cut so that
/// each stays within 32 characters. The verifier checks only the address
/// rule ([`project_address_ok`]); this is the apps' one way to make one.
pub fn address_from_name<'a>(name: &str, taken: impl IntoIterator<Item = &'a str>) -> String {
    let taken: BTreeSet<String> = taken
        .into_iter()
        .map(str::to_ascii_lowercase)
        .chain([RESERVED_ADDRESS.to_owned()])
        .collect();
    let mut base = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            base.push(c);
        } else if !base.is_empty() && !base.ends_with('-') {
            base.push('-');
        }
    }
    let mut base = cut(&base, MAX_PROJECT_ADDRESS).to_owned();
    if base.is_empty() {
        base = DEFAULT_ADDRESS.to_owned();
    }
    if !taken.contains(&base.to_ascii_lowercase()) {
        return base;
    }
    // At most `taken.len()` candidates are taken, so one of the first
    // `taken.len() + 1` is free.
    (2u64..)
        .map(|n| {
            let suffix = format!("-{n}");
            format!("{}{suffix}", cut(&base, MAX_PROJECT_ADDRESS - suffix.len()))
        })
        .find(|candidate| !taken.contains(&candidate.to_ascii_lowercase()))
        .expect("a free address exists")
}

/// The first `max` characters of an ASCII `address`, without a `-` at the
/// end.
fn cut(address: &str, max: usize) -> &str {
    address[..address.len().min(max)].trim_end_matches('-')
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3";
    const ID2: &str = "0d9b7f3e-2a4c-4e61-8b5d-6c1f0a9e7d24";

    fn project(id: &str, address: &str, hosts: &[&str]) -> Project {
        Project {
            id: id.into(),
            name: "Truck and Genie".into(),
            address: address.into(),
            hosts: hosts.iter().map(|h| h.to_string()).collect(),
            messaging: true,
            repos_hash: None,
        }
    }

    #[test]
    fn name_bounds() {
        assert!(project_name_ok("a"));
        assert!(project_name_ok("Truck and Genie"));
        assert!(project_name_ok("卡车 🚚"));
        assert!(project_name_ok(&"a".repeat(MAX_PROJECT_NAME_BYTES)));
        assert!(!project_name_ok(&"a".repeat(MAX_PROJECT_NAME_BYTES + 1)));
        // Bytes, not characters: 86 three-byte characters are 258 bytes.
        assert!(project_name_ok(&"卡".repeat(85)));
        assert!(!project_name_ok(&"卡".repeat(86)));
        assert!(!project_name_ok(""));
        for bad in ["a\u{0}", "a\nb", "\u{1f}", "a\u{7f}", "a\u{80}", "\u{9f}b"] {
            assert!(!project_name_ok(bad), "{bad:?}");
        }
        // The first characters past each control range are fine.
        assert!(project_name_ok("\u{20}"));
        assert!(project_name_ok("\u{7e}\u{a0}"));
    }

    #[test]
    fn address_bounds() {
        for ok in [
            "a",
            "truck-genie",
            "Truck-Genie",
            "-",
            "9",
            "astation-2",
            "astationx",
        ] {
            assert!(project_address_ok(ok), "{ok}");
        }
        assert!(project_address_ok(&"a".repeat(MAX_PROJECT_ADDRESS)));
        assert!(!project_address_ok(&"a".repeat(MAX_PROJECT_ADDRESS + 1)));
        for bad in [
            "", "a_b", "a.b", "a b", "é", "astation", "Astation", "ASTATION",
        ] {
            assert!(!project_address_ok(bad), "{bad}");
        }
    }

    #[test]
    fn a_project_object_reads_exactly_its_fields() {
        let good = json!({"id": ID, "name": "n", "address": "a", "hosts": [], "messaging": false});
        let parsed = Project::parse(&good).unwrap();
        assert_eq!(parsed.repos_hash, None);
        assert_eq!(parsed.to_json(), good);
        let mut with_hash = good.clone();
        with_hash["repos_hash"] = json!("ab".repeat(32));
        assert_eq!(Project::parse(&with_hash).unwrap().to_json(), with_hash);

        let mut unknown = good.clone();
        unknown["ops"] = json!("launch");
        assert_eq!(Project::parse(&unknown), Err(Invalid::UnknownField));
        assert_eq!(Project::parse(&json!("p")), Err(Invalid::BadProject));
        for (field, bad) in [
            ("id", json!("3F0C9A52-7D1E-4B8A-9C46-2E5D8F71A0B3")),
            ("id", json!("3f0c9a52-7d1e-5b8a-9c46-2e5d8f71a0b3")),
            ("id", json!(7)),
            ("name", json!("")),
            ("name", json!("a\u{7}")),
            ("address", json!("astation")),
            ("address", json!("a b")),
            ("hosts", json!("host-a")),
            ("hosts", json!(["host a"])),
            (
                "hosts",
                json!((0..65).map(|i| format!("host-{i:02}")).collect::<Vec<_>>()),
            ),
            ("messaging", json!("true")),
            ("repos_hash", json!("AB".repeat(32))),
            ("repos_hash", json!("ab".repeat(31))),
        ] {
            let mut body = good.clone();
            body[field] = bad.clone();
            assert_eq!(
                Project::parse(&body),
                Err(Invalid::BadProject),
                "{field} {bad}"
            );
        }
        for field in ["id", "name", "address", "hosts", "messaging"] {
            let mut body = good.clone();
            body.as_object_mut().unwrap().remove(field);
            assert_eq!(Project::parse(&body), Err(Invalid::BadProject), "{field}");
        }
    }

    #[test]
    fn the_chain_rules_come_in_their_order() {
        let mut projects = Projects::default();
        let current = |host: &str| host != "gone";
        projects.set(&project(ID, "one", &["a", "b"]));
        projects.set(&project(ID2, "two", &[]));
        projects.remove(ID2);

        // Each adjacent pair: the earlier rule's detail wins.
        let removed_and_not_a_host = project(ID2, "one", &["gone"]);
        assert_eq!(
            projects.check_set(&removed_and_not_a_host, current),
            Err(Invalid::ProjectRemoved)
        );
        let not_a_host_and_taken = project(&ID.replace('3', "4"), "ONE", &["gone"]);
        assert_eq!(
            projects.check_set(&not_a_host_and_taken, current),
            Err(Invalid::NotAHost)
        );
        let mut full = Projects::default();
        for n in 0..MAX_PROJECTS {
            let id = format!("00000000-0000-4000-8000-{n:012}");
            full.set(&project(&id, &format!("p{n}"), &[]));
        }
        let taken_and_too_many = project(ID, "P7", &[]);
        assert_eq!(
            full.check_set(&taken_and_too_many, current),
            Err(Invalid::AddressTaken)
        );
        assert_eq!(
            full.check_set(&project(ID, "free", &[]), current),
            Err(Invalid::TooManyProjects)
        );
        // A live id's new state adds no project, and keeps its own address.
        let seventh = "00000000-0000-4000-8000-000000000007";
        assert_eq!(
            full.check_set(&project(seventh, "P7", &[]), current),
            Ok(())
        );
        assert_eq!(
            full.check_set(&project(seventh, "p8", &[]), current),
            Err(Invalid::AddressTaken)
        );

        // A removed project's address is free again; its id is not.
        assert_eq!(
            projects.check_set(&project(&ID.replace('3', "4"), "two", &[]), current),
            Ok(())
        );
        assert_eq!(projects.check_remove(ID2), Err(Invalid::NotAProject));
        assert_eq!(projects.check_remove(ID), Ok(()));
    }

    #[test]
    fn a_removed_host_leaves_every_project_and_returns_only_with_a_set() {
        let mut projects = Projects::default();
        projects.set(&project(ID, "one", &["a", "b", "c"]));
        projects.set(&project(ID2, "two", &["c"]));
        projects.host_removed("c");
        projects.host_removed("z");
        assert_eq!(projects.project(ID).unwrap().hosts, ["a", "b"]);
        // A project left with no hosts stays live.
        assert!(projects.project(ID2).unwrap().hosts.is_empty());
        assert_eq!(projects.live().count(), 2);
        projects.set(&project(ID, "one", &["a", "c"]));
        assert_eq!(projects.project(ID).unwrap().hosts, ["a", "c"]);
        assert_eq!(projects.of_host("c").len(), 1);
    }

    #[test]
    fn messaging_needs_one_live_project_with_messaging_holding_both() {
        let mut projects = Projects::default();
        let mut quiet = project(ID, "quiet", &["a", "b"]);
        quiet.messaging = false;
        projects.set(&quiet);
        assert!(projects.messaging("a", "b").is_empty());
        projects.set(&project(ID2, "loud", &["b", "c"]));
        assert!(projects.messaging("a", "b").is_empty());
        assert!(projects.messaging("a", "c").is_empty());
        assert_eq!(projects.messaging("b", "c").len(), 1);
        assert_eq!(projects.messaging("c", "b")[0].id, ID2);
        assert!(projects.messaging("b", "b").is_empty());
        projects.remove(ID2);
        assert!(projects.messaging("b", "c").is_empty());
    }

    #[test]
    fn an_address_is_made_from_a_name() {
        let none: [&str; 0] = [];
        for (name, address) in [
            ("Truck and Genie", "Truck-and-Genie"),
            ("  atem / v0.20  ", "atem-v0-20"),
            ("卡车", "project"),
            ("", "project"),
            ("---", "project"),
            ("a--b__c", "a-b-c"),
            ("卡车 truck 🚚", "truck"),
            ("astation", "astation-2"),
            ("AStation", "AStation-2"),
        ] {
            assert_eq!(address_from_name(name, none), address, "{name:?}");
            assert!(project_address_ok(&address_from_name(name, none)));
        }
        // Cut to 32, and no `-` left at the cut.
        let long = "abcdefghijklmnopqrstuvwxyz01234 6789";
        assert_eq!(
            address_from_name(long, none),
            "abcdefghijklmnopqrstuvwxyz01234"
        );
        assert_eq!(address_from_name(&"a".repeat(40), none), "a".repeat(32));
        // Taken, ignoring ASCII case: the first free numbered one.
        assert_eq!(address_from_name("Truck", ["truck"]), "Truck-2");
        assert_eq!(
            address_from_name("Truck", ["TRUCK", "truck-2", "Truck-3"]),
            "Truck-4"
        );
        assert_eq!(address_from_name("astation", ["astation-2"]), "astation-3");
        // The number stays within 32 characters.
        let full = "a".repeat(32);
        assert_eq!(
            address_from_name(&full, [full.as_str()]),
            format!("{}-2", "a".repeat(30))
        );
        let nine: Vec<String> = std::iter::once(full.clone())
            .chain((2..10).map(|n| format!("{}-{n}", "a".repeat(30))))
            .collect();
        assert_eq!(
            address_from_name(&full, nine.iter().map(String::as_str)),
            format!("{}-10", "a".repeat(29))
        );
        assert_eq!(address_from_name("ab-", ["ab"]), "ab-2");
    }
}
