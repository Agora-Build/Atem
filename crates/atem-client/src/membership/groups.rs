//! Groups (designs/groups.md §2, §6, §10): the `group_set` and
//! `group_remove` entries of the device list, the group state that
//! follows from them on a verifier, their typed builders, and the address a
//! manager's app makes from a name.
//!
//! A group is the state its newest `group_set` gives it: an id that
//! never changes, a name, an address, the hosts in it, whether those hosts
//! may message each other, and the digest of its repos document. It is a
//! device-list entry signed by a native manager, so it shares the log's
//! signing, carriage, durable head, deferred entries, fences and freeze
//! rules (§R9.2–§R9.5).
//!
//! **Live.** A group is live from its first `group_set` to its
//! `group_remove`. A removed id is never set again; its address is free.
//!
//! **Hosts.** Every listed host is a current host when the entry is
//! verified. A `remove_host` takes the host out of every live group at
//! once, so a live group's `hosts` are always current hosts. A newer
//! `add_host` of a current host (it paired again) changes no group; a
//! host added after its removal is in no group until a `group_set`
//! lists it.
//!
//! **Messaging** ([`Membership::messaging_groups`]). Two hosts may send
//! each other messages and tasks when both are in one live group whose
//! `messaging` is `true`. Nothing else grants it.
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::encoding::Hash32;
use crate::session::wire::is_uuid_v4;

use super::draft::verified;
use super::entry::{Action, id_ok, only_fields};
use super::{Invalid, Membership};

/// A group's `name` is at most this many bytes of UTF-8.
pub const MAX_GROUP_NAME_BYTES: usize = 256;
/// A group's `address` is at most this many characters.
pub const MAX_GROUP_ADDRESS: usize = 32;
/// A group lists at most this many hosts (as many as a log holds).
pub const MAX_GROUP_HOSTS: usize = 64;
/// A list holds at most this many live groups.
pub const MAX_GROUPS: usize = 64;
/// No group has this address, in any ASCII case: the word addresses the
/// people in Astation.
pub const RESERVED_ADDRESS: &str = "astation";
/// The address made from a name that keeps no character.
pub const DEFAULT_ADDRESS: &str = "group";

/// A group as a `group_set` signs it, and as a verifier holds it: its
/// whole state. `hosts` is a set (sorted by bytes, no duplicates, §R9.2
/// "Arrays"), as every parsed entry and [`group_set`] hold it; on a
/// verifier it names the hosts in the group now (a `remove_host` since
/// took its host out).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// UUID v4, lowercase. It never changes.
    pub id: String,
    pub name: String,
    pub address: String,
    pub hosts: Vec<String>,
    /// Whether the group's hosts may message each other.
    pub messaging: bool,
    /// The SHA-256 of the repos document's exact bytes; `None`: the group
    /// has no repos.
    pub repos_hash: Option<Hash32>,
}

impl Group {
    /// The `group` object, `hosts` as held.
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

    /// The rules of the `group` object alone (the signed-object parse
    /// already checked that `hosts` is a canonical set): exactly its six
    /// fields, each as designs/groups.md §2's table says. A field it
    /// doesn't have is `unknown_field`, as everywhere in a signed body;
    /// anything else is `bad_group`. Whether the id was removed, each
    /// host is current and the address is free is the chain's rule.
    pub(super) fn parse(value: &Value) -> Result<Group, Invalid> {
        let object = value.as_object().ok_or(Invalid::BadGroup)?;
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
                .ok_or(Invalid::BadGroup)
        };
        let id = text("id", &is_uuid_v4)?;
        let name = text("name", &group_name_ok)?;
        let address = text("address", &group_address_ok)?;
        let hosts = object
            .get("hosts")
            .and_then(Value::as_array)
            .ok_or(Invalid::BadGroup)?
            .iter()
            .map(|host| host.as_str().filter(|h| id_ok(h)).map(str::to_owned))
            .collect::<Option<Vec<_>>>()
            .filter(|hosts| hosts.len() <= MAX_GROUP_HOSTS)
            .ok_or(Invalid::BadGroup)?;
        let messaging = object
            .get("messaging")
            .and_then(Value::as_bool)
            .ok_or(Invalid::BadGroup)?;
        let repos_hash = object
            .get("repos_hash")
            .map(|hash| {
                hash.as_str()
                    .and_then(|hex| Hash32::from_hex(hex).ok())
                    .ok_or(Invalid::BadGroup)
            })
            .transpose()?;
        Ok(Group {
            id,
            name,
            address,
            hosts,
            messaging,
            repos_hash,
        })
    }
}

/// A group's `id`: a lowercase UUID v4.
pub fn group_id_ok(id: &str) -> bool {
    is_uuid_v4(id)
}

/// A `group_remove`'s `group_id`, or `bad_group`.
pub(super) fn group_id(value: &Value) -> Result<String, Invalid> {
    value
        .as_str()
        .filter(|id| group_id_ok(id))
        .map(str::to_owned)
        .ok_or(Invalid::BadGroup)
}

/// A group's `name`: 1 to 256 bytes of UTF-8 with no control character
/// (U+0000 to U+001F, U+007F to U+009F). Nothing more: the verdict must not
/// depend on a Unicode version. The apps apply the display-name rule
/// ([`crate::identity::DisplayName`]) before they sign a name and when they
/// show one.
pub fn group_name_ok(name: &str) -> bool {
    (1..=MAX_GROUP_NAME_BYTES).contains(&name.len())
        && !name
            .chars()
            .any(|c| matches!(c, '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}'))
}

/// A group's `address`: 1 to 32 of `[A-Za-z0-9-]`, and not `astation` in
/// any ASCII case. That no other live group has it is the chain's rule.
pub fn group_address_ok(address: &str) -> bool {
    (1..=MAX_GROUP_ADDRESS).contains(&address.len())
        && address
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !address.eq_ignore_ascii_case(RESERVED_ADDRESS)
}

/// The groups at a chain position (part of the derived state: a pure
/// function of the entries, replayed like the rest): the live ones by id,
/// and every id a `group_remove` ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Groups {
    live: BTreeMap<String, Group>,
    removed: BTreeSet<String>,
}

impl Groups {
    /// The chain's rules for a `group_set`, in designs/groups.md §2's
    /// order: its id isn't a removed group's (`group_removed`), every
    /// listed host is current (`not_a_host`), no other live group has its
    /// address (`address_taken`), and at most [`MAX_GROUPS`] are live
    /// after it (`too_many_groups`).
    pub(super) fn check_set(
        &self,
        group: &Group,
        current_host: impl Fn(&str) -> bool,
    ) -> Result<(), Invalid> {
        if self.removed.contains(&group.id) {
            return Err(Invalid::GroupRemoved);
        }
        if !group.hosts.iter().all(|host| current_host(host)) {
            return Err(Invalid::NotAHost);
        }
        if self.address_taken(&group.address, Some(&group.id)) {
            return Err(Invalid::AddressTaken);
        }
        if !self.live.contains_key(&group.id) && self.live.len() >= MAX_GROUPS {
            return Err(Invalid::TooManyGroups);
        }
        Ok(())
    }

    /// The chain's rule for a `group_remove`: its id names a live group
    /// (`not_a_group`).
    pub(super) fn check_remove(&self, group_id: &str) -> Result<(), Invalid> {
        if self.live.contains_key(group_id) {
            Ok(())
        } else {
            Err(Invalid::NotAGroup)
        }
    }

    /// `group_set`: the group's whole new state.
    pub(super) fn set(&mut self, group: &Group) {
        self.live.insert(group.id.clone(), group.clone());
    }

    /// `group_remove`: no longer live, its address free, its id never set
    /// again.
    pub(super) fn remove(&mut self, group_id: &str) {
        if self.live.remove(group_id).is_some() {
            self.removed.insert(group_id.to_owned());
        }
    }

    /// `remove_host`: out of every live group at once; only a later
    /// `group_set` that lists it brings it back.
    pub(super) fn host_removed(&mut self, host_id: &str) {
        for group in self.live.values_mut() {
            group.hosts.retain(|host| host != host_id);
        }
    }

    /// Whether a live group other than `except` has `address`, ignoring
    /// ASCII case.
    fn address_taken(&self, address: &str, except: Option<&str>) -> bool {
        self.live
            .values()
            .any(|p| Some(p.id.as_str()) != except && p.address.eq_ignore_ascii_case(address))
    }

    fn live(&self) -> impl Iterator<Item = &Group> {
        self.live.values()
    }

    fn group(&self, group_id: &str) -> Option<&Group> {
        self.live.get(group_id)
    }

    fn by_address(&self, address: &str) -> Option<&Group> {
        self.live
            .values()
            .find(|p| p.address.eq_ignore_ascii_case(address))
    }

    fn of_host(&self, host_id: &str) -> Vec<&Group> {
        self.live
            .values()
            .filter(|p| p.hosts.iter().any(|host| host == host_id))
            .collect()
    }

    fn messaging(&self, a: &str, b: &str) -> Vec<&Group> {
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

/// The group state of a verified list, at its head ([`Membership`]) or as
/// of one of its entries ([`super::ListAsOf`]): one definition for both.
macro_rules! group_queries {
    ($list:ty) => {
        impl $list {
            /// The live groups, by id, each as it stands: its newest
            /// `group_set`'s state, without the hosts removed since.
            pub fn groups(&self) -> impl Iterator<Item = &Group> {
                self.derived.groups.live()
            }

            /// The live group `group_id`.
            pub fn group(&self, group_id: &str) -> Option<&Group> {
                self.derived.groups.group(group_id)
            }

            /// The live group with `address`, ignoring ASCII case.
            pub fn group_by_address(&self, address: &str) -> Option<&Group> {
                self.derived.groups.by_address(address)
            }

            /// Whether a `group_remove` ended `group_id` (its id is
            /// never set again).
            pub fn group_removed(&self, group_id: &str) -> bool {
                self.derived.groups.removed.contains(group_id)
            }

            /// The live groups `host_id` is in, by id.
            pub fn host_groups(&self, host_id: &str) -> Vec<&Group> {
                self.derived.groups.of_host(host_id)
            }

            /// The groups under which `a` and `b` may send each other
            /// messages and tasks (designs/groups.md §6): the live ones
            /// whose `messaging` is `true` and that hold both, by id. Empty
            /// when `a` is `b`. A live group's hosts are current hosts,
            /// so no removed host is ever in one.
            pub fn messaging_groups(&self, a: &str, b: &str) -> Vec<&Group> {
                self.derived.groups.messaging(a, b)
            }

            /// Whether `a` and `b` may message each other: some group of
            /// [`messaging_groups`](Self::messaging_groups).
            pub fn may_message(&self, a: &str, b: &str) -> bool {
                !self.derived.groups.messaging(a, b).is_empty()
            }
        }
    };
}

group_queries!(Membership);
group_queries!(super::ListAsOf);

impl Membership {
    /// An address for a group named `name` that no live group of this
    /// list has ([`address_from_name`]).
    pub fn group_address(&self, name: &str) -> String {
        address_from_name(name, self.groups().map(|p| p.address.as_str()))
    }
}

/// A `group_set` of `group`, as the verifier parses it (its shape only;
/// that its id wasn't removed, each host is current and its address is free
/// is checked against the chain). `hosts` is a set: any order, duplicates
/// collapse. `signed_at` is the time the manager signs it (display only).
pub fn group_set(mut group: Group, signed_at: u64) -> Result<Action, Invalid> {
    let hosts: BTreeSet<String> = std::mem::take(&mut group.hosts).into_iter().collect();
    group.hosts = hosts.into_iter().collect();
    verified(Action::GroupSet { group }, signed_at)
}

/// A `group_remove` of `group_id`, as the verifier parses it (that the
/// id names a live group is checked against the chain).
pub fn group_remove(group_id: &str, signed_at: u64) -> Result<Action, Invalid> {
    verified(
        Action::GroupRemove {
            group_id: group_id.to_owned(),
        },
        signed_at,
    )
}

/// The address a manager's app gives a group named `name`: its ASCII
/// letters and digits kept as written, every other run of characters one
/// `-`, no `-` at either end, cut to 32 characters ([`DEFAULT_ADDRESS`]
/// when nothing is left). When that is one of `taken` (the addresses of the
/// list's live groups, compared ignoring ASCII case) or is `astation`, the
/// first free of `<address>-2`, `<address>-3`, …, the address cut so that
/// each stays within 32 characters. The verifier checks only the address
/// rule ([`group_address_ok`]); this is the apps' one way to make one.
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
    let mut base = cut(&base, MAX_GROUP_ADDRESS).to_owned();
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
            format!("{}{suffix}", cut(&base, MAX_GROUP_ADDRESS - suffix.len()))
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

    fn group(id: &str, address: &str, hosts: &[&str]) -> Group {
        Group {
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
        assert!(group_name_ok("a"));
        assert!(group_name_ok("Truck and Genie"));
        assert!(group_name_ok("卡车 🚚"));
        assert!(group_name_ok(&"a".repeat(MAX_GROUP_NAME_BYTES)));
        assert!(!group_name_ok(&"a".repeat(MAX_GROUP_NAME_BYTES + 1)));
        // Bytes, not characters: 86 three-byte characters are 258 bytes.
        assert!(group_name_ok(&"卡".repeat(85)));
        assert!(!group_name_ok(&"卡".repeat(86)));
        assert!(!group_name_ok(""));
        for bad in ["a\u{0}", "a\nb", "\u{1f}", "a\u{7f}", "a\u{80}", "\u{9f}b"] {
            assert!(!group_name_ok(bad), "{bad:?}");
        }
        // The first characters past each control range are fine.
        assert!(group_name_ok("\u{20}"));
        assert!(group_name_ok("\u{7e}\u{a0}"));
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
            assert!(group_address_ok(ok), "{ok}");
        }
        assert!(group_address_ok(&"a".repeat(MAX_GROUP_ADDRESS)));
        assert!(!group_address_ok(&"a".repeat(MAX_GROUP_ADDRESS + 1)));
        for bad in [
            "", "a_b", "a.b", "a b", "é", "astation", "Astation", "ASTATION",
        ] {
            assert!(!group_address_ok(bad), "{bad}");
        }
    }

    #[test]
    fn a_group_object_reads_exactly_its_fields() {
        let good = json!({"id": ID, "name": "n", "address": "a", "hosts": [], "messaging": false});
        let parsed = Group::parse(&good).unwrap();
        assert_eq!(parsed.repos_hash, None);
        assert_eq!(parsed.to_json(), good);
        let mut with_hash = good.clone();
        with_hash["repos_hash"] = json!("ab".repeat(32));
        assert_eq!(Group::parse(&with_hash).unwrap().to_json(), with_hash);

        let mut unknown = good.clone();
        unknown["ops"] = json!("launch");
        assert_eq!(Group::parse(&unknown), Err(Invalid::UnknownField));
        assert_eq!(Group::parse(&json!("p")), Err(Invalid::BadGroup));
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
            assert_eq!(Group::parse(&body), Err(Invalid::BadGroup), "{field} {bad}");
        }
        for field in ["id", "name", "address", "hosts", "messaging"] {
            let mut body = good.clone();
            body.as_object_mut().unwrap().remove(field);
            assert_eq!(Group::parse(&body), Err(Invalid::BadGroup), "{field}");
        }
    }

    #[test]
    fn the_chain_rules_come_in_their_order() {
        let mut groups = Groups::default();
        let current = |host: &str| host != "gone";
        groups.set(&group(ID, "one", &["a", "b"]));
        groups.set(&group(ID2, "two", &[]));
        groups.remove(ID2);

        // Each adjacent pair: the earlier rule's detail wins.
        let removed_and_not_a_host = group(ID2, "one", &["gone"]);
        assert_eq!(
            groups.check_set(&removed_and_not_a_host, current),
            Err(Invalid::GroupRemoved)
        );
        let not_a_host_and_taken = group(&ID.replace('3', "4"), "ONE", &["gone"]);
        assert_eq!(
            groups.check_set(&not_a_host_and_taken, current),
            Err(Invalid::NotAHost)
        );
        let mut full = Groups::default();
        for n in 0..MAX_GROUPS {
            let id = format!("00000000-0000-4000-8000-{n:012}");
            full.set(&group(&id, &format!("p{n}"), &[]));
        }
        let taken_and_too_many = group(ID, "P7", &[]);
        assert_eq!(
            full.check_set(&taken_and_too_many, current),
            Err(Invalid::AddressTaken)
        );
        assert_eq!(
            full.check_set(&group(ID, "free", &[]), current),
            Err(Invalid::TooManyGroups)
        );
        // A live id's new state adds no group, and keeps its own address.
        let seventh = "00000000-0000-4000-8000-000000000007";
        assert_eq!(full.check_set(&group(seventh, "P7", &[]), current), Ok(()));
        assert_eq!(
            full.check_set(&group(seventh, "p8", &[]), current),
            Err(Invalid::AddressTaken)
        );

        // A removed group's address is free again; its id is not.
        assert_eq!(
            groups.check_set(&group(&ID.replace('3', "4"), "two", &[]), current),
            Ok(())
        );
        assert_eq!(groups.check_remove(ID2), Err(Invalid::NotAGroup));
        assert_eq!(groups.check_remove(ID), Ok(()));
    }

    #[test]
    fn a_removed_host_leaves_every_group_and_returns_only_with_a_set() {
        let mut groups = Groups::default();
        groups.set(&group(ID, "one", &["a", "b", "c"]));
        groups.set(&group(ID2, "two", &["c"]));
        groups.host_removed("c");
        groups.host_removed("z");
        assert_eq!(groups.group(ID).unwrap().hosts, ["a", "b"]);
        // A group left with no hosts stays live.
        assert!(groups.group(ID2).unwrap().hosts.is_empty());
        assert_eq!(groups.live().count(), 2);
        groups.set(&group(ID, "one", &["a", "c"]));
        assert_eq!(groups.group(ID).unwrap().hosts, ["a", "c"]);
        assert_eq!(groups.of_host("c").len(), 1);
    }

    #[test]
    fn messaging_needs_one_live_group_with_messaging_holding_both() {
        let mut groups = Groups::default();
        let mut quiet = group(ID, "quiet", &["a", "b"]);
        quiet.messaging = false;
        groups.set(&quiet);
        assert!(groups.messaging("a", "b").is_empty());
        groups.set(&group(ID2, "loud", &["b", "c"]));
        assert!(groups.messaging("a", "b").is_empty());
        assert!(groups.messaging("a", "c").is_empty());
        assert_eq!(groups.messaging("b", "c").len(), 1);
        assert_eq!(groups.messaging("c", "b")[0].id, ID2);
        assert!(groups.messaging("b", "b").is_empty());
        groups.remove(ID2);
        assert!(groups.messaging("b", "c").is_empty());
    }

    #[test]
    fn an_address_is_made_from_a_name() {
        let none: [&str; 0] = [];
        for (name, address) in [
            ("Truck and Genie", "Truck-and-Genie"),
            ("  atem / v0.20  ", "atem-v0-20"),
            ("卡车", "group"),
            ("", "group"),
            ("---", "group"),
            ("a--b__c", "a-b-c"),
            ("卡车 truck 🚚", "truck"),
            ("astation", "astation-2"),
            ("AStation", "AStation-2"),
        ] {
            assert_eq!(address_from_name(name, none), address, "{name:?}");
            assert!(group_address_ok(&address_from_name(name, none)));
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
