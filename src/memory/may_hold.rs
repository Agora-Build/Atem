//! What this host may hold of the account's memory and skills by its
//! committed device list, and what it deletes when an entry takes some of it
//! away (designs/memory-and-vault-scopes.md "When things change").
use std::sync::{Mutex, PoisonError};

use anyhow::{Result, bail};

use crate::memory::store::Store;
use crate::paths::{CredPaths, PairingPaths, ProfilePaths};
use crate::session_protocol::membership::{CommittedHost, committed_host};

/// Deletes from `store` what this host may not hold by the device list it
/// committed: everything, once, when the list removed it, though it was
/// paired again since; and the rows of projects it isn't in, with their
/// unsent changes. Nothing by a list that isn't settled
/// ([`CommittedHost::settled`]). Gives this host as the list has it; none
/// without a pinned list.
///
/// It runs in the caller's transaction, before that stores anything: an
/// entry is committed before the runtime deletes by it, so what is stored by
/// an older list is deleted then.
pub fn compare(store: &Store, pairing: &PairingPaths) -> Result<Option<CommittedHost>> {
    let host = match committed_host(pairing) {
        Ok(host) => host,
        Err(refused) if refused.state == "not_pinned" => return Ok(None),
        Err(refused) => bail!(refused.text),
    };
    if host.settled {
        if let Some(removal) = host.removal() {
            store.empty_for(host.list.account_id(), removal)?;
        }
        store.leave_projects(host.projects().keys())?;
    }
    Ok(Some(host))
}

/// The runtime's comparison, after it committed an entry and once when it
/// starts (it may have stopped in between). One at a time. Blocking.
pub fn settle(paths: &CredPaths) -> Result<()> {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    let profile = ProfilePaths::in_dir(paths.profile_dir());
    // A host without a store that was removed gets one: that it is empty for
    // this removal keeps what is saved in it from now on.
    let removed = || committed_host(&profile.pairing).is_ok_and(|host| host.removal().is_some());
    if !profile.knowledge.exists() && !removed() {
        return Ok(());
    }
    let store = Store::open(&profile.knowledge)?;
    store.in_transaction(|| compare(&store, &profile.pairing))?;
    Ok(())
}

/// Test only: what a host holds in some scopes.
#[cfg(test)]
pub(crate) mod test_store {
    use super::*;
    use crate::memory::model::{HeldSkill, Memory, Scope, Skill, content_hash, skill_hash};
    use crate::memory::store::PendingOp;
    use std::collections::BTreeMap;

    /// The store of the profile `paths` is in.
    pub fn open(paths: &CredPaths) -> Store {
        Store::open(&ProfilePaths::in_dir(paths.profile_dir()).knowledge).unwrap()
    }

    /// The fact and the skill `name` in `scope`, a version of the skill that
    /// doesn't open, and an unsent change of each kind to them.
    pub fn put(store: &Store, scope: &Scope, name: &str) {
        let content = format!("a fact of {name}");
        let memory = Memory {
            id: format!("mem_{name}"),
            scope: scope.clone(),
            content_hash: content_hash(&content),
            content,
            ..Memory::default()
        };
        let files = BTreeMap::from([("SKILL.md".to_string(), format!("# {name}").into_bytes())]);
        let skill = Skill {
            scope: scope.clone(),
            name: name.into(),
            version: 1,
            content_hash: skill_hash(&files),
            files,
            source_agent: "cli".into(),
            source_machine: "m1".into(),
            created_at: 1,
            deleted: false,
            seq: 0,
        };
        store.upsert_memory(&memory).unwrap();
        store.put_skill(&skill).unwrap();
        let held = HeldSkill {
            scope: scope.clone(),
            name: format!("{name}-held"),
            version: 2,
            seq: 9,
            reason: "sealed under another key".into(),
        };
        store.hold_skill(&held).unwrap();
        let (id, scope, name) = (memory.id.clone(), scope.clone(), name.to_string());
        for op in [
            PendingOp::AddMemory { memory },
            PendingOp::InvalidateMemory {
                id: id.clone(),
                invalid_at: 5,
                superseded_by: None,
            },
            PendingOp::DeleteMemory { id },
            PendingOp::PushSkill {
                skill,
                base_version: 0,
            },
            PendingOp::DeleteSkill {
                scope: scope.clone(),
                name: name.clone(),
            },
            PendingOp::PurgeSkill {
                scope,
                name,
                versions: None,
            },
        ] {
            store.enqueue(&op).unwrap();
        }
    }

    /// The names of [`put`] whose fact, skill, held version and six unsent
    /// changes are all there; a name with only some of them fails. Read at
    /// one time, as another connection may be deleting.
    pub fn names(store: &Store) -> Vec<String> {
        store.in_transaction(|| Ok(read_names(store))).unwrap()
    }

    fn read_names(store: &Store) -> Vec<String> {
        let facts = store.history_memories().unwrap();
        let mut names: Vec<String> = facts.iter().map(|m| m.id[4..].to_string()).collect();
        names.sort();
        let mut skills: Vec<String> = store
            .all_skills()
            .unwrap()
            .into_iter()
            .map(|skill| skill.name)
            .collect();
        skills.sort();
        assert_eq!(skills, names, "the skills");
        let held = store.held_skills().unwrap();
        let mut held: Vec<&str> = held
            .iter()
            .map(|h| h.name.trim_end_matches("-held"))
            .collect();
        held.sort();
        assert_eq!(held, names, "the held versions");
        let ops: Vec<String> = store
            .pending()
            .unwrap()
            .iter()
            .map(|(_, op)| serde_json::to_string(op).unwrap())
            .collect();
        for name in &names {
            let of = |op: &&String| {
                op.contains(&format!("\"mem_{name}\"")) || op.contains(&format!("\"{name}\""))
            };
            assert_eq!(
                ops.iter().filter(of).count(),
                6,
                "the unsent changes of {name}"
            );
        }
        assert_eq!(ops.len(), 6 * names.len(), "{ops:?}");
        names
    }
}

#[cfg(test)]
mod tests {
    use super::test_store::{names, open, put};
    use super::*;
    use crate::memory::fake_astation::commit_list;
    use crate::memory::model::Scope;
    use crate::memory::store::memory_cursor_key;
    use crate::session_protocol::membership::r9log::{MAC, TestLog, project_id, secret};
    use atem_client::membership::entry::Action;
    use serde_json::json;

    const HOST: &str = "host";

    /// A host in its account's list, which holds a fact and a skill in each
    /// kind of scope, and in the projects `app` and `web` it is in.
    struct Rig {
        _dir: tempfile::TempDir,
        paths: CredPaths,
        pairing: PairingPaths,
        log: TestLog,
    }

    impl Rig {
        /// This host's own `remove_host`.
        fn remove(&mut self) {
            let host_id = HOST.to_string();
            self.log.append(MAC, Action::RemoveHost { host_id });
        }

        fn new() -> Rig {
            let dir = tempfile::tempdir().unwrap();
            let paths = CredPaths::in_dir(dir.path());
            let mut log = TestLog::genesis("acct", &secret("may hold mac"));
            log.add_host(HOST, 1, &secret("may hold host"));
            log.set_project("app", &[HOST], false);
            log.set_project("web", &[HOST], false);
            let rig = Rig {
                pairing: ProfilePaths::in_dir(dir.path()).pairing,
                _dir: dir,
                paths,
                log,
            };
            rig.commit();
            let store = open(&rig.paths);
            for (scope, name) in [
                (Scope::Project(project_id("app")), "app"),
                (Scope::Project(project_id("web")), "web"),
                (Scope::Host(HOST.into()), "own"),
                (Scope::Repo("github.com/agora/atem".into()), "repo"),
                (Scope::Global, "global"),
            ] {
                put(&store, &scope, name);
            }
            rig
        }

        fn commit(&self) {
            commit_list(&self.paths, &self.log.log, HOST);
        }

        fn names(&self) -> Vec<String> {
            names(&open(&self.paths))
        }

        fn settle(&self) {
            settle(&self.paths).unwrap();
        }
    }

    const ALL: [&str; 5] = ["app", "global", "own", "repo", "web"];
    const NONE: [&str; 0] = [];

    /// What a host holds of a project goes at the entry that takes it out,
    /// with its unsent changes and with nothing queued in their place; the
    /// rest stays. So does everything at an entry that doesn't.
    #[test]
    fn what_a_host_holds_of_a_project_it_left_goes() {
        let mut rig = Rig::new();
        rig.settle();
        assert_eq!(rig.names(), ALL);
        rig.log.set_project("app", &[], false);
        rig.commit();
        rig.settle();
        assert_eq!(rig.names(), ["global", "own", "repo", "web"]);
        rig.log.remove_project("web");
        rig.commit();
        rig.settle();
        assert_eq!(rig.names(), ["global", "own", "repo"]);
    }

    /// Nothing goes by a list that a pairing pinned while the account's
    /// recovery is pending: it doesn't have this host's own entry yet. Nor
    /// by one that doesn't read, which is an error, or by none.
    #[test]
    fn nothing_goes_by_a_list_that_doesnt_say_what_this_host_may_hold() {
        let mut rig = Rig::new();
        rig.log.set_project("app", &[], false);
        rig.commit();
        let settled = std::fs::read(&rig.pairing.membership).unwrap();
        let mut waiting: serde_json::Value = serde_json::from_slice(&settled).unwrap();
        rig.log.add_native("dev-kit", &["view"]);
        let entries = rig.log.log.to_stored()["entries"].take();
        let held = entries.as_array().unwrap().last().unwrap();
        waiting["held"] = json!({"on": "a".repeat(64), "entries": [held]});
        std::fs::write(&rig.pairing.membership, waiting.to_string()).unwrap();
        rig.settle();
        assert_eq!(rig.names(), ALL, "waiting for the recovery");
        std::fs::write(&rig.pairing.membership, "{}").unwrap();
        assert!(settle(&rig.paths).is_err());
        assert_eq!(rig.names(), ALL, "a damaged list");
        std::fs::remove_file(&rig.pairing.membership).unwrap();
        rig.settle();
        assert_eq!(rig.names(), ALL, "no list");
        std::fs::write(&rig.pairing.membership, settled).unwrap();
        rig.settle();
        assert_eq!(rig.names(), ["global", "own", "repo", "web"]);
    }
    /// Its own `remove_host` empties a host's store: its rows in every scope,
    /// its unsent changes and its cursors, none of it queued as a deletion.
    /// Once: what is saved afterwards stays.
    #[test]
    fn a_removed_host_keeps_nothing() {
        let mut rig = Rig::new();
        let store = open(&rig.paths);
        let cursor = memory_cursor_key("ast-a");
        store.set_state(&cursor, 40).unwrap();
        store.record_replacement("mem_new", "mem_old").unwrap();
        rig.remove();
        rig.settle();
        assert_eq!(rig.names(), ALL, "not committed");
        rig.commit();
        rig.settle();
        assert_eq!(rig.names(), NONE);
        assert_eq!(store.get_state(&cursor).unwrap(), 0);
        put(&store, &Scope::Host(HOST.into()), "later");
        rig.settle();
        assert_eq!(rig.names(), ["later"]);
    }

    /// One that was off when it was removed, and is paired again, deletes
    /// what it held then too, once; one that is only paired again, nothing.
    #[test]
    fn a_host_paired_again_keeps_what_it_holds_unless_it_was_removed() {
        let mut rig = Rig::new();
        let store = open(&rig.paths);
        let cursor = memory_cursor_key("ast-a");
        store.set_state(&cursor, 40).unwrap();
        rig.log.add_host(HOST, 2, &secret("paired again"));
        rig.commit();
        rig.settle();
        assert_eq!(rig.names(), ALL);
        assert_eq!(store.get_state(&cursor).unwrap(), 40);

        rig.remove();
        rig.log.add_host(HOST, 3, &secret("after the removal"));
        rig.log.set_project("app", &[HOST], false);
        rig.commit();
        rig.settle();
        assert_eq!(rig.names(), NONE);
        assert_eq!(store.get_state(&cursor).unwrap(), 0);
        put(&store, &Scope::Project(project_id("app")), "app");
        store.set_state(&cursor, 50).unwrap();
        rig.log.add_native("dev-tablet", &["view"]);
        rig.commit();
        rig.settle();
        assert_eq!(rig.names(), ["app"]);
        assert_eq!(store.get_state(&cursor).unwrap(), 50);
    }

    /// A host that has no store yet and was removed before keeps what is
    /// saved in its first one; one that never was isn't given a store.
    #[test]
    fn a_host_without_a_store_keeps_what_it_saves_after_a_removal() {
        let mut rig = Rig::new();
        let knowledge = ProfilePaths::in_dir(rig.paths.profile_dir()).knowledge;
        std::fs::remove_file(&knowledge).unwrap();
        rig.settle();
        assert!(!knowledge.exists());
        rig.remove();
        rig.log.add_host(HOST, 2, &secret("paired again"));
        rig.commit();
        rig.settle();
        put(&open(&rig.paths), &Scope::Host(HOST.into()), "first");
        rig.settle();
        assert_eq!(rig.names(), ["first"]);
    }
}
