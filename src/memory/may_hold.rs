//! What this host may hold of the account's memory and skills by its
//! committed device list, and what it deletes, from its store and from the
//! agents' files, when an entry takes some of it away
//! (designs/memory-and-vault-scopes.md "When things change").
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use anyhow::{Context, Result, bail};

use crate::memory::adapters::{Mark, remove_gone};
use crate::memory::model::Scope;
use crate::memory::place::Here;
use crate::memory::repo::detect_repo;
use crate::memory::store::Store;
use crate::memory::sync::apply_again;
use crate::paths::{CredPaths, PairingPaths, ProfilePaths};
use crate::session_protocol::membership::{CommittedHost, committed_host};

/// This host at the device list it committed, and whether [`compare`] emptied
/// its store.
pub struct Compared {
    pub host: CommittedHost,
    emptied: bool,
}

/// Deletes from `store` what this host may not hold by the device list it
/// committed: everything, once, when the list removed it, though it was
/// paired again since; and the rows of projects it isn't in, with their
/// unsent changes. Nothing by a list that isn't settled
/// ([`CommittedHost::settled`]). None without a pinned list.
///
/// It runs in the caller's transaction, before that stores anything: an
/// entry is committed before the runtime deletes by it, so what is stored by
/// an older list is deleted then.
pub fn compare(store: &Store, pairing: &PairingPaths) -> Result<Option<Compared>> {
    let host = match committed_host(pairing) {
        Ok(host) => host,
        Err(refused) if refused.state == "not_pinned" => return Ok(None),
        Err(refused) => bail!(refused.text),
    };
    let mut emptied = false;
    if host.settled {
        if let Some(removal) = host.removal() {
            emptied = store.empty_for(host.list.account_id(), removal)?;
        }
        store.leave_projects(host.projects().keys())?;
    }
    Ok(Some(Compared { host, emptied }))
}

/// The runtime's comparison, after it committed an entry and once when it
/// starts (it may have stopped in between). `files`: the agents' files are
/// written again too, wherever Atem wrote them; also when the store was
/// emptied. One at a time. Blocking.
pub fn settle(paths: &CredPaths, files: bool) -> Result<()> {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    let dir = paths.profile_dir();
    let profile = ProfilePaths::in_dir(dir);
    // A host without a store that was removed gets one: that it is empty for
    // this removal keeps what is saved in it from now on.
    let removed = || committed_host(&profile.pairing).is_ok_and(|host| host.removal().is_some());
    if !profile.knowledge.exists() && !removed() {
        return Ok(());
    }
    let store = Store::open(&profile.knowledge)?;
    let Some(Compared { host, emptied }) =
        store.in_transaction(|| compare(&store, &profile.pairing))?
    else {
        return Ok(());
    };
    if host.settled && (files || emptied) {
        for root in store.checkouts()? {
            if let Err(error) = write_again(&store, dir, &host, &root) {
                let of = if root.is_empty() { "~" } else { &root };
                eprintln!(
                    "atem runtime: memory: the agents' files in {of} are written again at the next start: {error:#}"
                );
            }
        }
    }
    Ok(())
}

/// Writes the agents' files recorded at `root` (`Store::record_checkout`)
/// again from what `store` holds now. The record goes when no checkout is
/// there any more, and on a removed host once they are clean.
fn write_again(store: &Store, profile: &Path, host: &CommittedHost, root: &str) -> Result<()> {
    let repo = if root.is_empty() {
        None
    } else {
        let path = Path::new(root);
        let repo = detect_repo(path).filter(|repo| repo.root == path);
        if repo.is_none() && !path.join(".git").exists() {
            return store.forget_checkout(root);
        }
        Some(repo.context("Git doesn't read it")?)
    };
    let list = Some(host.list.clone());
    let ctx = Here::on(profile, list, host.host_id.clone(), repo, false)?.ctx;
    let mut report = apply_again(store, &ctx)?;
    // What this host holds since a removal is in the store.
    let gone = |scope: &Scope| match scope {
        Scope::Project(id) if !ctx.projects.contains_key(id) => true,
        _ => host.removal().is_some(),
    };
    report.extend(remove_gone(&ctx, &store.all_skills()?, gone));
    if let Some(line) = report.iter().find(|line| line.mark == Mark::Failed) {
        bail!("{} {}", line.target, line.detail);
    }
    if host.removal().is_some() && host.list.host(&host.host_id).is_none() {
        store.forget_checkout(root)?;
    }
    Ok(())
}

/// Test only: what a host holds in some scopes.
#[cfg(test)]
pub(crate) mod test_store {
    use super::*;
    use crate::memory::model::{HeldSkill, Memory, Skill, content_hash, skill_hash};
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
    use crate::memory::place::tests::{ATEM, Host};
    use crate::memory::store::{HarvestEntry, HarvestStatus, memory_cursor_key};
    use crate::memory::sync::apply_all;
    use crate::session_protocol::membership::r9log::{MAC, TestLog, project_id, secret};
    use atem_client::membership::entry::Action;
    use serde_json::json;
    use std::path::PathBuf;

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
            settle(&self.paths, false).unwrap();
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
        assert!(settle(&rig.paths, false).is_err());
        assert_eq!(rig.names(), ALL, "a damaged list");
        std::fs::remove_file(&rig.pairing.membership).unwrap();
        rig.settle();
        assert_eq!(rig.names(), ALL, "no list");
        std::fs::write(&rig.pairing.membership, settled).unwrap();
        rig.settle();
        assert_eq!(rig.names(), ["global", "own", "repo", "web"]);
    }
    /// Its own `remove_host` empties a host's store: its rows in every scope,
    /// its unsent changes, its cursors and what it noted of Claude's files,
    /// none of it queued as a deletion.
    /// Once: what is saved afterwards stays.
    #[test]
    fn a_removed_host_keeps_nothing() {
        let mut rig = Rig::new();
        let store = open(&rig.paths);
        let cursor = memory_cursor_key("ast-a");
        store.set_state(&cursor, 40).unwrap();
        let note = HarvestEntry {
            origin: "claude:note.md".into(),
            memory_id: "mem_own".into(),
            content_hash: "h".into(),
            status: HarvestStatus::Synced,
        };
        store.harvest_put(&note).unwrap();
        for new in ["mem_later", "mem_too"] {
            store.record_replacement(new, "mem_old").unwrap();
        }
        rig.remove();
        rig.settle();
        assert_eq!(rig.names(), ALL, "not committed");
        rig.commit();
        rig.settle();
        assert_eq!(rig.names(), NONE);
        assert_eq!(store.get_state(&cursor).unwrap(), 0);
        assert_eq!(store.harvest_get(&note.origin).unwrap(), None);
        for name in ["later", "old", "too"] {
            put(&store, &Scope::Host(HOST.into()), name);
        }
        rig.settle();
        assert_eq!(rig.names(), ["later", "old", "too"]);
        assert_eq!(store.multi_successors().unwrap(), []);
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
    /// Two checkouts of a repo in the projects `app` and `web` of a host with
    /// both agents, and all it stores written into them, the second time by a
    /// sync. The rows of `app`, `web`, the host and `global` are [`put`]'s,
    /// and the skill `app` in the second checkout was edited by hand.
    fn synced() -> (Host, [PathBuf; 2]) {
        let mut host = Host::new();
        let id = host.id.clone();
        for agent in [".claude", ".codex"] {
            std::fs::create_dir_all(host.dir.path().join("home").join(agent)).unwrap();
        }
        let app = host.project("app", &id, &[ATEM], true);
        let web = host.project("web", &id, &[ATEM], true);
        let checkouts = ["work/one", "work/two"].map(|at| {
            let root = host.checkout(at, ATEM);
            std::fs::canonicalize(root).unwrap()
        });
        let store = open(&host.sources().paths.cred);
        for (scope, name) in [
            (Scope::Project(app), "app"),
            (Scope::Project(web), "web"),
            (Scope::Host(id), "own"),
            (Scope::Global, "global"),
        ] {
            put(&store, &scope, name);
        }
        for root in &checkouts {
            apply_all(&store, &host.at(root).ctx).unwrap();
        }
        std::fs::write(checkouts[1].join(".claude/skills/app/SKILL.md"), "mine").unwrap();
        (host, checkouts)
    }

    /// Which of [`put`]'s names the agents' files in `dir` hold a fact of,
    /// and which skills are there.
    fn in_files(dir: &Path) -> (Vec<&'static str>, Vec<&'static str>) {
        let files = [
            "CLAUDE.local.md",
            "AGENTS.md",
            ".claude/CLAUDE.md",
            ".codex/AGENTS.md",
        ];
        let texts = files.map(|name| std::fs::read_to_string(dir.join(name)).unwrap_or_default());
        let in_either = |has: &dyn Fn(&str) -> bool| {
            let names = ["app", "global", "own", "web"].into_iter();
            names.filter(|name| has(name)).collect::<Vec<_>>()
        };
        (
            in_either(&|name| {
                let fact = format!("a fact of {name}");
                texts.iter().any(|text| text.contains(&fact))
            }),
            in_either(&|name| {
                let at = [".claude", ".agents"].map(|dot| dir.join(dot).join("skills").join(name));
                at.iter().any(|dir| dir.exists())
            }),
        )
    }

    /// The agents' files lose what a host left in every checkout it wrote
    /// them in, also when it stopped after its store did. A skill edited by
    /// hand stays, and so does the rest.
    #[test]
    fn the_agents_files_lose_what_a_host_left() {
        let (mut host, [one, two]) = synced();
        let paths = host.sources().paths.cred.clone();
        let home = host.dir.path().join("home");
        let (both, mine) = (vec!["app", "web"], vec!["global", "own"]);
        assert_eq!(in_files(&one), (both.clone(), both.clone()));
        assert_eq!(in_files(&home), (mine.clone(), mine.clone()));
        std::fs::write(one.join("notes.md"), "a fact of app").unwrap();
        host.log.set_project("app", &[], false);
        host.commit();
        settle(&paths, false).unwrap();
        assert_eq!(names(&open(&paths)), ["global", "own", "web"]);
        assert_eq!(in_files(&one), (both.clone(), both.clone()), "it stopped");

        settle(&paths, true).unwrap();
        assert_eq!(in_files(&one), (vec!["web"], vec!["web"]));
        assert_eq!(in_files(&two), (vec!["web"], both), "edited by hand");
        assert!(!two.join(".agents/skills/app").exists(), "not that one");
        assert_eq!(in_files(&home), (mine.clone(), mine));
        assert!(one.join("notes.md").exists());
        let roots = [one, two].map(|root| root.to_str().unwrap().to_string());
        assert_eq!(open(&paths).checkouts().unwrap()[1..], roots);
    }

    /// A removed host's files keep nothing, and the record of where they are
    /// ends empty: one that is no checkout any more is dropped, and one that
    /// can't be written is tried again.
    #[test]
    fn the_agents_files_of_a_removed_host_keep_nothing() {
        let (mut host, [one, two]) = synced();
        let paths = host.sources().paths.cred.clone();
        let home = host.dir.path().join("home");
        let store = open(&paths);
        for gone in ["work/deleted", "work/no-checkout"] {
            let root = host.checkout(gone, ATEM);
            apply_all(&store, &host.at(&root).ctx).unwrap();
        }
        std::fs::remove_dir_all(host.dir.path().join("work/deleted")).unwrap();
        std::fs::remove_dir_all(host.dir.path().join("work/no-checkout/.git")).unwrap();
        let blocked = one.join("AGENTS.md");
        std::fs::remove_file(&blocked).unwrap();
        std::fs::create_dir(&blocked).unwrap();
        let host_id = host.id.clone();
        host.log.append(MAC, Action::RemoveHost { host_id });
        host.commit();
        settle(&paths, false).unwrap();
        for root in [&one, &home] {
            assert_eq!(in_files(root), (vec![], vec![]), "{}", root.display());
        }
        assert_eq!(in_files(&two), (vec![], vec!["app"]), "edited by hand");
        assert_eq!(store.checkouts().unwrap(), [one.to_str().unwrap()]);

        std::fs::remove_dir(&blocked).unwrap();
        settle(&paths, true).unwrap();
        assert!(store.checkouts().unwrap().is_empty());
    }

    /// The files of a host that was off when it was removed, and is paired
    /// again, are written with what it holds since: nothing. They stay
    /// recorded.
    #[test]
    fn the_agents_files_of_a_host_paired_again_after_a_removal_start_over() {
        let (mut host, [one, two]) = synced();
        let paths = host.sources().paths.cred.clone();
        let host_id = host.id.clone();
        host.log.append(MAC, Action::RemoveHost { host_id });
        host.log.add_host(&host.id, 2, &secret("paired again"));
        host.commit();
        settle(&paths, false).unwrap();
        for root in [&one, &host.dir.path().join("home")] {
            assert_eq!(in_files(root), (vec![], vec![]), "{}", root.display());
        }
        let store = open(&paths);
        assert_eq!(store.checkouts().unwrap().len(), 3);
        put(&store, &Scope::Global, "global");
        settle(&paths, true).unwrap();
        let mine = in_files(&host.dir.path().join("home"));
        assert_eq!(mine, (vec!["global"], vec!["global"]));
        assert_eq!(in_files(&two), (vec![], vec!["app"]), "edited by hand");
    }
}
