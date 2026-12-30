//! What this host may hold of the account's memory and skills by its
//! committed device list, and what it deletes, from its store and from the
//! agents' files, when an entry takes some of it away
//! (designs/memory-and-vault-scopes.md "When things change").
use std::path::Path;

use anyhow::{Result, bail};

use crate::memory::adapters::{TRACKED, unwritten};
use crate::memory::place::Here;
use crate::memory::repo::{RepoInfo, detect_repo};
use crate::memory::store::Store;
use crate::memory::sync::apply_all;
use crate::paths::{CredPaths, PairingPaths, ProfilePaths};
use crate::session_protocol::membership::{CommittedHost, committed_host};

/// Deletes from `store` what this host may not hold by the device list it
/// committed: everything, once, when the list removed it, though it was
/// paired again since; and the rows of groups it isn't in, with their
/// unsent changes. The agents' files are due then wherever Atem wrote them.
/// Nothing by a list that isn't settled ([`CommittedHost::settled`]). None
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
        let removal = host.removal();
        let account = host.list.account_id();
        let emptied = removal.map_or(Ok(false), |removal| store.empty_for(account, removal))?;
        if store.leave_groups(host.groups().keys())? || emptied {
            store.deleted_for_good()?;
        }
    }
    Ok(Some(host))
}

/// The runtime's comparison, after it committed an entry and once when it
/// starts, and the writing of the agents' files that are due: what another
/// process deleted, or a stop in between left, is written then too. Blocking.
pub fn settle(paths: &CredPaths) -> Result<()> {
    let dir = paths.profile_dir();
    let profile = ProfilePaths::in_dir(dir);
    // A host without a store that was removed gets one: that it is empty for
    // this removal keeps what is saved in it from now on.
    let removed = || committed_host(&profile.pairing).is_ok_and(|host| host.removal().is_some());
    if !profile.knowledge.exists() && !removed() {
        return Ok(());
    }
    let store = Store::open(&profile.knowledge)?;
    let Some(host) = store.in_transaction(|| compare(&store, &profile.pairing))? else {
        return Ok(());
    };
    for root in store.due_checkouts()? {
        match write_again(&store, dir, &host, &root) {
            Ok(tracked) => {
                for file in tracked {
                    eprintln!("atem runtime: memory: {file} stays as it is: Git tracks it");
                }
            }
            Err(error) => {
                let of = if root.is_empty() { "~" } else { &root };
                eprintln!(
                    "atem runtime: memory: the agents' files in {of} are written again later: {error:#}"
                );
            }
        }
    }
    Ok(())
}

/// Writes the agents' files at `root` again, as a sync there would, and
/// returns those that stay as they are because Git tracks them. A root that
/// isn't there now, or that can't be looked at, stays due.
fn write_again(
    store: &Store,
    profile: &Path,
    host: &CommittedHost,
    root: &str,
) -> Result<Vec<String>> {
    let path = Path::new(root);
    let repo = if root.is_empty() {
        None
    } else if std::fs::read_dir(path).map_or(true, |mut inside| inside.next().is_none()) {
        return Ok(Vec::new());
    } else if let Some(repo) = detect_repo(path)?.filter(|repo| repo.root == path) {
        Some(repo)
    } else if path.join(".git").exists() {
        bail!("Git doesn't read it");
    } else {
        // No checkout any more: no scope of a repo or a group applies.
        Some(RepoInfo {
            root: path.into(),
            key: String::new(),
            label: String::new(),
        })
    };
    let list = Some(host.list.clone());
    let ctx = Here::on(profile, list, host.host_id.clone(), repo, false)?.ctx;
    let report = apply_all(store, &ctx)?;
    if let Some(why) = unwritten(&report) {
        bail!(why);
    }
    let tracked = report.into_iter().filter(|line| line.detail == TRACKED);
    Ok(tracked.map(|line| line.target).collect())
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
    use crate::memory::adapters::{Mark, ReportLine};
    use crate::memory::fake_astation::commit_list;
    use crate::memory::model::{Memory, Scope};
    use crate::memory::place::tests::{ATEM, Host, git};
    use crate::memory::skills_fs;
    use crate::memory::store::{HarvestEntry, HarvestStatus, SearchQuery, memory_cursor_key};
    use crate::memory::sync::apply_all;
    use crate::session_protocol::membership::r9log::{MAC, TestLog, group_id, secret};
    use atem_client::membership::entry::Action;
    use serde_json::json;
    use std::path::PathBuf;

    const HOST: &str = "host";

    /// A host in its account's list, which holds a fact and a skill in each
    /// kind of scope, and in the groups `app` and `web` it is in.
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
            log.set_group("app", &[HOST], false);
            log.set_group("web", &[HOST], false);
            let rig = Rig {
                pairing: ProfilePaths::in_dir(dir.path()).pairing,
                _dir: dir,
                paths,
                log,
            };
            rig.commit();
            let store = open(&rig.paths);
            for (scope, name) in [
                (Scope::Group(group_id("app")), "app"),
                (Scope::Group(group_id("web")), "web"),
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

    /// What a host holds of a group goes at the entry that takes it out,
    /// with its unsent changes and with nothing queued in their place; the
    /// rest stays. So does everything at an entry that doesn't.
    #[test]
    fn what_a_host_holds_of_a_group_it_left_goes() {
        let mut rig = Rig::new();
        rig.settle();
        assert_eq!(rig.names(), ALL);
        rig.log.set_group("app", &[], false);
        rig.commit();
        rig.settle();
        assert_eq!(rig.names(), ["global", "own", "repo", "web"]);
        rig.log.remove_group("web");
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
        rig.log.set_group("app", &[], false);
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
        rig.log.set_group("app", &[HOST], false);
        rig.commit();
        rig.settle();
        assert_eq!(rig.names(), NONE);
        assert_eq!(store.get_state(&cursor).unwrap(), 0);
        put(&store, &Scope::Group(group_id("app")), "app");
        store.set_state(&cursor, 50).unwrap();
        rig.log.add_native("dev-tablet", &["view"]);
        rig.commit();
        rig.settle();
        assert_eq!(rig.names(), ["app"]);
        assert_eq!(store.get_state(&cursor).unwrap(), 50);
    }

    /// The agent tools go from the agents' files of a removed host that
    /// stored nothing; and a write has them as they are now, not as they were
    /// when its place was looked at.
    #[test]
    fn a_removed_host_that_stored_nothing_loses_the_agent_tools() {
        use crate::memory::device_keys::DeviceKeys;
        use crate::memory::fake_astation::{ASTATION_ID, pin};
        use crate::memory::statements::FakeAstation;
        let mut host = Host::new();
        let paths = host.sources().paths;
        let file = host.dir.path().join("home/.claude/CLAUDE.md");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let has_tools = || {
            let text = std::fs::read_to_string(&file).unwrap();
            text.contains("atem serv files")
        };
        let before = host.at(host.dir.path()).ctx;
        crate::pairing::tests::paired_record(ASTATION_ID)
            .save(&paths.pairing)
            .unwrap();
        let astation = FakeAstation::new();
        pin(&paths.cred, &astation, &DeviceKeys::generate(), true);
        apply_all(&open(&paths.cred), &before).unwrap();
        assert!(has_tools());

        let host_id = host.id.clone();
        host.log.append(MAC, Action::RemoveHost { host_id });
        host.commit();
        settle(&paths.cred).unwrap();
        assert!(!has_tools());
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
    /// Two checkouts of a repo in the groups `app` and `web` of a host with
    /// both agents, and all it stores written into them, the second time by a
    /// sync. The rows of `app`, `web`, the host and `global` are [`put`]'s,
    /// and the skill `app` in the second checkout was edited by hand.
    fn synced() -> (Host, [PathBuf; 2]) {
        let mut host = Host::new();
        let id = host.id.clone();
        for agent in [".claude", ".codex"] {
            std::fs::create_dir_all(host.dir.path().join("home").join(agent)).unwrap();
        }
        let app = host.group("app", &id, &[ATEM], true);
        let web = host.group("web", &id, &[ATEM], true);
        let checkouts = ["work/one", "work/two"].map(|at| {
            let root = host.checkout(at, ATEM);
            std::fs::canonicalize(root).unwrap()
        });
        let store = open(&host.sources().paths.cred);
        for (scope, name) in [
            (Scope::Group(app), "app"),
            (Scope::Group(web), "web"),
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

    /// The checkouts whose files are due.
    fn due(store: &Store) -> Vec<PathBuf> {
        let roots = store.due_checkouts().unwrap();
        roots.into_iter().map(PathBuf::from).collect()
    }

    /// The agents' files lose what a host left in every checkout it wrote
    /// them in, also when a sync deleted it from the store. A skill edited by
    /// hand stays, and so does the rest. Written once, they are the owner's
    /// again: another start writes nothing.
    #[test]
    fn the_agents_files_lose_what_a_host_left() {
        let (mut host, [one, two]) = synced();
        let paths = host.sources().paths.cred.clone();
        let home = host.dir.path().join("home");
        let (both, mine) = (vec!["app", "web"], vec!["global", "own"]);
        assert_eq!(in_files(&one), (both.clone(), both.clone()));
        assert_eq!(in_files(&home), (mine.clone(), mine.clone()));
        std::fs::write(one.join("notes.md"), "a fact of app").unwrap();
        let store = open(&paths);
        settle(&paths).unwrap();
        assert!(due(&store).is_empty(), "nothing was deleted");

        host.log.set_group("app", &[], false);
        host.commit();
        let pairing = host.sources().paths.pairing;
        let sync = || compare(&store, &pairing);
        store.in_transaction(sync).unwrap();
        assert_eq!(names(&store), ["global", "own", "web"]);
        assert_eq!(due(&store), [Path::new(""), &one, &two]);
        assert_eq!(in_files(&one), (both.clone(), both.clone()), "not yet");

        settle(&paths).unwrap();
        assert_eq!(in_files(&one), (vec!["web"], vec!["web"]));
        assert_eq!(in_files(&two), (vec!["web"], both), "edited by hand");
        assert!(!two.join(".agents/skills/app").exists(), "not that one");
        assert_eq!(in_files(&home), (mine.clone(), mine));
        assert!(one.join("notes.md").exists());
        assert!(due(&store).is_empty());

        std::fs::remove_dir_all(one.join(".claude/skills/web")).unwrap();
        std::fs::remove_file(one.join("CLAUDE.local.md")).unwrap();
        settle(&paths).unwrap();
        assert!(!one.join("CLAUDE.local.md").exists());
        assert!(!one.join(".claude/skills/web").exists());
    }

    /// A sync in one checkout writes that one, with what it finds there of
    /// the deleted skills; the others stay due.
    #[test]
    fn a_sync_writes_the_checkout_it_runs_in() {
        let (mut host, [one, two]) = synced();
        let paths = host.sources().paths.cred.clone();
        let before = host.at(&one).ctx;
        host.log.set_group("app", &[], false);
        host.commit();
        let store = open(&paths);
        let pairing = host.sources().paths.pairing;
        store.in_transaction(|| compare(&store, &pairing)).unwrap();
        apply_all(&store, &before).unwrap();
        assert_eq!(in_files(&one), (vec!["web"], vec!["web"]));
        assert_eq!(due(&store), [two]);
    }

    /// A group whose repos aren't read here stays in the checkouts it was
    /// written in, and comes to no other; what was deleted goes all the same,
    /// of that group too.
    #[test]
    fn a_group_whose_repos_are_not_read_applies_where_it_did() {
        let (mut host, [one, _]) = synced();
        let id = host.id.clone();
        let store = open(&host.sources().paths.cred);
        let written = |host: &Host, root: &Path| {
            apply_all(&store, &host.at(root).ctx).unwrap();
            in_files(root)
        };
        let both = vec!["app", "web"];
        // Its repos change: the other group holds the repo as before.
        let repos = [ATEM, "github.com/acme/other"];
        host.group("app", &id, &repos, false);
        assert_eq!(written(&host, &one), (both.clone(), both.clone()));
        store.mark_memory_deleted("mem_app").unwrap();
        assert_eq!(written(&host, &one), (vec!["web"], both));
        let new = std::fs::canonicalize(host.checkout("work/three", ATEM)).unwrap();
        assert_eq!(written(&host, &new), (vec!["web"], vec!["web"]));
        store.mark_memory_deleted("mem_web").unwrap();
        assert_eq!(written(&host, &one).0, Vec::<&str>::new());

        host.log.set_group("web", &[], false);
        host.commit();
        let pairing = host.sources().paths.pairing;
        let sync = || compare(&store, &pairing);
        store.in_transaction(sync).unwrap();
        assert_eq!(written(&host, &one).1, ["app"]);
        assert_eq!(written(&host, &new).1, Vec::<&str>::new());
        host.group("app", &id, &repos, true);
        assert_eq!(written(&host, &new).1, ["app"]);
    }

    /// A removed host's files keep nothing. A checkout that isn't there now
    /// (its volume isn't mounted, its place is empty), that can't be looked
    /// at, that Git doesn't read or that can't be written stays due until it
    /// can; a folder that is no checkout any more is cleaned like one.
    #[test]
    fn the_agents_files_of_a_removed_host_keep_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let (mut host, [one, two]) = synced();
        let paths = host.sources().paths.cred.clone();
        let home = host.dir.path().join("home");
        let store = open(&paths);
        let work = std::fs::canonicalize(host.dir.path().join("work")).unwrap();
        let [away, broken, empty, hidden, plain] =
            ["away", "broken", "empty", "shut/hidden", "plain"].map(|at| work.join(at));
        for root in [&away, &broken, &empty, &hidden, &plain] {
            host.checkout(root.to_str().unwrap(), ATEM);
            apply_all(&store, &host.at(root).ctx).unwrap();
            assert_eq!(in_files(root).0, ["app", "web"]);
        }
        let in_place = |on: bool| {
            for place in [&away, &broken.join(".git"), &empty] {
                let volume = place.with_extension("volume");
                let (from, to) = if on {
                    (&volume, place)
                } else {
                    (place, &volume)
                };
                std::fs::rename(from, to).unwrap();
            }
            let mode = if on { 0o700 } else { 0o000 };
            let shut = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(work.join("shut"), shut).unwrap();
        };
        in_place(false);
        std::fs::create_dir(&empty).unwrap();
        std::fs::write(broken.join(".git"), "gitdir: /nowhere").unwrap();
        std::fs::remove_dir_all(plain.join(".git")).unwrap();
        let blocked = one.join("AGENTS.md");
        std::fs::remove_file(&blocked).unwrap();
        std::fs::create_dir(&blocked).unwrap();
        let host_id = host.id.clone();
        host.log.append(MAC, Action::RemoveHost { host_id });
        host.commit();
        settle(&paths).unwrap();
        for root in [&one, &home, &plain] {
            assert_eq!(in_files(root), (vec![], vec![]), "{}", root.display());
        }
        assert_eq!(in_files(&two), (vec![], vec!["app"]), "edited by hand");
        assert_eq!(
            due(&store),
            [&away, &broken, &empty, &one, &hidden].map(PathBuf::clone)
        );

        std::fs::remove_dir(&blocked).unwrap();
        std::fs::remove_dir(&empty).unwrap();
        std::fs::remove_file(broken.join(".git")).unwrap();
        in_place(true);
        settle(&paths).unwrap();
        for root in [&away, &broken, &empty, &hidden] {
            assert_eq!(in_files(root), (vec![], vec![]), "{}", root.display());
        }
        assert!(due(&store).is_empty());
    }

    /// The files of a host that was off when it was removed, and is paired
    /// again, are written with what it holds since: nothing.
    #[test]
    fn the_agents_files_of_a_host_paired_again_after_a_removal_start_over() {
        let (mut host, [one, two]) = synced();
        let paths = host.sources().paths.cred.clone();
        let host_id = host.id.clone();
        host.log.append(MAC, Action::RemoveHost { host_id });
        host.log.add_host(&host.id, 2, &secret("paired again"));
        host.commit();
        settle(&paths).unwrap();
        for root in [&one, &host.dir.path().join("home")] {
            assert_eq!(in_files(root), (vec![], vec![]), "{}", root.display());
        }
        assert_eq!(in_files(&two), (vec![], vec!["app"]), "edited by hand");
    }

    /// From the rows a sync reads to the last file it writes, no comparison
    /// comes between: else it would write what was just deleted, and nothing
    /// would say so. Where it writes is recorded before.
    #[test]
    fn no_comparison_comes_into_a_syncs_writing() {
        let (mut host, _) = synced();
        let paths = host.sources().paths.cred.clone();
        let root = host.checkout("work/three", ATEM);
        // The agent's own file is a pipe: the sync reads it until it is given.
        let file = host.dir.path().join("home/.codex/AGENTS.md");
        std::fs::remove_file(&file).unwrap();
        let path = std::ffi::CString::new(file.to_str().unwrap()).unwrap();
        // SAFETY: a valid path; the mode is this test's own.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        let ctx = host.at(&root).ctx;
        let store = open(&paths);
        let sync = std::thread::spawn(move || apply_all(&store, &ctx).unwrap());
        let mut pipe = std::fs::OpenOptions::new().write(true).open(&file).unwrap();
        let store = open(&paths);
        let conn = store.test_conn();
        conn.busy_timeout(Default::default()).unwrap();
        let recorded = "SELECT COUNT(*) FROM checkouts WHERE root LIKE '%/three'";
        let recorded = conn.query_row(recorded, [], |r| r.get::<_, i64>(0));
        let between = store.in_transaction(|| Ok(()));
        std::io::Write::write_all(&mut pipe, b"mine").unwrap();
        drop(pipe);
        sync.join().unwrap();
        assert_eq!(recorded.unwrap(), 1);
        assert!(between.is_err());
        assert_eq!(in_files(&root).0, ["app", "web"]);

        let host_id = host.id.clone();
        host.log.append(MAC, Action::RemoveHost { host_id });
        host.commit();
        settle(&paths).unwrap();
        assert_eq!(in_files(&root), (vec![], vec![]));
    }

    /// The files in a commit of everything in the checkout `root`.
    fn committed(root: &Path) -> String {
        git(root, &["add", "-A"]);
        git(root, &["diff", "--cached", "--name-only"])
    }

    /// A new Git folder for the checkout `root`, on another disk; none where
    /// there is no other.
    fn git_on_another_disk(root: &Path) -> Option<tempfile::TempDir> {
        use std::os::unix::fs::MetadataExt;
        let disk = |at: &Path| at.metadata().unwrap().dev();
        let other = tempfile::tempdir_in("/dev/shm").ok();
        let Some(other) = other.filter(|other| disk(other.path()) != disk(root)) else {
            eprintln!("not tested: /dev/shm isn't there, or is no other disk");
            return None;
        };
        std::fs::remove_dir_all(root.join(".git")).unwrap();
        let folder = other.path().join("git");
        let folder = folder.to_str().unwrap();
        git(root, &["init", "-q", "--separate-git-dir", folder]);
        git(
            root,
            &["remote", "add", "origin", &format!("https://{ATEM}")],
        );
        Some(other)
    }

    /// What goes into a checkout is made in Atem's folder: where nothing can
    /// be, nothing is written. What a write leaves there that is stopped, at
    /// whatever step, is in no commit. The next write throws it away, and
    /// writes everything.
    #[test]
    fn a_stopped_write_leaves_nothing_to_commit() {
        let (host, [one, two]) = synced();
        let store = open(&host.sources().paths.cred);
        let app = store.get_skill(&Scope::Group(group_id("app")), "app");
        let app = app.unwrap().unwrap();
        let make = |dir: &Path| skills_fs::write_skill_dir(dir, &app, None).unwrap();
        let other = git_on_another_disk(&two);
        std::fs::remove_dir_all(two.join(".claude")).unwrap();
        for (root, aside) in [(&one, ".git/atem"), (&two, ".atem")] {
            if root == &two && other.is_none() {
                continue;
            }
            let (aside, skill) = (root.join(aside), root.join(".claude/skills/app"));
            let [new, old] = ["tmp", "old"].map(|name| aside.join(format!(".app.atem-{name}")));
            let apply = || unwritten(&apply_all(&store, &host.at(root).ctx).unwrap());
            let files = || skills_fs::read_all(root).unwrap();
            assert_eq!(apply(), None);
            let whole = files();
            let steps: [&dyn Fn(); 6] = [
                &|| std::fs::create_dir(&aside).unwrap(),
                &|| {
                    make(&new);
                    std::fs::remove_file(new.join(skills_fs::MARKER_FILE)).unwrap();
                    std::fs::write(aside.join(".AGENTS.md.atem-tmp-1"), "a fact").unwrap();
                },
                &|| make(&new),
                &|| {
                    make(&new);
                    std::fs::rename(&skill, &old).unwrap();
                },
                &|| make(&old),
                &|| {
                    make(&old);
                    std::fs::remove_file(old.join("SKILL.md")).unwrap();
                },
            ];
            for (step, stopped) in steps.iter().enumerate() {
                stopped();
                assert_eq!(committed(root), "", "step {step}");
                assert_eq!(apply(), None);
                assert_eq!(committed(root), "", "step {step}");
                assert!(files() == whole && !aside.exists(), "step {step}");
            }
        }

        let before = skills_fs::read_all(&one).unwrap();
        std::fs::write(one.join(".git/atem"), "").unwrap();
        put(&store, &app.scope, "new");
        let report = apply_all(&store, &host.at(&one).ctx).unwrap();
        let failed = report.iter().filter(|line| line.mark == Mark::Failed);
        assert_eq!(failed.count(), 4);
        assert_eq!(skills_fs::read_all(&one).unwrap(), before);
    }

    /// A checkout on another disk than its Git folder is written like any,
    /// through its folder `.atem`. Where a commit would take that in, or it
    /// isn't Atem's, nothing of Atem's is in the checkout, and it stays.
    #[test]
    fn a_checkout_on_another_disk_than_its_git_folder_is_written_like_any() {
        let (host, [one, _]) = synced();
        let Some(other) = git_on_another_disk(&one) else {
            return;
        };
        let store = open(&host.sources().paths.cred);
        let apply = || {
            assert_eq!(
                unwritten(&apply_all(&store, &host.at(&one).ctx).unwrap()),
                None
            )
        };
        let read = |file: &str| std::fs::read_to_string(one.join(file)).unwrap();
        let write = |file: &str, text: &str| std::fs::write(one.join(file), text).unwrap();
        // Others write in the files, and a rule takes a team's.
        for (rule, takes) in [("", ""), ("!AGENTS.md\n", "AGENTS.md\n")] {
            write(".gitignore", "");
            let _ = std::fs::remove_file(one.join("AGENTS.md"));
            apply();
            for file in ["CLAUDE.local.md", "AGENTS.md"] {
                write(file, &(read(file) + "theirs\n"));
            }
            write(".gitignore", rule);
            put(&store, &Scope::Group(group_id("web")), "last");
            apply();
            assert!(read("CLAUDE.local.md").contains("a fact of last"));
            assert_eq!(read("AGENTS.md"), "theirs\n");
            assert_eq!(committed(&one), format!(".gitignore\n{takes}"));
        }

        for (rule, there, takes) in [
            ("!/.atem", ".atem/.AGENTS.md.atem-tmp-1", ""),
            ("*\n!*/\n!.gitignore", ".atem/.app.atem-tmp/SKILL.md", ""),
            ("", ".atem", ".atem\n"),
            ("", ".atem/notes", ".atem/notes\n"),
            ("link", ".atem", ".atem\n"),
        ] {
            git(&one, &["read-tree", "--empty"]);
            git(&one, &["clean", "-fdxq"]);
            apply();
            assert_eq!(in_files(&one), (vec!["app", "web"], vec!["app", "web"]));
            std::fs::write(other.path().join("git/info/exclude"), "").unwrap();
            write(".gitignore", rule);
            let there = one.join(there);
            if rule == "link" {
                std::os::unix::fs::symlink(other.path(), there).unwrap();
            } else {
                std::fs::create_dir_all(there.parent().unwrap()).unwrap();
                std::fs::write(there, "a fact").unwrap();
            }
            for _ in 0..2 {
                apply();
                assert_eq!(in_files(&one), (vec![], vec![]));
                assert_eq!(committed(&one), format!("{takes}.gitignore\n"));
            }
        }
    }

    /// Where Atem has no folder to move a skill into, it is deleted in its
    /// place, which Git ignores: what is left of it is in no commit.
    #[test]
    fn a_skill_that_cannot_be_moved_is_deleted_out_of_sight() {
        use std::os::unix::fs::PermissionsExt;
        let (host, [one, _]) = synced();
        let Some(_other) = git_on_another_disk(&one) else {
            return;
        };
        let store = open(&host.sources().paths.cred);
        let apply = || apply_all(&store, &host.at(&one).ctx).unwrap();
        apply();
        let skill = one.join(".claude/skills/app");
        let lock =
            |mode| std::fs::set_permissions(&skill, std::fs::Permissions::from_mode(mode)).unwrap();
        std::fs::write(one.join(".atem"), "").unwrap();
        lock(0o500);
        let report = apply();
        assert!(report.iter().any(|line| line.mark == Mark::Failed));
        assert_eq!(committed(&one), "");
        lock(0o700);
        apply();
        assert!(!skill.exists());
        assert_eq!(committed(&one), "");
    }

    /// Where Git doesn't answer or can't tell, or its exclude file can't be
    /// read, the checkout stays as it is and the user's own files are written.
    /// The store isn't locked while Git is asked.
    #[test]
    fn a_checkout_that_cannot_be_read_stays_as_it_is() {
        let (host, [one, two]) = synced();
        let paths = host.sources().paths.cred.clone();
        let store = open(&paths);
        for name in ["app", "global"] {
            store.mark_memory_deleted(&format!("mem_{name}")).unwrap();
        }
        let home = host.dir.path().join("home");
        let stays = |root: &Path, report: &[ReportLine], why: &str| {
            let failed = unwritten(report).unwrap();
            assert!(failed.contains(why), "{failed}");
            assert_eq!(in_files(root).0, ["app", "web"]);
            assert_eq!(in_files(&home).0, ["own"]);
        };
        let exclude = two.join(".git/info/exclude");
        std::fs::remove_file(&exclude).unwrap();
        std::fs::create_dir(&exclude).unwrap();
        let report = apply_all(&store, &host.at(&two).ctx).unwrap();
        stays(&two, &report, "exclude can't be read");
        std::fs::remove_dir(&exclude).unwrap();
        std::fs::write(two.join(".git/index"), "broken").unwrap();
        let report = apply_all(&store, &host.at(&two).ctx).unwrap();
        stays(&two, &report, "Git can't tell in ");

        let ctx = host.at(&one).ctx;
        std::fs::remove_file(home.join(".claude/CLAUDE.md")).unwrap();
        // Git waits for the other end of a pipe its configuration names.
        let pipe = one.join(".git/pipe");
        let path = std::ffi::CString::new(pipe.to_str().unwrap()).unwrap();
        // SAFETY: a valid path; the mode is this test's own.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        std::fs::write(one.join(".git/config"), "[include]\n\tpath = pipe\n").unwrap();
        let sync = std::thread::spawn(move || apply_all(&store, &ctx).unwrap());
        let store = open(&paths);
        // Longer than its reads before that take.
        let short = std::time::Duration::from_secs(1);
        store.test_conn().busy_timeout(short).unwrap();
        for _ in 0..50 {
            store.in_transaction(|| Ok(())).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!sync.is_finished(), "Git is still asked");
        stays(&one, &sync.join().unwrap(), "Git doesn't answer in ");
        assert!(home.join(".claude/CLAUDE.md").exists());
        assert!(detect_repo(&one).is_err());
    }

    /// A skill directory the user made stays when `atem skill add` took it
    /// in; once a sync wrote another version there, it is one Atem wrote.
    #[test]
    fn a_skill_directory_the_user_made_stays() {
        let (mut host, [one, two]) = synced();
        let paths = host.sources().paths.cred.clone();
        let store = open(&paths);
        let app = Scope::Group(group_id("app"));
        let dirs = [&one, &two].map(|root| root.join(".claude/skills/mine"));
        for dir in &dirs {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join("SKILL.md"), "# mine").unwrap();
        }
        let mut skill = store.get_skill(&app, "app").unwrap().unwrap();
        skill.name = "mine".into();
        skill.files = skills_fs::read_skill_dir(&dirs[0]).unwrap();
        for dir in &dirs {
            skills_fs::adopt(dir, &skill).unwrap();
        }
        store.put_skill(&skill).unwrap();
        for root in [&one, &two] {
            apply_all(&store, &host.at(root).ctx).unwrap();
        }
        skill.version = 2;
        store.put_skill(&skill).unwrap();
        apply_all(&store, &host.at(&two).ctx).unwrap();

        host.log.set_group("app", &[], false);
        host.commit();
        settle(&paths).unwrap();
        assert!(dirs[0].exists());
        assert!(!dirs[1].exists());
        assert!(!one.join(".agents/skills/mine").exists(), "Atem's own copy");
    }

    /// So it does when the skill is deleted on any host, in a repo of its own
    /// too.
    #[test]
    fn a_skill_directory_the_user_made_outlives_the_skill() {
        let (host, [one, _]) = synced();
        let store = open(&host.sources().paths.cred);
        let app = Scope::Group(group_id("app"));
        let dir = one.join(".claude/skills/mine");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("SKILL.md"), "# mine").unwrap();
        let mut skill = store.get_skill(&app, "app").unwrap().unwrap();
        skill.name = "mine".into();
        skill.files = skills_fs::read_skill_dir(&dir).unwrap();
        skills_fs::adopt(&dir, &skill).unwrap();
        skill.deleted = true;
        store.put_skill(&skill).unwrap();
        for repo in ["", ".claude/skills"] {
            git(&one.join(repo), &["init", "-q"]);
            apply_all(&store, &host.at(&one).ctx).unwrap();
            assert!(dir.join("SKILL.md").exists(), "{repo:?}");
        }
    }

    /// What Git tracks stays as it is, and is named.
    #[test]
    fn what_git_tracks_is_named_and_stays() {
        let (mut host, [one, _]) = synced();
        let paths = host.sources().paths.cred.clone();
        git(&one, &["add", "-f", "AGENTS.md", ".claude/skills/app"]);
        host.log.set_group("app", &[], false);
        host.commit();
        let (store, pairing) = (open(&paths), host.sources().paths.pairing);
        let list = store.in_transaction(|| compare(&store, &pairing));
        let list = list.unwrap().unwrap();
        let root = one.to_str().unwrap();
        let named = write_again(&store, paths.profile_dir(), &list, root).unwrap();
        let tracked = [".claude/skills/app", "AGENTS.md"].map(|at| one.join(at));
        assert_eq!(named, tracked.map(|at| at.to_str().unwrap().to_string()));
        assert!(
            std::fs::read_to_string(one.join("AGENTS.md"))
                .unwrap()
                .contains("a fact of app")
        );
        assert!(!store.due_checkouts().unwrap().contains(&root.to_string()));
    }

    /// A group has the `seq` of the entry that put this host in it: a later
    /// change of the group isn't one, and a leave or a removal ends it.
    #[test]
    fn a_group_has_the_entry_that_put_this_host_in_it() {
        let mut rig = Rig::new();
        let joined = |rig: &Rig| {
            rig.commit();
            let joined = committed_host(&rig.pairing).unwrap().joined();
            ["app", "web"].map(|group| joined.get(&group_id(group)).copied())
        };
        assert_eq!(joined(&rig), [Some(3), Some(4)]);
        rig.log.set_group("app", &[HOST], true);
        assert_eq!(joined(&rig), [Some(3), Some(4)]);
        rig.log.set_group("app", &[], true);
        assert_eq!(joined(&rig), [None, Some(4)]);
        rig.log.set_group("app", &[HOST], true);
        assert_eq!(joined(&rig), [Some(7), Some(4)]);
        rig.remove();
        rig.log.add_host(HOST, 2, &secret("paired again"));
        assert_eq!(joined(&rig), [None, None]);
        rig.log.set_group("web", &[HOST], false);
        assert_eq!(joined(&rig), [None, Some(10)]);
        rig.log.remove_group("web");
        assert_eq!(joined(&rig), [None, None]);
    }

    /// The text of what a host left is nowhere in the store's file any more,
    /// the search index included, which still finds the rest.
    #[test]
    fn the_stores_file_loses_the_text() {
        let mut rig = Rig::new();
        let store = open(&rig.paths);
        for (scope, content) in [
            (Scope::Group(group_id("app")), "zebra quokka plan"),
            (Scope::Global, "a small xylophone"),
        ] {
            store
                .upsert_memory(&Memory {
                    id: format!("mem_{content}"),
                    scope,
                    content: content.into(),
                    ..Memory::default()
                })
                .unwrap();
        }
        // Three letters no other word of the index begins like, and the text
        // in the whole file.
        let knowledge = ProfilePaths::in_dir(rig.paths.profile_dir()).knowledge;
        let holds = |word: &str, text: &str| {
            let blocks =
                "SELECT COUNT(*) FROM memories_fts_data WHERE instr(block, CAST(?1 AS BLOB))";
            let count = |r: &rusqlite::Row| r.get::<_, i64>(0);
            let blocks = store.test_conn().query_row(blocks, [word], count);
            let file = std::fs::read(&knowledge).unwrap();
            let in_file = file.windows(text.len()).any(|at| at == text.as_bytes());
            (blocks.unwrap() > 0, in_file)
        };
        let app = || holds("quo", "zebra quokka plan");
        let global = || holds("xyl", "a small xylophone");
        assert_eq!((app(), global()), ((true, true), (true, true)));
        rig.log.set_group("app", &[], false);
        rig.commit();
        rig.settle();
        assert_eq!((app(), global()), ((false, false), (true, true)));
        let query = SearchQuery {
            text: "xylophone".into(),
            limit: 9,
            ..SearchQuery::default()
        };
        assert_eq!(store.search_memories(&query).unwrap().len(), 1);
        rig.remove();
        rig.commit();
        rig.settle();
        assert_eq!(global(), (false, false));
    }
}
