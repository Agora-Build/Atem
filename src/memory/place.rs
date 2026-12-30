//! Where a memory, skill or vault command runs: this host, the checkout it
//! is in and this host's groups, with the scopes that apply there and the
//! scope an option names (designs/memory-and-vault-scopes.md "What a host
//! applies", "Adding"). Which group a session or a folder is in is
//! `runtime::session_group`'s to say.
use std::path::Path;

use anyhow::{Result, anyhow, bail};
use atem_client::credentials::Scope as CredScope;
use atem_client::membership::Membership;
use atem_client::session_group::GroupRepos;

use crate::cli::ScopeArgs;
use crate::creds::tools;
use crate::memory::adapters::{Ctx, ToolEntry};
use crate::memory::crypto::is_verified;
use crate::memory::harvest::NoteScopes;
use crate::memory::model::Scope;
use crate::memory::repo::{RepoInfo, detect_repo, repo_key_of};
use crate::memory::repo_names::labels_here;
use crate::paths::{CredPaths, ProfilePaths};
use crate::runtime::client::RuntimeClient;
use crate::runtime::group_documents::kept_documents;
use crate::runtime::session_group::{Caller, Groups};
use crate::session_protocol::membership::{committed_head, host_groups};

/// `--scope group` on a host in no group.
pub const NO_GROUP: &str =
    "This host isn't in a group. Add it to one in Astation › Agents, or use --scope host.";

/// `--scope repo` in a folder with no Git remote.
pub const NO_REMOTE: &str = "This folder has no Git remote, so it has no repo scope. Use another --scope, or name a repo with --repo <remote>.";

/// Where a command runs, on this host's committed device list.
pub struct Here {
    pub ctx: Ctx,
    /// None while no list is pinned: no group then.
    list: Option<Membership>,
    /// The repos of this host's groups, as far as the runtime has read them.
    documents: GroupRepos,
}

/// The device list this host committed; none while none is pinned.
fn pinned(paths: &ProfilePaths) -> Result<Option<Membership>> {
    match committed_head(&paths.pairing) {
        Ok((list, _)) => Ok(Some(list)),
        Err(refused) if refused.state == "not_pinned" => Ok(None),
        Err(refused) => bail!(refused.text),
    }
}

/// What agents on this host read of the agent tools (credentials.md "Agent
/// tools", "On the host"), as its profile has them now, whenever `ctx` was
/// made: nothing on one that isn't paired, verified and in its account's
/// device list. Blocking, without the network.
pub fn agent_tools(ctx: &Ctx) -> Result<Vec<ToolEntry>> {
    let paths = ProfilePaths::in_dir(&ctx.profile);
    let here = Here::on(
        &ctx.profile,
        pinned(&paths)?,
        ctx.atem_id.clone(),
        None,
        false,
    )?;
    here.tools(&paths)
}

impl Here {
    /// In the folder `cwd`. Blocking; it reads this profile and the checkout,
    /// and asks no other process.
    pub fn at(paths: &ProfilePaths, cwd: &Path, allow_tracked: bool) -> Result<Here> {
        Here::of(paths, detect_repo(cwd)?, allow_tracked)
    }

    /// In the checkout `repo`, or outside one. Blocking, as [`Here::at`].
    pub fn of(paths: &ProfilePaths, repo: Option<RepoInfo>, allow_tracked: bool) -> Result<Here> {
        let atem_id = crate::identity::atem_id(&crate::auth::get_hostname());
        let profile = paths.cred.profile_dir();
        Here::on(profile, pinned(paths)?, atem_id, repo, allow_tracked)
    }

    /// In the checkout `repo`, or outside one, on this host (`atem_id`) of
    /// the profile `profile` as `list` has it. Blocking, as [`Here::at`].
    pub fn on(
        profile: &Path,
        list: Option<Membership>,
        atem_id: String,
        repo: Option<RepoInfo>,
        allow_tracked: bool,
    ) -> Result<Here> {
        #[cfg(test)]
        let home = profile.join("home");
        #[cfg(not(test))]
        let home = dirs::home_dir().ok_or_else(|| anyhow!("cannot find the home directory"))?;
        let documents = list
            .as_ref()
            .map(|list| kept_documents(&crate::runtime::state_dir(profile), list, &atem_id))
            .unwrap_or_default();
        let labels = list
            .as_ref()
            .map(|list| labels_here(&CredPaths::in_dir(profile), list, &atem_id));
        let mut here = Here {
            ctx: Ctx {
                home,
                repo,
                labels: labels.unwrap_or_default(),
                groups: list
                    .as_ref()
                    .map(|list| host_groups(list, &atem_id))
                    .unwrap_or_default(),
                applied: Vec::new(),
                unread: Vec::new(),
                profile: profile.into(),
                atem_id,
                allow_tracked,
            },
            list,
            documents,
        };
        (here.ctx.applied, here.ctx.unread) = here.applied(profile);
        Ok(here)
    }

    /// In this process's folder.
    pub fn current(allow_tracked: bool) -> Result<Here> {
        let paths = ProfilePaths::default_paths();
        Here::at(&paths, &std::env::current_dir()?, allow_tracked)
    }

    fn groups(&self) -> Groups<'_> {
        Groups {
            list: self.list.as_ref(),
            repos: &self.documents,
            host_id: &self.ctx.atem_id,
        }
    }

    /// The checkout's repo key; `""`: none.
    fn repo_key(&self) -> &str {
        let repo = self.ctx.repo.as_ref();
        repo.and_then(|repo| repo.repo_key()).unwrap_or_default()
    }

    /// The scopes that apply here, the closest first: the repo and the
    /// groups that hold it in a checkout inside the host's `folders`, then
    /// the host and `global`; and the groups that may hold it too once their
    /// repos are read ([`Ctx::unread`]).
    fn applied(&self, profile: &Path) -> (Vec<Scope>, Vec<String>) {
        let key = self.repo_key();
        let folders = crate::runtime::host_work::Config::load(profile).roots;
        let (mut applied, mut unread) = (Vec::new(), Vec::new());
        if let Some(repo) = &self.ctx.repo
            && !key.is_empty()
            && folders.hold(&repo.root)
        {
            applied.push(Scope::Repo(key.into()));
            let groups = self.groups().matching(key);
            applied.extend(groups.iter().map(|p| Scope::Group(p.id.clone())));
            // Each is asked for by name: another that holds it says nothing
            // of this one.
            let named = self.ctx.groups.keys();
            let named = named.filter(|id| {
                self.groups()
                    .untold(key, Some(id), |of| of == *id)
                    .is_some()
            });
            unread = named.cloned().collect();
        }
        applied.extend([Scope::Host(self.ctx.atem_id.clone()), Scope::Global]);
        (applied, unread)
    }

    /// [`agent_tools`], on this list.
    fn tools(&self, paths: &ProfilePaths) -> Result<Vec<ToolEntry>> {
        let here = |list: &&Membership| list.host(&self.ctx.atem_id).is_some();
        let Some(list) = self.list.as_ref().filter(here) else {
            return Ok(Vec::new());
        };
        if !is_verified(paths)? {
            return Ok(Vec::new());
        }
        let shown = tools::kept(&paths.cred, list.account_id()).shown();
        let entries = shown.into_iter().filter_map(|entry| {
            Some(ToolEntry {
                kind: entry.kind,
                place: self.only_in(&entry.scopes)?,
                text: entry.text,
            })
        });
        Ok(entries.collect())
    }

    /// What an entry of the agent tools with `scopes` begins with: nothing
    /// when it is for the whole host. None when it doesn't apply here.
    fn only_in(&self, scopes: &[CredScope]) -> Option<String> {
        let mut places = Vec::new();
        for scope in scopes {
            match scope {
                CredScope::Global => return Some(String::new()),
                CredScope::Host(id) if *id == self.ctx.atem_id => return Some(String::new()),
                CredScope::Group(id) if self.ctx.groups.contains_key(id) => {
                    places.push(self.ctx.label(&Scope::Group(id.clone())));
                }
                CredScope::Repo(key) if !self.groups().matching(key).is_empty() => {
                    let label = self.ctx.labels.get(key).unwrap_or(key);
                    // Without its Git host.
                    places.push(
                        label
                            .split_once('/')
                            .map_or(&**label, |(_, repo)| repo)
                            .into(),
                    );
                }
                _ => {}
            }
        }
        (!places.is_empty()).then(|| format!("Only in {}: ", places.join(", ")))
    }

    /// The group this command is in ([`Here::group_of`] its session, as
    /// the runtime says). A runtime that can't be asked is an error, never
    /// "in no session".
    async fn group(&self) -> Result<Option<String>> {
        if self.ctx.groups.is_empty() {
            return Ok(None);
        }
        // An agent's command never replaces the runtime it runs in.
        let mut runtime = RuntimeClient::reconnect().await?;
        self.group_of(crate::runtime::commands::caller(&mut runtime).await?)
    }

    /// The group of the session `caller` is in, else this folder's; or why
    /// it can't be told yet.
    fn group_of(&self, caller: Caller) -> Result<Option<String>> {
        let place = match (caller.untold, caller.place) {
            (Some(why), _) => Err(why),
            (None, Some(place)) => Ok(place),
            (None, None) => self.groups().place(self.repo_key(), None),
        };
        Ok(place.map_err(|why| anyhow!(why))?.group)
    }

    /// Where what is added goes when no scope is named: the group, else
    /// this host.
    pub async fn default_scope(&self) -> Result<Scope> {
        Ok(self.group_or_host(self.group().await?))
    }

    fn group_or_host(&self, group: Option<String>) -> Scope {
        group.map_or_else(|| Scope::Host(self.ctx.atem_id.clone()), Scope::Group)
    }

    /// The scope `told` names, else [`Here::default_scope`].
    pub async fn scope(&self, told: &ScopeArgs) -> Result<Scope> {
        if let Some(remote) = &told.repo {
            return repo_key_of(remote)
                .map(Scope::Repo)
                .ok_or_else(|| anyhow!("--repo {remote:?} isn't a Git remote"));
        }
        if let Some(address) = &told.group {
            return self
                .groups()
                .named(address)
                .map(|group| Scope::Group(group.id.clone()))
                .ok_or_else(|| anyhow!("This host is in no group {address}."));
        }
        match told.scope.as_deref() {
            None => self.default_scope().await,
            Some("global") => Ok(Scope::Global),
            Some("host") => Ok(Scope::Host(self.ctx.atem_id.clone())),
            Some("repo") => match self.repo_key() {
                "" => bail!(NO_REMOTE),
                key => Ok(Scope::Repo(key.into())),
            },
            Some("group") if self.ctx.groups.is_empty() => bail!(NO_GROUP),
            Some("group") => match self.group().await? {
                Some(id) => Ok(Scope::Group(id)),
                None => {
                    let addresses: Vec<&str> =
                        self.ctx.groups.values().map(String::as_str).collect();
                    bail!(
                        "No single group matches here. Pick one with --group: {}.",
                        addresses.join(", ")
                    )
                }
            },
            Some(other) => bail!("no scope {other:?}"),
        }
    }

    /// The scopes of what Claude saved by itself in this checkout: its repo,
    /// and its own group, else this host, whatever session asks.
    pub fn note_scopes(&self) -> NoteScopes {
        let repo = Some(self.repo_key()).filter(|key| !key.is_empty());
        let place = self.groups().place(self.repo_key(), None);
        NoteScopes {
            repo: repo.map(|key| Scope::Repo(key.into())),
            default: place.map(|place| self.group_or_host(place.group)),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::memory::crypto::write_private;
    use crate::memory::fake_astation::commit_list;
    use crate::profile::Sources;
    use crate::runtime::session_group::Place;
    use crate::session_protocol::membership::r9log::{TestLog, group_id, secret};
    use atem_client::group_repos::ReposDocument;

    pub const ATEM: &str = "github.com/agora-build/atem";
    const STATION: &str = "github.com/agora-build/station";

    /// A temp profile whose host is in its account's device list, and a
    /// folder in its `folders`.
    pub struct Host {
        pub dir: tempfile::TempDir,
        _scope: crate::test_profile::Scope,
        pub id: String,
        pub log: TestLog,
    }

    impl Host {
        pub fn new() -> Self {
            let (dir, scope) = crate::test_profile::temp();
            let id = crate::identity::atem_id(&crate::auth::get_hostname());
            let mut log = TestLog::genesis("acct", &secret("place astation"));
            log.add_host(&id, 1, &secret("place host"));
            log.add_host("dev-2", 1, &secret("place other"));
            let host = Self {
                dir,
                _scope: scope,
                id,
                log,
            };
            let folder = std::fs::canonicalize(host.dir.path()).unwrap().join("work");
            std::fs::create_dir(&folder).unwrap();
            let toml = format!("folders = [{:?}]\n", folder.to_str().unwrap());
            write_private(&host.dir.path().join("runtime.toml"), toml.as_bytes()).unwrap();
            host.commit();
            host
        }

        pub fn sources(&self) -> Sources {
            Sources::in_dir(self.dir.path())
        }

        pub fn commit(&self) {
            commit_list(&self.sources().paths.cred, &self.log.log, &self.id);
        }

        /// A group at `address` on `host` that holds `repos`, its document
        /// kept here when `read`. Its id.
        pub fn group(&mut self, address: &str, host: &str, repos: &[&str], read: bool) -> String {
            let document = ReposDocument::build(&group_id(address), repos).unwrap();
            let hash = document.repos_hash();
            let id = (self.log).set_group_repos(address, &[host], false, Some(hash));
            if read {
                let kept = crate::runtime::state_dir(self.dir.path())
                    .join(crate::runtime::group_documents::DIR)
                    .join(hash.to_hex());
                write_private(&kept, document.bytes()).unwrap();
            }
            self.commit();
            id
        }

        /// A checkout of `repo` (`""`: with no remote) at `path` in the
        /// profile's directory.
        pub fn checkout(&self, path: &str, repo: &str) -> std::path::PathBuf {
            let dir = self.dir.path().join(path);
            std::fs::create_dir_all(&dir).unwrap();
            let url = format!("https://{repo}.git");
            let origin = ["remote", "add", "origin", &url];
            let steps = [&["init", "-q"][..], &origin];
            for args in &steps[..if repo.is_empty() { 1 } else { 2 }] {
                git(&dir, args);
            }
            dir
        }

        pub fn at(&self, cwd: &Path) -> Here {
            Here::at(&self.sources().paths, cwd, false).unwrap()
        }

        fn own(&self) -> Scope {
            Scope::Host(self.id.clone())
        }
    }

    pub fn git(dir: &Path, args: &[&str]) -> String {
        let mut git = std::process::Command::new("git");
        let out = git.arg("-C").arg(dir).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    }

    fn told(scope: Option<&str>, repo: Option<&str>, group: Option<&str>) -> ScopeArgs {
        ScopeArgs {
            scope: scope.map(str::to_string),
            repo: repo.map(str::to_string),
            group: group.map(str::to_string),
        }
    }

    /// A repo shows as a document of this host's groups spells it, when
    /// nothing recorded here spells it better.
    #[test]
    fn a_repo_shows_as_a_groups_document_spells_it() {
        let mut host = Host::new();
        let mine = host.id.clone();
        let (station, core) = ("github.com/Agora-Build/Astation", "github.com/Acme/core");
        host.group("ours", &mine, &[ATEM, station], true);
        host.group(
            "ops",
            &mine,
            &["github.com/Agora-Build/astation", core],
            true,
        );
        host.group("there", "dev-2", &["github.com/Else/Where"], true);
        let labels = host.at(host.dir.path()).ctx.labels;
        let shown = [core, station, ATEM].map(|l| (l.to_ascii_lowercase(), l.to_string()));
        assert_eq!(labels, shown.into());
    }

    /// An entry of the agent tools applies on a host by any of its scopes,
    /// and says where when that isn't the whole host; a tool only where its
    /// command is, on the `PATH` the runtime's agents have. Nothing on a host
    /// that isn't paired, verified and in its account's list.
    #[test]
    fn what_agents_here_read_of_the_agent_tools() {
        use crate::memory::device_keys::DeviceKeys;
        use crate::memory::fake_astation::{ACCOUNT, ASTATION_ID, pin};
        use crate::memory::statements::FakeAstation;
        use crate::session_protocol::membership::r9log::MAC;
        use atem_client::membership::entry::Action;
        let mut host = Host::new();
        let paths = host.sources().paths;
        let mine = host.id.clone();
        let portal = host.group("Portal", &mine, &["github.com/Agora-Build/Portal"], true);
        let there = host.group("there", "dev-2", &[ATEM], true);
        let read = |host: &Host| -> Vec<(String, Option<String>)> {
            let tools = agent_tools(&host.at(host.dir.path()).ctx).unwrap();
            tools.into_iter().map(|t| (t.place, t.text)).collect()
        };
        let keep = |version: u64, json: serde_json::Value| {
            let row = tools::row_of(&json.to_string()).unwrap();
            tools::keep(&paths.cred, ACCOUNT, version, Some((version, row))).unwrap();
        };
        assert_eq!(read(&host), [], "not paired");
        let paired = crate::pairing::tests::paired_record(ASTATION_ID);
        paired.save(&paths.pairing).unwrap();
        assert_eq!(read(&host), [], "not verified");
        pin(
            &paths.cred,
            &FakeAstation::new(),
            &DeviceKeys::generate(),
            true,
        );

        // No row, and one that holds nothing: the built-in ones that are on.
        let built_in = read(&host);
        assert!(
            built_in[0]
                .1
                .as_ref()
                .unwrap()
                .contains("make an HTML page")
        );
        assert!(built_in[1].1.as_ref().unwrap().contains("atem serv files"));
        assert_eq!(built_in[2..], [(String::new(), None)], "memory");
        keep(
            1,
            serde_json::json!({"v":1,"kind":"tools","tools":[],"rules":[]}),
        );
        assert_eq!(read(&host), built_in);

        let own = |id: &str, on: bool, scopes: &[(&str, &str)]| {
            let scopes: Vec<_> = scopes
                .iter()
                .map(|(scope, id)| match id.is_empty() {
                    true => serde_json::json!({"scope": scope}),
                    false => serde_json::json!({"scope": scope, "id": id}),
                })
                .collect();
            let id = format!("my-{id}");
            serde_json::json!({"id":id,"name":id,"on":on,"scopes":scopes,"text":id})
        };
        let command = |mut entry: serde_json::Value, command: &str| {
            entry["command"] = command.into();
            entry
        };
        let repo = "github.com/agora-build/portal";
        let off = |id: &str| serde_json::json!({"id":id,"on":false,"scopes":[{"scope":"global"}]});
        keep(
            2,
            serde_json::json!({"v":1,"kind":"tools",
            "tools":[
                command(own("sh", true, &[("global", "")]), "sh"),
                off("files"),
                command(own("gone", true, &[("global", "")]), "no-such-program-here"),
                command(own("lamp", true, &[("host", &mine)]), "lamp"),
                off("memory"),
            ],
            "rules":[
                own("group", true, &[("group", &portal)]),
                off("review"),
                own("repo", true, &[("repo", repo), ("repo", ATEM)]),
                own("both", true, &[("repo", repo), ("host", "dev-2"), ("group", &portal)]),
                own("off", false, &[("global", "")]),
                own("elsewhere", true, &[("host", "dev-2"), ("group", &there), ("repo", ATEM)]),
                own("here", true, &[("group", &portal), ("host", &mine)]),
            ]}),
        );
        let lines = |host: &Host| -> Vec<String> {
            let read = read(host).into_iter();
            read.map(|(place, text)| place + &text.unwrap()).collect()
        };
        let mut shown = vec![
            "Only in group Portal: my-group",
            "Only in Agora-Build/Portal: my-repo",
            "Only in Agora-Build/Portal, group Portal: my-both",
            "my-here",
            "my-sh",
        ];
        assert_eq!(lines(&host), shown);

        // The `PATH` kept with the row counts, whatever this process has.
        let bin = host.dir.path().join("bin");
        crate::paths::write_test_file(&bin.join("lamp"), "");
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(bin.join("lamp"), mode).unwrap();
        let kept = std::fs::read(&paths.cred.cred_tools).unwrap();
        let mut kept: serde_json::Value = serde_json::from_slice(&kept).unwrap();
        kept["path"] = format!("/usr/bin:/bin:{}", bin.display()).into();
        write_private(&paths.cred.cred_tools, kept.to_string().as_bytes()).unwrap();
        shown.push("my-lamp");
        assert_eq!(lines(&host), shown);

        // Its account removed it.
        let removal = Action::RemoveHost { host_id: mine };
        host.log.append(MAC, removal);
        host.commit();
        assert_eq!(read(&host), []);
    }

    /// The repo's scope and every group of this host that holds it apply
    /// in its checkout inside the host's `folders`; elsewhere only this
    /// host's and `global`.
    #[test]
    fn what_applies_where_it_runs() {
        let mut host = Host::new();
        let inside = host.checkout("work/atem", ATEM);
        let last = [host.own(), Scope::Global];
        let repo = Scope::Repo(ATEM.into());
        let in_repo = [&[repo.clone()][..], &last].concat();
        assert_eq!(host.at(&inside).ctx.applied, in_repo);
        let mine = host.id.clone();
        let a = host.group("atem", &mine, &[ATEM, STATION], true);
        let b = host.group("ops", &mine, &[ATEM], true);
        host.group("web", &mine, &[STATION], true);
        host.group("there", "dev-2", &[ATEM], true);
        host.group("unread", &mine, &[ATEM], false);
        let applied = host.at(&inside).ctx.applied;
        assert_eq!((&applied[0], &applied[3..]), (&repo, &last[..]));
        let mut groups = [a, b].map(Scope::Group);
        groups.sort();
        let mut found = applied[1..3].to_vec();
        found.sort();
        assert_eq!(found, groups);

        let outside = host.checkout("elsewhere/atem", ATEM);
        assert_eq!(host.at(&outside).ctx.applied, last);
        let bare = host.checkout("work/bare", "");
        assert_eq!(host.at(&bare).ctx.applied, last);
        assert_eq!(host.at(host.dir.path()).ctx.applied, last);
    }

    /// A checkout is inside the host's `folders` when its canonical root is
    /// one of them or below one: the folder itself, a worktree where Claude
    /// Code makes its own, and one a symlink leads to. Not one a symlink in
    /// a folder leads out to, nor one in a folder whose name only starts
    /// alike.
    #[test]
    fn a_checkout_inside_the_folders() {
        let host = Host::new();
        let applies = |path: &Path| {
            let applied = host.at(path).ctx.applied;
            applied.contains(&Scope::Repo(ATEM.into()))
        };
        let folder = host.checkout("work", ATEM);
        assert!(applies(&folder), "the folder itself");
        let atem = host.checkout("work/atem", ATEM);
        let commit = ["-c", "user.name=t", "-c", "user.email=t@example.com"];
        let commit = [&commit[..], &["-c", "commit.gpgsign=false", "commit"]].concat();
        git(
            &atem,
            &[&commit[..], &["-q", "--allow-empty", "-m", "first"]].concat(),
        );
        git(&atem, &["worktree", "add", "-q", ".claude/worktrees/fix"]);
        assert!(applies(&atem.join(".claude/worktrees/fix")), "a worktree");

        let sibling = host.checkout("work2/atem", ATEM);
        assert!(!applies(&sibling), "work2 isn't work");
        let link = |to: &Path, at: std::path::PathBuf| {
            std::os::unix::fs::symlink(to, &at).unwrap();
            at
        };
        assert!(!applies(&link(&sibling, folder.join("out"))), "led out");
        assert!(applies(&link(&atem, host.dir.path().join("in"))), "led in");
    }

    /// In a session it is the session's group, else the one group that
    /// holds the folder's repo; an error while that can't be told. What
    /// Claude saved in the folder goes to the folder's, in a session too.
    #[test]
    fn the_group_it_runs_in() {
        let mut host = Host::new();
        let mine = host.id.clone();
        let atem = host.group("atem", &mine, &[ATEM], true);
        let station = host.group("station", &mine, &[STATION], true);
        let checkout = host.checkout("work/atem", ATEM);
        let here = host.at(&checkout);
        let folder = |here: &Here| here.group_of(Caller::default());
        assert_eq!(folder(&here).unwrap(), Some(atem.clone()));
        let home = host.at(host.dir.path());
        assert_eq!(folder(&home).unwrap(), None);
        let notes = here.note_scopes();
        assert_eq!(notes.repo, Some(Scope::Repo(ATEM.into())));
        assert_eq!(notes.default, Ok(Scope::Group(atem)));
        let notes = home.note_scopes();
        assert_eq!((notes.repo, notes.default), (None, Ok(host.own())));

        let session = |group: Option<&String>| Place {
            group: group.cloned(),
            ..Place::default()
        };
        let of = |place| here.group_of(Caller::in_session("s1", place));
        assert_eq!(of(Ok(session(Some(&station)))).unwrap(), Some(station));
        assert_eq!(of(Ok(session(None))).unwrap(), None);
        let error = of(Err("why".into())).unwrap_err();
        assert_eq!(error.to_string(), "why");

        // Two groups hold it: no single one. A third can't be read yet.
        host.group("ops", &mine, &[ATEM], true);
        let several = host.at(&checkout);
        assert_eq!(folder(&several).unwrap(), None);
        assert_eq!(several.note_scopes().default, Ok(host.own()));
        let other = host.checkout("work/other", "github.com/agora-build/other");
        host.group("unread", &mine, &["github.com/agora-build/other"], false);
        let untold = host.at(&other);
        let error = folder(&untold).unwrap_err().to_string();
        assert!(error.contains("group unread aren't read"), "{error}");
        assert_eq!(untold.note_scopes().default, Err(error));
    }

    /// The scopes the options name, and the three refusals
    /// (memory-and-vault-scopes.md "Adding"); with none named on a host in
    /// no group, this host's.
    #[tokio::test]
    async fn the_scope_an_option_names() {
        let mut host = Host::new();
        let checkout = host.checkout("work/atem", ATEM);
        let (here, home) = (host.at(&checkout), host.at(host.dir.path()));
        let refused = async |here: &Here, told| here.scope(&told).await.unwrap_err().to_string();
        let group = || told(Some("group"), None, None);
        assert_eq!(refused(&here, group()).await, NO_GROUP);
        let repo = || told(Some("repo"), None, None);
        assert_eq!(refused(&home, repo()).await, NO_REMOTE);
        assert_eq!(here.default_scope().await.unwrap(), host.own());

        let mine = host.id.clone();
        let atem = host.group("atem", &mine, &[ATEM], true);
        host.group("there", "dev-2", &[STATION], true);
        let here = host.at(&checkout);
        for (told, want) in [
            (repo(), Scope::Repo(ATEM.into())),
            (told(Some("host"), None, None), host.own()),
            (told(Some("global"), None, None), Scope::Global),
            (
                told(None, Some("git@github.com:Agora-Build/Station.git"), None),
                Scope::Repo(STATION.into()),
            ),
            (told(None, Some(STATION), None), Scope::Repo(STATION.into())),
            (told(None, None, Some("atem")), Scope::Group(atem)),
        ] {
            assert_eq!(here.scope(&told).await.unwrap(), want, "{told:?}");
        }
        for address in ["there", "nowhere"] {
            let error = refused(&here, told(None, None, Some(address))).await;
            assert_eq!(error, format!("This host is in no group {address}."));
        }
        let error = refused(&here, told(None, Some("not a remote"), None)).await;
        assert_eq!(error, "--repo \"not a remote\" isn't a Git remote");
    }
}
