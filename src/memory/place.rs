//! Where a memory, skill or vault command runs: this host, the checkout it
//! is in and this host's projects, with the scopes that apply there and the
//! scope an option names (designs/memory-and-vault-scopes.md "What a host
//! applies", "Adding"). Which project a session or a folder is in is
//! `runtime::session_project`'s to say.
use std::path::Path;

use anyhow::{Result, anyhow, bail};
use atem_client::membership::Membership;
use atem_client::session_project::ProjectRepos;

use crate::cli::ScopeArgs;
use crate::memory::adapters::Ctx;
use crate::memory::harvest::NoteScopes;
use crate::memory::model::Scope;
use crate::memory::repo::detect_repo;
use crate::profile::Sources;
use crate::runtime::session_project::Projects;

/// `--scope project` on a host in no project.
pub const NO_PROJECT: &str =
    "This host isn't in a project. Add it in Astation › Settings › Projects, or use --scope host.";

/// `--scope repo` in a folder with no Git remote.
pub const NO_REMOTE: &str = "This folder has no Git remote, so it has no repo scope. Use another --scope, or name a repo with --repo <remote>.";

/// Where a command runs, on this host's committed device list.
pub struct Here {
    pub ctx: Ctx,
    /// None while no list is pinned: no project then.
    list: Option<Membership>,
    /// The repos of this host's projects, as far as the runtime has read them.
    documents: ProjectRepos,
}

impl Here {
    /// In the folder `cwd`. Blocking; it reads this profile and the checkout,
    /// and asks no other process.
    pub fn at(src: &Sources, cwd: &Path, allow_tracked: bool) -> Result<Here> {
        #[cfg(test)]
        let home = crate::test_profile::dir().join("home");
        #[cfg(not(test))]
        let home = dirs::home_dir().ok_or_else(|| anyhow!("cannot find the home directory"))?;
        let atem_id = crate::identity::atem_id(&crate::auth::get_hostname());
        let list = match crate::session_protocol::membership::committed_head(&src.paths.pairing) {
            Ok((list, _)) => Some(list),
            Err(refused) if refused.state == "not_pinned" => None,
            Err(refused) => bail!(refused.text),
        };
        let profile = src.paths.cred.profile_dir();
        let documents = list
            .as_ref()
            .map(|_| ProjectRepos::default()) // C3-SHIM
            .unwrap_or_default();
        let mut here = Here {
            ctx: Ctx {
                home,
                repo: detect_repo(cwd),
                projects: list
                    .iter()
                    .flat_map(|list| list.host_projects(&atem_id))
                    .map(|p| (p.id.clone(), p.address.clone()))
                    .collect(),
                applied: Vec::new(),
                atem_id,
                allow_tracked,
            },
            list,
            documents,
        };
        here.ctx.applied = here.applied(profile);
        Ok(here)
    }

    /// In this process's folder.
    pub fn current(allow_tracked: bool) -> Result<Here> {
        Here::at(
            &Sources::current()?,
            &std::env::current_dir()?,
            allow_tracked,
        )
    }

    fn projects(&self) -> Projects<'_> {
        Projects {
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
    /// projects that hold it in a checkout inside the host's `folders`, then
    /// the host and `global`.
    fn applied(&self, profile: &Path) -> Vec<Scope> {
        let key = self.repo_key();
        let in_folders = |root: &Path| {
            let folders = crate::runtime::host_work::Config::load(profile)
                .config
                .roots();
            crate::runtime::workspace_launch::locate_local(&folders, root).is_some()
        };
        let mut applied = Vec::new();
        if let Some(repo) = &self.ctx.repo
            && !key.is_empty()
            && in_folders(&repo.root)
        {
            applied.push(Scope::Repo(key.into()));
            let projects = self.projects().matching(key);
            applied.extend(projects.iter().map(|p| Scope::Project(p.id.clone())));
        }
        applied.extend([Scope::Host(self.ctx.atem_id.clone()), Scope::Global]);
        applied
    }

    /// The project this command is in: its session's, else its folder's.
    /// An error while that can't be told.
    async fn project(&self) -> Result<Option<String>> {
        if self.ctx.projects.is_empty() {
            return Ok(None);
        }
        Ok(self.projects().of(self.repo_key(), None)) // C3-SHIM
    }

    /// Where what is added goes when no scope is named: the project, else
    /// this host.
    pub async fn default_scope(&self) -> Result<Scope> {
        let project = self.project().await?;
        Ok(project.map_or_else(|| Scope::Host(self.ctx.atem_id.clone()), Scope::Project))
    }

    /// The scope `told` names, else [`Here::default_scope`].
    pub async fn scope(&self, told: &ScopeArgs) -> Result<Scope> {
        if let Some(remote) = &told.repo {
            return atem_client::repo::repo_key_of_remote(remote)
                .map(Scope::Repo)
                .ok_or_else(|| anyhow!("--repo {remote:?} isn't a Git remote"));
        }
        if let Some(address) = &told.project {
            let list = self.list.as_ref();
            return list
                .and_then(|list| list.project_by_address(address))
                .filter(|project| self.ctx.projects.contains_key(&project.id))
                .map(|project| Scope::Project(project.id.clone()))
                .ok_or_else(|| anyhow!("This host is in no project {address}."));
        }
        match told.scope.as_deref() {
            None => self.default_scope().await,
            Some("global") => Ok(Scope::Global),
            Some("host") => Ok(Scope::Host(self.ctx.atem_id.clone())),
            Some("repo") => match self.repo_key() {
                "" => bail!(NO_REMOTE),
                key => Ok(Scope::Repo(key.into())),
            },
            Some("project") if self.ctx.projects.is_empty() => bail!(NO_PROJECT),
            Some("project") => match self.project().await? {
                Some(id) => Ok(Scope::Project(id)),
                None => {
                    let addresses: Vec<&str> =
                        self.ctx.projects.values().map(String::as_str).collect();
                    bail!(
                        "No single project matches here. Pick one with --project: {}.",
                        addresses.join(", ")
                    )
                }
            },
            Some(other) => bail!("no scope {other:?}"),
        }
    }

    /// The scopes of what Claude saved by itself in this checkout, and why
    /// the default one isn't known, if it isn't.
    pub async fn note_scopes(&self) -> (NoteScopes, Option<anyhow::Error>) {
        let repo = Some(self.repo_key()).filter(|key| !key.is_empty());
        let (default, unknown) = match self.default_scope().await {
            Ok(scope) => (Some(scope), None),
            Err(why) => (None, Some(why)),
        };
        let repo = repo.map(|key| Scope::Repo(key.into()));
        (NoteScopes { repo, default }, unknown)
    }
}
