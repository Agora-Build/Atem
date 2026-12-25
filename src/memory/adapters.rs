//! Cross-agent apply: one canonical store, written into each agent's native
//! locations. Agents only declare paths and instruction lines; one shared
//! code path does the writing and the safety checks.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use atem_client::rows::scope::RowScope;
use crate::memory::block::{self, CODEX_CAPTURE_INSTRUCTION, CODEX_REPLACE_INSTRUCTION, CREDENTIAL_INSTRUCTION};
use crate::memory::gitguard;
use crate::memory::model::{Memory, Scope, Skill};
use crate::memory::repo::{repo_name, RepoInfo};
use crate::memory::skills_fs::{self, DirState, SkillMarker};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Applied,
    Skipped,
    Clash,
}

impl Mark {
    pub fn symbol(&self) -> &'static str {
        match self {
            Mark::Applied => "✓",
            Mark::Skipped => "◐",
            Mark::Clash => "✗",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReportLine {
    pub mark: Mark,
    pub target: String,
    pub detail: String,
}

impl ReportLine {
    pub fn render(&self) -> String {
        format!("{} {:<44} {}", self.mark.symbol(), self.target, self.detail)
    }
}

/// This host, where on it a command runs, and which scopes apply there.
#[derive(Debug, Clone)]
pub struct Ctx {
    pub home: PathBuf,
    /// The checkout it runs in.
    pub repo: Option<RepoInfo>,
    /// This host's `atem_id`.
    pub atem_id: String,
    pub allow_tracked: bool,
    /// This host's projects at its committed device list: address by id.
    pub projects: BTreeMap<String, String>,
    /// The scopes that apply where it runs, the closest first
    /// (memory-and-vault-scopes.md "What a host applies").
    pub applied: Vec<Scope>,
}

impl Ctx {
    /// Whether this host may keep a row in `scope`: never another host's, nor
    /// one of a project it isn't in.
    pub fn sent(&self, scope: &RowScope) -> bool {
        match scope.scope() {
            "host" => scope.host() == self.atem_id,
            "project" => self.projects.contains_key(scope.project()),
            _ => true,
        }
    }

    pub fn applies(&self, scope: &Scope) -> bool {
        self.applied.contains(scope)
    }

    /// `scope` as it is shown: a project by its address.
    pub fn label(&self, scope: &Scope) -> String {
        match scope {
            Scope::Global => "global".into(),
            Scope::Host(id) if *id == self.atem_id => "host".into(),
            Scope::Host(id) => format!("host {id}"),
            Scope::Project(id) => format!("project {}", self.projects.get(id).unwrap_or(id)),
            Scope::Repo(repo) => format!("repo {}", repo_name(repo, self.repo.as_ref())),
        }
    }
}

/// Where a scope's facts and skills are written: a repo's and a project's in
/// the checkout, a host's and the global ones in the user's own files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    User,
    Checkout,
}

impl Level {
    fn of(scope: &Scope) -> Level {
        match scope {
            Scope::Repo(_) | Scope::Project(_) => Level::Checkout,
            Scope::Host(_) | Scope::Global => Level::User,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Agent {
    Claude,
    Codex,
}

impl Agent {
    pub fn all() -> [Agent; 2] {
        [Agent::Claude, Agent::Codex]
    }

    pub fn discover(&self, ctx: &Ctx) -> bool {
        match self {
            Agent::Claude => ctx.home.join(".claude").is_dir(),
            Agent::Codex => ctx.home.join(".codex").is_dir(),
        }
    }

    pub fn global_memory_file(&self, ctx: &Ctx) -> PathBuf {
        match self {
            Agent::Claude => ctx.home.join(".claude").join("CLAUDE.md"),
            Agent::Codex => ctx.home.join(".codex").join("AGENTS.md"),
        }
    }

    pub fn checkout_memory_file(&self, repo_root: &Path) -> PathBuf {
        match self {
            Agent::Claude => repo_root.join("CLAUDE.local.md"),
            Agent::Codex => repo_root.join("AGENTS.md"),
        }
    }

    /// Where the skills of `scope` are installed, and the checkout that is in.
    pub fn skills_root<'a>(&self, ctx: &'a Ctx, scope: &Scope) -> Option<(PathBuf, Option<&'a Path>)> {
        self.skills_dir(ctx, Level::of(scope))
    }

    /// Every directory Atem installs skills in from here.
    pub fn skills_roots(&self, ctx: &Ctx) -> Vec<PathBuf> {
        let levels = [Level::User, Level::Checkout];
        levels.into_iter().filter_map(|level| self.skills_dir(ctx, level)).map(|(root, _)| root).collect()
    }

    fn skills_dir<'a>(&self, ctx: &'a Ctx, level: Level) -> Option<(PathBuf, Option<&'a Path>)> {
        let checkout = match level {
            Level::User => None,
            Level::Checkout => Some(ctx.repo.as_ref()?.root.as_path()),
        };
        let dot = match self {
            Agent::Claude => ".claude",
            Agent::Codex => ".agents",
        };
        Some((checkout.unwrap_or(&ctx.home).join(dot).join("skills"), checkout))
    }

    pub fn instructions(&self) -> Vec<&'static str> {
        match self {
            Agent::Claude => vec![CREDENTIAL_INSTRUCTION],
            Agent::Codex => vec![CODEX_CAPTURE_INSTRUCTION, CODEX_REPLACE_INSTRUCTION, CREDENTIAL_INSTRUCTION],
        }
    }

    /// Codex's block shows each fact's short id so it can run `atem memory replace <id>`.
    pub fn shows_ids(&self) -> bool {
        *self == Agent::Codex
    }

    /// Claude already has the repo's memories it saved itself on this host
    /// (they live in its own memory directory of that checkout). Those it
    /// saved that got another scope are still written, since that directory
    /// isn't loaded in other checkouts.
    pub fn skips_echo(&self, m: &Memory, ctx: &Ctx) -> bool {
        *self == Agent::Claude && matches!(m.scope, Scope::Repo(_))
            && m.source_agent == "claude" && m.source_machine == ctx.atem_id
    }
}

pub fn valid_skill_name(n: &str) -> bool {
    !n.is_empty() && n != "." && n != ".."
        && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// How close a scope is to the agent: when skills share a name, the closest
/// one's keeps it.
fn distance(scope: &Scope) -> usize {
    match scope {
        Scope::Repo(_) => 0,
        Scope::Project(_) => 1,
        Scope::Host(_) => 2,
        Scope::Global => 3,
    }
}

/// The skills installed at `level`, each with its directory's name: its own,
/// or `<name>-<scope>` when a closer scope's skill has that name, or
/// `<name>-<project address>` when another project's has it. The user's own
/// skills directory serves every checkout, so there a skill gives way to a
/// closer one of any repo or project of this host.
fn installs<'a>(ctx: &Ctx, skills: &'a [Skill], level: Level) -> Vec<(String, &'a Skill)> {
    let here = |s: &&Skill| !s.deleted && ctx.applies(&s.scope);
    let on_host = |s: &&Skill| {
        !s.deleted && match &s.scope {
            Scope::Repo(_) => !s.scope.is_unnamed(),
            Scope::Project(id) => ctx.projects.contains_key(id),
            _ => ctx.applies(&s.scope),
        }
    };
    let rivals: Vec<&Skill> = match level {
        Level::User => skills.iter().filter(on_host).collect(),
        Level::Checkout => skills.iter().filter(here).collect(),
    };
    skills.iter()
        .filter(|s| here(s) && Level::of(&s.scope) == level)
        .map(|s| {
            let mut same = rivals.iter().filter(|r| r.name == s.name && r.scope != s.scope);
            let name = match &s.scope {
                Scope::Project(id) if same.clone().any(|r| matches!(r.scope, Scope::Project(_))) => {
                    format!("{}-{}", s.name, ctx.projects.get(id).unwrap_or(id))
                }
                scope if same.any(|r| distance(&r.scope) < distance(scope)) => format!("{}-{}", s.name, scope.name()),
                _ => s.name.clone(),
            };
            (name, s)
        })
        .collect()
}

/// The report targets `apply_skills` uses for this skill (one per agent).
pub fn skill_targets(ctx: &Ctx, skills: &[Skill], scope: &Scope, name: &str) -> Vec<String> {
    let installed: Vec<String> = installs(ctx, skills, Level::of(scope)).into_iter()
        .filter(|(_, s)| s.scope == *scope && s.name == name)
        .map(|(installed, _)| installed)
        .collect();
    Agent::all().iter()
        .filter_map(|a| a.skills_root(ctx, scope))
        .flat_map(|(root, _)| installed.iter().map(move |name| root.join(name)))
        .map(|dir| display_path(&dir, ctx))
        .collect()
}

fn display_path(p: &Path, ctx: &Ctx) -> String {
    match p.strip_prefix(&ctx.home) {
        Ok(rel) => format!("~/{}", rel.display()),
        Err(_) => p.display().to_string(),
    }
}

fn line(mark: Mark, target: String, detail: impl Into<String>) -> ReportLine {
    ReportLine { mark, target, detail: detail.into() }
}

/// Every fact whose scope applies here (`Ctx::applied`): never one of a repo
/// this host can't name.
pub fn apply_memory(agent: Agent, ctx: &Ctx, mems: &[Memory]) -> Vec<ReportLine> {
    let at = |level: Level| -> Vec<Memory> {
        mems.iter()
            .filter(|m| Level::of(&m.scope) == level && m.is_valid() && ctx.applies(&m.scope) && !agent.skips_echo(m, ctx))
            .cloned().collect()
    };
    let mut report = vec![write_block(&agent.global_memory_file(ctx), None, &at(Level::User), agent, ctx)];
    if let Some(repo) = &ctx.repo {
        report.push(write_block(&agent.checkout_memory_file(&repo.root), Some(&repo.root), &at(Level::Checkout), agent, ctx));
    }
    report
}

/// Write via a sibling temp file + rename, so a crash never leaves a
/// half-written instruction file. A symlink (e.g. into a dotfiles repo) is
/// followed and the file it points at is replaced, keeping the link.
fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let real = match std::fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_symlink() => match std::fs::canonicalize(path) {
            Ok(p) => p,
            // Dangling link: write where it points.
            Err(_) => {
                let to = std::fs::read_link(path)?;
                path.parent().map(|d| d.join(&to)).unwrap_or(to)
            }
        },
        _ => path.to_path_buf(),
    };
    let dir = real.parent().ok_or_else(|| std::io::Error::other("no parent directory"))?;
    let name = real.file_name().ok_or_else(|| std::io::Error::other("no file name"))?;
    // Unpredictable name + create_new (O_EXCL): an entry planted at the temp
    // path — e.g. a symlink committed by a malicious repo — is never opened,
    // so the write can't be redirected outside the target's directory.
    let tmp = dir.join(format!(".{}.atem-tmp-{}", name.to_string_lossy(), uuid::Uuid::new_v4().simple()));
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let result = (|| {
        use std::io::Write;
        file.write_all(text.as_bytes())?;
        if let Ok(md) = std::fs::metadata(&real) {
            file.set_permissions(md.permissions())?;
        }
        file.sync_all()?;
        std::fs::rename(&tmp, &real)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn write_block(path: &Path, repo_root: Option<&Path>, mems: &[Memory], agent: Agent, ctx: &Ctx) -> ReportLine {
    let target = display_path(path, ctx);
    if tracked(path, repo_root, ctx) {
        return line(Mark::Skipped, target, "skipped: tracked by git");
    }
    let existed = path.exists();
    let current = if existed {
        match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => return line(Mark::Skipped, target, format!("skipped: unreadable ({})", e)),
        }
    } else {
        String::new()
    };
    let sel = block::select_entries(mems, |scope| ctx.label(scope), agent.shows_ids());
    let rendered = block::render_block(&sel, &agent.instructions());
    let next = match block::splice(&current, &rendered) {
        Ok(n) => n,
        Err(e) => return line(Mark::Skipped, target, format!("skipped: {}", e)),
    };
    if next != current {
        if let Some(dir) = path.parent()
            && let Err(e) = std::fs::create_dir_all(dir) {
            return line(Mark::Skipped, target, format!("skipped: {}", e));
        }
        if let Err(e) = write_atomic(path, &next) {
            return line(Mark::Skipped, target, format!("skipped: {}", e));
        }
    }
    if let (Some(root), false) = (repo_root, existed) {
        let _ = gitguard::exclude_locally(root, path);
    }
    line(Mark::Applied, target, format!("{} memories", sel.entries.len()))
}

/// Every skill whose scope applies here, installed under its name here
/// (`installs`). A directory Atem wrote for a skill that has no such name any
/// more (deleted, no longer applied, renamed) is removed.
pub fn apply_skills(agent: Agent, ctx: &Ctx, skills: &[Skill]) -> Vec<ReportLine> {
    let mut report = Vec::new();
    for level in [Level::User, Level::Checkout] {
        let Some((root, checkout)) = agent.skills_dir(ctx, level) else { continue };
        let installs = installs(ctx, skills, level);
        report.extend(remove_left(&root, checkout, level, &installs, skills, ctx));
        for (name, s) in installs {
            report.push(if valid_skill_name(&s.name) {
                apply_one_skill(&root.join(name), checkout, s, ctx)
            } else {
                line(Mark::Clash, display_path(&root, ctx), format!("skipped: invalid skill name {:?}", s.name))
            });
        }
    }
    report
}

/// Removes the directories in `root` that hold a skill of `skills` and
/// aren't in `installs`. One of a skill this store doesn't have is left.
fn remove_left(root: &Path, checkout: Option<&Path>, level: Level, installs: &[(String, &Skill)], skills: &[Skill], ctx: &Ctx) -> Vec<ReportLine> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root).into_iter().flatten().flatten().map(|e| e.path()).collect();
    dirs.sort();
    dirs.iter()
        .filter(|dir| !installs.iter().any(|(name, _)| dir.file_name().is_some_and(|at| at == name.as_str())))
        .filter_map(|dir| {
            let DirState::Managed(marker) = skills_fs::dir_state(dir) else { return None };
            let known = skills.iter().any(|s| s.scope == marker.scope && s.name == marker.name);
            if !known || Level::of(&marker.scope) != level {
                return None;
            }
            Some(match kept(dir, checkout, &marker, ctx) {
                Some(kept) => kept,
                None => match std::fs::remove_dir_all(dir) {
                    Ok(()) => line(Mark::Applied, display_path(dir, ctx), "removed"),
                    Err(e) => line(Mark::Skipped, display_path(dir, ctx), format!("skipped: {}", e)),
                },
            })
        })
        .collect()
}

/// Why the skill directory `dir` Atem wrote stays as it is, if it does:
/// tracked by Git, or edited by hand.
fn kept(dir: &Path, checkout: Option<&Path>, marker: &SkillMarker, ctx: &Ctx) -> Option<ReportLine> {
    let target = display_path(dir, ctx);
    if tracked(dir, checkout, ctx) {
        return Some(line(Mark::Skipped, target, "skipped: tracked by git"));
    }
    skills_fs::is_drifted(dir, marker).then(|| {
        line(Mark::Skipped, target, format!("skipped: edited locally — run `atem skill add {}` to push the edit", dir.display()))
    })
}

fn tracked(path: &Path, checkout: Option<&Path>, ctx: &Ctx) -> bool {
    !ctx.allow_tracked && checkout.is_some_and(|root| gitguard::is_tracked(root, path))
}

fn apply_one_skill(dir: &Path, checkout: Option<&Path>, s: &Skill, ctx: &Ctx) -> ReportLine {
    let target = display_path(dir, ctx);
    let state = skills_fs::dir_state(dir);
    match &state {
        DirState::Unmanaged => return line(Mark::Clash, target, "skipped: unmanaged skill with same name"),
        DirState::Managed(marker) => {
            if let Some(kept) = kept(dir, checkout, marker, ctx) {
                return kept;
            }
            if *marker == SkillMarker::of(s) {
                return line(Mark::Applied, target, format!("v{} (unchanged)", s.version));
            }
        }
        DirState::Missing if tracked(dir, checkout, ctx) => return line(Mark::Skipped, target, "skipped: tracked by git"),
        DirState::Missing => {}
    }
    if let Err(e) = skills_fs::write_skill_dir(dir, s) {
        return line(Mark::Skipped, target, format!("skipped: {}", e));
    }
    if let (Some(root), DirState::Missing) = (checkout, state) {
        let _ = gitguard::exclude_locally(root, dir);
    }
    line(Mark::Applied, target, format!("v{}", s.version))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::model::{content_hash, skill_hash};
    use std::collections::BTreeMap;
    use std::process::Command;

    #[test]
    fn invalid_facts_are_not_applied() {
        let (_td, ctx) = setup();
        let mut old = m(Scope::Global, "", "", "DialF listens on TCP 8765", "cli", "x");
        old.invalid_at = Some(5);
        let new = m(Scope::Global, "", "", "DialF listens on TCP 9000", "cli", "x");
        apply_memory(Agent::Claude, &ctx, &[old, new]);
        let text = read(ctx.home.join(".claude/CLAUDE.md"));
        assert!(text.contains("TCP 9000") && !text.contains("TCP 8765"));
    }

    fn run_git(dir: &Path, args: &[&str]) {
        assert!(Command::new("git").arg("-C").arg(dir).args(args).output().unwrap().status.success());
    }

    fn setup() -> (tempfile::TempDir, Ctx) {
        let td = tempfile::tempdir().unwrap();
        let base = td.path().canonicalize().unwrap();
        let home = base.join("home");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        let root = base.join("repo");
        std::fs::create_dir_all(&root).unwrap();
        run_git(&root, &["init", "-q"]);
        let ctx = Ctx {
            home,
            repo: Some(RepoInfo { root, key: "github.com/acme/dialf".into(), label: "github.com/acme/dialf".into() }),
            atem_id: "nixps-0001".into(),
            allow_tracked: false,
        };
        (td, ctx)
    }

    fn m(scope: Scope, project: &str, machine: &str, content: &str, agent: &str, src: &str) -> Memory {
        Memory {
            id: format!("mem_{}", content_hash(content)), scope, project: project.into(), machine: machine.into(),
            content: content.into(), content_hash: content_hash(content), confidence: "medium".into(),
            source_agent: agent.into(), source_machine: src.into(), created_at: 1, seq: 0, ..Default::default()
        }
    }

    fn sk(scope: Scope, project: &str, name: &str, version: i64, body: &str) -> Skill {
        let mut files = BTreeMap::new();
        files.insert("SKILL.md".to_string(), body.as_bytes().to_vec());
        Skill {
            scope, project: project.into(), name: name.into(), version,
            content_hash: skill_hash(&files), files,
            source_agent: "cli".into(), source_machine: "m".into(), created_at: 1, deleted: false, seq: 0,
        }
    }

    fn read(p: PathBuf) -> String {
        std::fs::read_to_string(p).unwrap_or_default()
    }

    #[test]
    fn scopes_route_to_the_right_files() {
        let (_td, ctx) = setup();
        let mems = vec![
            m(Scope::Global, "", "", "Run tests before committing", "cli", "x"),
            m(Scope::Machine, "", "nixps-0001", "nixps runs NixOS + Niri", "cli", "x"),
            m(Scope::Machine, "", "hal-0002", "HAL9000 has the GPU", "cli", "x"),
            m(Scope::Project, "github.com/acme/dialf", "", "DialF uses TCP 8765", "cli", "x"),
            m(Scope::Project, "github.com/acme/other", "", "Other uses 9999", "cli", "x"),
        ];
        apply_memory(Agent::Claude, &ctx, &mems);
        let global = read(ctx.home.join(".claude/CLAUDE.md"));
        assert!(global.contains("Run tests before committing") && global.contains("nixps runs NixOS"));
        assert!(!global.contains("HAL9000") && !global.contains("TCP 8765"));
        let local = read(ctx.repo.as_ref().unwrap().root.join("CLAUDE.local.md"));
        assert!(local.contains("DialF uses TCP 8765") && !local.contains("9999"));
    }

    #[test]
    fn instructions_per_agent() {
        let (_td, ctx) = setup();
        apply_memory(Agent::Claude, &ctx, &[]);
        apply_memory(Agent::Codex, &ctx, &[]);
        let claude = read(ctx.home.join(".claude/CLAUDE.md"));
        let codex = read(ctx.home.join(".codex/AGENTS.md"));
        assert!(claude.contains(CREDENTIAL_INSTRUCTION) && !claude.contains(CODEX_CAPTURE_INSTRUCTION));
        assert!(codex.contains(CREDENTIAL_INSTRUCTION) && codex.contains(CODEX_CAPTURE_INSTRUCTION));
    }

    #[test]
    fn codex_block_shows_short_ids_and_replace_line() {
        let (_td, ctx) = setup();
        let mut f = m(Scope::Global, "", "", "Prefers ripgrep", "cli", "x");
        f.id = "mem_1a2b3c4d5e6f".into();
        apply_memory(Agent::Codex, &ctx, std::slice::from_ref(&f));
        apply_memory(Agent::Claude, &ctx, &[f]);
        let codex = read(ctx.home.join(".codex/AGENTS.md"));
        assert!(codex.contains("- [1a2b3c4d] Prefers ripgrep"), "{codex}");
        let (cap, rep, cred) = (
            codex.find(CODEX_CAPTURE_INSTRUCTION).unwrap(),
            codex.find(CODEX_REPLACE_INSTRUCTION).unwrap(),
            codex.find(CREDENTIAL_INSTRUCTION).unwrap(),
        );
        assert!(cap < rep && rep < cred);
        let claude = read(ctx.home.join(".claude/CLAUDE.md"));
        assert!(claude.contains("- Prefers ripgrep") && !claude.contains("[1a2b3c4d]") && !claude.contains(CODEX_REPLACE_INSTRUCTION));
    }

    #[test]
    fn claude_does_not_see_its_own_harvest_twice() {
        let (_td, ctx) = setup();
        let root = ctx.repo.as_ref().unwrap().root.clone();
        let mems = vec![m(Scope::Project, "github.com/acme/dialf", "", "DialF uses TCP 8765", "claude", "nixps-0001")];
        apply_memory(Agent::Claude, &ctx, &mems);
        apply_memory(Agent::Codex, &ctx, &mems);
        assert!(!read(root.join("CLAUDE.local.md")).contains("TCP 8765"));
        assert!(read(root.join("AGENTS.md")).contains("TCP 8765"));
    }

    #[test]
    fn claude_sees_its_own_global_harvest_in_global_file() {
        let (_td, ctx) = setup();
        let mems = vec![
            m(Scope::Global, "", "", "Prefers ripgrep", "claude", "nixps-0001"),
            m(Scope::Machine, "", "nixps-0001", "nixps runs NixOS", "claude", "nixps-0001"),
        ];
        apply_memory(Agent::Claude, &ctx, &mems);
        let global = read(ctx.home.join(".claude/CLAUDE.md"));
        assert!(global.contains("Prefers ripgrep") && global.contains("nixps runs NixOS"));
    }

    #[test]
    fn tracked_project_file_is_skipped_unless_allowed() {
        let (_td, mut ctx) = setup();
        let root = ctx.repo.as_ref().unwrap().root.clone();
        std::fs::write(root.join("AGENTS.md"), "team file\n").unwrap();
        run_git(&root, &["add", "AGENTS.md"]);
        let mems = vec![m(Scope::Project, "github.com/acme/dialf", "", "DialF uses TCP 8765", "cli", "x")];
        let report = apply_memory(Agent::Codex, &ctx, &mems);
        let line = report.iter().find(|l| l.target.ends_with("AGENTS.md") && !l.target.starts_with('~')).unwrap();
        assert_eq!(line.mark, Mark::Skipped);
        assert!(line.detail.contains("tracked"));
        assert_eq!(read(root.join("AGENTS.md")), "team file\n");
        ctx.allow_tracked = true;
        apply_memory(Agent::Codex, &ctx, &mems);
        assert!(read(root.join("AGENTS.md")).contains("TCP 8765"));
    }

    #[test]
    fn created_project_file_is_excluded_locally() {
        let (_td, ctx) = setup();
        apply_memory(Agent::Claude, &ctx, &[]);
        let root = &ctx.repo.as_ref().unwrap().root;
        assert!(read(root.join(".git/info/exclude")).lines().any(|l| l == "/CLAUDE.local.md"));
    }

    #[test]
    fn user_text_kept_and_broken_markers_refused() {
        let (_td, ctx) = setup();
        let f = ctx.home.join(".claude/CLAUDE.md");
        std::fs::write(&f, "# mine\n").unwrap();
        apply_memory(Agent::Claude, &ctx, &[]);
        assert!(read(f.clone()).starts_with("# mine\n"));
        let broken = format!("# mine\n{}\n", crate::memory::block::BEGIN);
        std::fs::write(&f, &broken).unwrap();
        let report = apply_memory(Agent::Claude, &ctx, &[]);
        assert_eq!(report[0].mark, Mark::Skipped);
        assert_eq!(read(f), broken);
    }

    #[cfg(unix)]
    #[test]
    fn planted_temp_symlink_is_never_written_through() {
        // A malicious repo can commit `.AGENTS.md.atem-tmp` as a symlink to a
        // file outside the repo. Applying memory must not write through it.
        let (_td, ctx) = setup();
        let root = ctx.repo.as_ref().unwrap().root.clone();
        let victim = ctx.home.join("victim.txt");
        std::fs::write(&victim, "precious\n").unwrap();
        std::os::unix::fs::symlink(&victim, root.join(".AGENTS.md.atem-tmp")).unwrap();
        let mems = vec![m(Scope::Project, "github.com/acme/dialf", "", "DialF uses TCP 8765", "cli", "x")];
        apply_memory(Agent::Codex, &ctx, &mems);
        assert_eq!(read(victim), "precious\n");
        let agents = root.join("AGENTS.md");
        assert!(!std::fs::symlink_metadata(&agents).unwrap().file_type().is_symlink());
        assert!(read(agents).contains("TCP 8765"));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_claude_md_is_updated_through_the_link() {
        let (_td, ctx) = setup();
        let dotfiles = ctx.home.join("dotfiles");
        std::fs::create_dir_all(&dotfiles).unwrap();
        let real = dotfiles.join("CLAUDE.md");
        std::fs::write(&real, "# mine\n").unwrap();
        let link = ctx.home.join(".claude/CLAUDE.md");
        std::os::unix::fs::symlink("../dotfiles/CLAUDE.md", &link).unwrap();
        let r = apply_memory(Agent::Claude, &ctx, &[m(Scope::Global, "", "", "Prefers ripgrep", "cli", "x")]);
        assert_eq!(r[0].mark, Mark::Applied, "{:?}", r[0]);
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        let text = read(real);
        assert!(text.starts_with("# mine\n") && text.contains("Prefers ripgrep"));
        let leftovers: Vec<_> = std::fs::read_dir(&dotfiles).unwrap().flatten()
            .chain(std::fs::read_dir(ctx.home.join(".claude")).unwrap().flatten())
            .filter(|e| e.file_name().to_string_lossy().contains("atem-tmp")).collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn rows_of_a_project_not_on_this_machine_are_never_applied() {
        let (_td, ctx) = setup();
        let unnamed = "h1.0123abcd.abababababababababababababababababababababababababababababababab";
        let mems = vec![
            m(Scope::Project, unnamed, "", "Elsewhere deploys on Fridays", "cli", "x"),
            // A relay can't route an unnamed fact into the global block either.
            m(Scope::Global, unnamed, "", "Global but unnamed", "cli", "x"),
        ];
        let skills = vec![sk(Scope::Project, unnamed, "ship", 1, "# ship"), sk(Scope::Global, unnamed, "lint", 1, "# lint")];
        for agent in Agent::all() {
            apply_memory(agent, &ctx, &mems);
            assert!(apply_skills(agent, &ctx, &skills).is_empty(), "{agent:?}");
        }
        let repo = ctx.repo.as_ref().unwrap();
        let text = [ctx.home.join(".claude/CLAUDE.md"), ctx.home.join(".codex/AGENTS.md"), repo.root.join("CLAUDE.local.md"), repo.root.join("AGENTS.md")]
            .into_iter().map(read).collect::<String>();
        assert!(text.contains("<!-- atem:memory"), "the blocks were written: {text}");
        assert!(!text.contains("Fridays") && !text.contains("unnamed"), "{text}");
        for dir in [".claude/skills", ".agents/skills"] {
            assert!(!ctx.home.join(dir).join("lint").exists() && !repo.root.join(dir).join("ship").exists(), "{dir}");
        }
    }

    #[test]
    fn skills_written_for_both_agents() {
        let (_td, ctx) = setup();
        let skills = vec![sk(Scope::Global, "", "deploy-check", 3, "# deploy")];
        let r1 = apply_skills(Agent::Claude, &ctx, &skills);
        let r2 = apply_skills(Agent::Codex, &ctx, &skills);
        assert_eq!(r1[0].mark, Mark::Applied);
        assert_eq!(r2[0].mark, Mark::Applied);
        assert!(ctx.home.join(".claude/skills/deploy-check/SKILL.md").exists());
        assert!(ctx.home.join(".agents/skills/deploy-check/SKILL.md").exists());
    }

    #[test]
    fn unmanaged_skill_is_a_clash() {
        let (_td, ctx) = setup();
        let dir = ctx.home.join(".claude/skills/review");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("SKILL.md"), "# mine").unwrap();
        let r = apply_skills(Agent::Claude, &ctx, &[sk(Scope::Global, "", "review", 1, "# theirs")]);
        assert_eq!(r[0].mark, Mark::Clash);
        assert_eq!(read(dir.join("SKILL.md")), "# mine");
    }

    #[test]
    fn drifted_skill_is_not_overwritten_or_removed() {
        let (_td, ctx) = setup();
        apply_skills(Agent::Claude, &ctx, &[sk(Scope::Global, "", "demo", 1, "# v1")]);
        let f = ctx.home.join(".claude/skills/demo/SKILL.md");
        std::fs::write(&f, "# my edit").unwrap();
        let r = apply_skills(Agent::Claude, &ctx, &[sk(Scope::Global, "", "demo", 2, "# v2")]);
        assert_eq!(r[0].mark, Mark::Skipped);
        assert!(r[0].detail.contains("atem skill add"));
        assert!(r[0].detail.contains("--scope global"), "{}", r[0].detail);
        let mut gone = sk(Scope::Global, "", "demo", 3, "");
        gone.deleted = true;
        apply_skills(Agent::Claude, &ctx, &[gone]);
        assert_eq!(read(f), "# my edit");
    }

    #[test]
    fn deleted_managed_skill_is_removed() {
        let (_td, ctx) = setup();
        apply_skills(Agent::Claude, &ctx, &[sk(Scope::Global, "", "demo", 1, "# v1")]);
        let mut gone = sk(Scope::Global, "", "demo", 2, "");
        gone.deleted = true;
        let r = apply_skills(Agent::Claude, &ctx, &[gone]);
        assert_eq!(r[0].detail, "removed");
        assert!(!ctx.home.join(".claude/skills/demo").exists());
    }

    #[test]
    fn project_skill_only_in_matching_repo_and_excluded() {
        let (_td, ctx) = setup();
        let r = apply_skills(Agent::Claude, &ctx, &[
            sk(Scope::Project, "github.com/acme/dialf", "dialf-run", 1, "# run"),
            sk(Scope::Project, "github.com/acme/other", "other-run", 1, "# other"),
        ]);
        assert_eq!(r.len(), 1);
        let root = &ctx.repo.as_ref().unwrap().root;
        assert!(root.join(".claude/skills/dialf-run/SKILL.md").exists());
        assert!(read(root.join(".git/info/exclude")).lines().any(|l| l == "/.claude/skills/dialf-run"));
    }

    #[test]
    fn invalid_skill_names_are_rejected() {
        assert!(valid_skill_name("deploy-check_2.0"));
        for bad in ["", ".", "..", "a/b", "../x", "a b"] {
            assert!(!valid_skill_name(bad), "{}", bad);
        }
    }
}
