//! Cross-agent apply: one canonical store, written into each agent's native
//! locations. Agents only declare paths and instruction lines; one shared
//! code path does the writing and the safety checks.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use anyhow::Result;
use atem_client::credentials::tools::EntryKind;
use atem_client::rows::scope::RowScope;
use crate::memory::block::{self, CODEX_CAPTURE_INSTRUCTION, CODEX_REPLACE_INSTRUCTION, INSTRUCTIONS, VAULT_INSTRUCTION};
use crate::memory::gitguard::{At, Checkout, Place, COMMITTED};
use crate::memory::model::{Memory, Scope, Skill};
use crate::memory::repo::{display_name, RepoInfo};
use crate::memory::skills_fs::{self, DirState, SkillMarker, MARKER_FILE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Applied,
    Skipped,
    Clash,
    /// It couldn't be written, so it holds what it held.
    Failed,
}

impl Mark {
    pub fn symbol(&self) -> &'static str {
        match self {
            Mark::Applied => "✓",
            Mark::Skipped | Mark::Failed => "◐",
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
    /// The labels this host records, by repo key: how other repos are shown.
    pub labels: BTreeMap<String, String>,
    /// This host's `atem_id`.
    pub atem_id: String,
    pub allow_tracked: bool,
    /// This host's groups at its committed device list: address by id.
    pub groups: BTreeMap<String, String>,
    /// The scopes that apply where it runs, the closest first
    /// (memory-and-vault-scopes.md "What a host applies").
    pub applied: Vec<Scope>,
    /// The groups that may apply there too, by id: which repos they hold
    /// isn't read on this host yet.
    pub unread: Vec<String>,
    /// The agent tools that agents on this host read, in their order: none on
    /// a host that isn't paired and verified.
    pub tools: Vec<ToolEntry>,
}

/// An entry of the agent tools as this host shows it (credentials.md "Agent
/// tools", "On the host").
#[derive(Debug, Clone, PartialEq)]
pub struct ToolEntry {
    pub kind: EntryKind,
    /// What it begins with when it isn't for the whole host: `Only in group
    /// portal: `.
    pub place: String,
    /// None for `memory`, which each agent has its own text for.
    pub text: Option<String>,
}

impl ToolEntry {
    fn line(&self, memory: &str) -> String {
        format!("{}{}", self.place, self.text.as_deref().unwrap_or(memory))
    }
}

impl Ctx {
    /// Whether this host may keep a row in `scope`: never another host's, nor
    /// one of a group it isn't in.
    pub fn sent(&self, scope: &RowScope) -> bool {
        match scope.scope() {
            "host" => scope.host() == self.atem_id,
            "group" => self.groups.contains_key(scope.group()),
            _ => true,
        }
    }

    pub fn applies(&self, scope: &Scope) -> bool {
        self.applied.contains(scope)
    }

    /// The repo `key` names, as Git spells it: its recorded label, the
    /// checkout's own before a sync recorded one, else the key.
    fn repo_label<'a>(&'a self, key: &'a str) -> &'a str {
        let own = self.repo.as_ref().filter(|repo| repo.key == key).map(|repo| &repo.label);
        self.labels.get(key).or(own).map_or(key, String::as_str)
    }

    /// `scope` as it is shown: a group by its address, a repo by its name.
    pub fn label(&self, scope: &Scope) -> String {
        match scope {
            Scope::Global => "global".into(),
            Scope::Host(id) if *id == self.atem_id => "host".into(),
            Scope::Host(id) => format!("host {id}"),
            Scope::Group(id) => format!("group {}", self.groups.get(id).unwrap_or(id)),
            Scope::Repo(repo) => format!("repo {}", display_name(self.repo_label(repo))),
        }
    }

    /// The rules of the agent tools, a line each.
    pub fn rules(&self) -> Vec<String> {
        self.tool_lines(EntryKind::Rule, "")
    }

    /// The agent tools of `kind`, a line each; `memory`: the text of that one.
    fn tool_lines(&self, kind: EntryKind, memory: &str) -> Vec<String> {
        self.tools.iter().filter(|entry| entry.kind == kind).map(|entry| entry.line(memory)).collect()
    }

    /// The options that name `scope` in a command shown here ([`Scope::flag`]).
    pub fn flag(&self, scope: &Scope) -> Option<String> {
        let address = |id: &str| self.groups.get(id).cloned();
        match scope {
            Scope::Repo(repo) => Scope::Repo(self.repo_label(repo).into()).flag(address),
            _ => scope.flag(address),
        }
    }
}

/// Where a scope's facts and skills are written: a repo's and a group's in
/// the checkout, a host's and the global ones in the user's own files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    User,
    Checkout,
}

impl Level {
    fn of(scope: &Scope) -> Level {
        match scope {
            Scope::Repo(_) | Scope::Group(_) => Level::Checkout,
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

    /// Where the skills of `scope` are installed.
    pub fn skills_root(&self, ctx: &Ctx, scope: &Scope) -> Option<PathBuf> {
        self.skills_dir(ctx, Level::of(scope))
    }

    /// Every directory Atem installs skills in from here.
    pub fn skills_roots(&self, ctx: &Ctx) -> Vec<PathBuf> {
        let levels = [Level::User, Level::Checkout];
        levels.into_iter().filter_map(|level| self.skills_dir(ctx, level)).collect()
    }

    fn skills_dir(&self, ctx: &Ctx, level: Level) -> Option<PathBuf> {
        let at = match level {
            Level::User => &ctx.home,
            Level::Checkout => &ctx.repo.as_ref()?.root,
        };
        let dot = match self {
            Agent::Claude => ".claude",
            Agent::Codex => ".agents",
        };
        Some(at.join(dot).join("skills"))
    }

    /// The text of the agent tool `memory`.
    fn memory_text(&self) -> String {
        match self {
            Agent::Claude => VAULT_INSTRUCTION.into(),
            Agent::Codex => [CODEX_CAPTURE_INSTRUCTION, CODEX_REPLACE_INSTRUCTION, VAULT_INSTRUCTION].join(" "),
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
        Scope::Group(_) => 1,
        Scope::Host(_) => 2,
        Scope::Global => 3,
    }
}

/// The skills installed at `level`, each with its directory's name: its own,
/// or `<name>-<scope>` when a closer scope's skill has that name, or
/// `<name>-<group address>` when another group's has it. The user's own
/// skills directory serves every checkout, so there a skill gives way to one
/// of any repo this host can name and of any group it is in: an agent would
/// take the user's own before a checkout's of the same name.
fn installs<'a>(ctx: &Ctx, skills: &'a [Skill], level: Level) -> Vec<(String, &'a Skill)> {
    let here = |s: &&Skill| !s.deleted && ctx.applies(&s.scope);
    let on_host = |s: &&Skill| {
        !s.deleted && match &s.scope {
            Scope::Repo(_) => !s.scope.is_unnamed(),
            Scope::Group(id) => ctx.groups.contains_key(id),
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
                Scope::Group(id) if same.clone().any(|r| matches!(r.scope, Scope::Group(_))) => {
                    format!("{}-{}", s.name, ctx.groups.get(id).unwrap_or(id))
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
        .flat_map(|root| installed.iter().map(move |name| root.join(name)))
        .map(|dir| display_path(&dir, ctx))
        .collect()
}

fn display_path(p: &Path, ctx: &Ctx) -> String {
    match p.strip_prefix(&ctx.home) {
        Ok(rel) => format!("~/{}", rel.display()),
        Err(_) => p.display().to_string(),
    }
}

/// Why a file or directory Git tracks isn't written.
pub const TRACKED: &str = "skipped: tracked by git";

/// Why such a place is left alone.
const ELSEWHERE: &str = "skipped: a symbolic link leads there, or it is in a Git repo of its own";
/// Another sync was at work: the next one writes it.
const UNASKED: &str = "skipped: left to the next sync";

/// The first of the agents' files that couldn't be written, and why.
pub fn unwritten(report: &[ReportLine]) -> Option<String> {
    let failed = report.iter().find(|line| line.mark == Mark::Failed);
    failed.map(|line| format!("{} {}", line.target, line.detail))
}

fn line(mark: Mark, target: String, detail: impl Into<String>) -> ReportLine {
    ReportLine { mark, target, detail: detail.into() }
}

/// The checkout `ctx` is in, as Git has it now where `mems` and `skills` are
/// or go.
pub fn checkout(ctx: &Ctx, mems: &[Memory], skills: &[Skill]) -> Result<Option<Checkout>> {
    let Some(repo) = &ctx.repo else { return Ok(None) };
    let agents = Agent::all().into_iter().filter(|agent| agent.discover(ctx));
    let places = agents.flat_map(|agent| places(agent, ctx, &repo.root, mems, skills));
    Checkout::read(&repo.root, places.collect()).map(Some)
}

/// The line of a checkout that can't be read: it stays as it is.
pub fn unreadable(ctx: &Ctx, why: &anyhow::Error) -> ReportLine {
    let root = ctx.repo.as_ref().map(|repo| display_path(&repo.root, ctx));
    line(Mark::Failed, root.unwrap_or_default(), format!("left as it is: {why:#}"))
}

/// The places in the checkout at `root` where `agent` has something of
/// Atem's, or gets it.
fn places(agent: Agent, ctx: &Ctx, root: &Path, mems: &[Memory], skills: &[Skill]) -> Vec<Place> {
    let mut places = Vec::new();
    let path = agent.checkout_memory_file(root);
    if !facts(agent, ctx, mems, Level::Checkout).is_empty() || block::may_be_in(&path) {
        let own = match std::fs::read_to_string(&path) {
            // Nothing but the block.
            Ok(text) => matches!(block::remove(&text), Ok(Some(rest)) if rest.trim().is_empty()),
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
        };
        places.push(Place { files: vec![path.clone()], path, own });
    }
    let Some(folder) = agent.skills_dir(ctx, Level::Checkout) else { return places };
    let skill = |path: PathBuf, files: &BTreeMap<String, Vec<u8>>, own: bool| {
        let names = files.keys().map(String::as_str).chain([MARKER_FILE]);
        Place { files: names.map(|name| path.join(name)).collect(), path, own }
    };
    let installs = installs(ctx, skills, Level::Checkout);
    for (name, s) in installs.iter().filter(|(_, s)| valid_skill_name(&s.name)) {
        let dir = folder.join(name);
        let own = match skills_fs::dir_state(&dir) {
            DirState::Missing => true,
            // One the user made is Atem's once another version is written.
            DirState::Managed(marker) => !marker.by_hand || !marker.holds(s),
            DirState::Unmanaged => continue,
        };
        places.push(skill(dir, &skills_fs::in_checkout(s).files, own));
    }
    for (dir, marker) in left(&folder, Level::Checkout, &installs) {
        let files = skills_fs::read_all(&dir).unwrap_or_default();
        places.push(skill(dir, &files, !marker.by_hand));
    }
    places
}

/// `ctx`, where a group of `Ctx::unread` applies too when something of it is
/// in the checkout already: it did when its repos were read last.
pub fn as_written(ctx: &Ctx) -> Ctx {
    let mut ctx = ctx.clone();
    let Some(repo) = &ctx.repo else { return ctx };
    let texts = Agent::all().map(|agent| std::fs::read_to_string(agent.checkout_memory_file(&repo.root)).unwrap_or_default());
    let folders = Agent::all().into_iter().filter_map(|agent| agent.skills_dir(&ctx, Level::Checkout));
    let skills: Vec<Scope> = folders.flat_map(|folder| left(&folder, Level::Checkout, &[])).map(|(_, marker)| marker.scope).collect();
    let unread = ctx.unread.iter().map(|id| Scope::Group(id.clone()));
    let there = unread.filter(|scope| {
        let label = format!("({}) ", ctx.label(scope));
        skills.contains(scope) || texts.iter().any(|text| text.contains(&label))
    });
    let there: Vec<Scope> = there.collect();
    ctx.applied.extend(there);
    ctx
}

/// The facts `agent` gets at `level`: every one whose scope applies here
/// (`Ctx::applied`), and never one of a repo this host can't name.
fn facts(agent: Agent, ctx: &Ctx, mems: &[Memory], level: Level) -> Vec<Memory> {
    mems.iter()
        .filter(|m| Level::of(&m.scope) == level && m.is_valid() && ctx.applies(&m.scope) && !agent.skips_echo(m, ctx))
        .cloned().collect()
}

/// Why nothing is written or taken out at a place, if so. With no `at`, it is
/// the user's own.
fn closed(at: Option<At>, ctx: &Ctx) -> Option<&'static str> {
    match at? {
        At::Elsewhere => Some(ELSEWHERE),
        At::Tracked if !ctx.allow_tracked => Some(TRACKED),
        At::Unasked => Some(UNASKED),
        _ => None,
    }
}

/// Writes the facts `agent` gets ([`facts`]). With no `checkout`, the user's
/// own file alone.
pub fn apply_memory(agent: Agent, ctx: &Ctx, checkout: Option<&Checkout>, mems: &[Memory]) -> Vec<ReportLine> {
    let user = facts(agent, ctx, mems, Level::User);
    let mut report = vec![write_block(&agent.global_memory_file(ctx), None, &user, agent, ctx)];
    if let Some(checkout) = checkout {
        let (file, mems) = (agent.checkout_memory_file(&checkout.root), facts(agent, ctx, mems, Level::Checkout));
        // With no fact here the block would only repeat the standing
        // instructions of the user's own file: none is begun for that.
        if !mems.is_empty() || block::may_be_in(&file) {
            report.push(write_block(&file, Some(checkout), &mems, agent, ctx));
        }
    }
    report
}

/// Write via a temp file in `aside` (none: beside it) + rename, so a crash
/// never leaves a half-written instruction file. A symlink (e.g. into a
/// dotfiles repo) is followed and the file it points at is replaced, keeping
/// the link.
fn write_atomic(path: &Path, text: &str, aside: Option<&Path>) -> std::io::Result<()> {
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
    let dir = match aside {
        Some(aside) => {
            std::fs::create_dir_all(aside)?;
            aside
        }
        None => real.parent().ok_or_else(|| std::io::Error::other("no parent directory"))?,
    };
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

/// Writes `agent`'s block into the file at `path`. In a `checkout`, it is
/// taken out of one that a commit would take in, or would but for the line
/// Atem added, when a team wrote in it: Claude's file is a person's own.
fn write_block(path: &Path, checkout: Option<&Checkout>, mems: &[Memory], agent: Agent, ctx: &Ctx) -> ReportLine {
    let target = display_path(path, ctx);
    let (at, aside) = (checkout.map(|checkout| checkout.at(path)), checkout.and_then(|checkout| checkout.aside.as_deref()));
    if let Some(why) = closed(at, ctx) {
        return line(Mark::Skipped, target, why);
    }
    let current = if path.exists() {
        match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => return line(Mark::Failed, target, format!("skipped: unreadable ({})", e)),
        }
    } else {
        String::new()
    };
    let rest = match block::remove(&current) {
        Ok(rest) => rest,
        Err(e) => return line(Mark::Failed, target, format!("skipped: {}", e)),
    };
    let teams = agent == Agent::Codex && !rest.as_ref().unwrap_or(&current).trim().is_empty();
    let committed = match at {
        Some(At::Committed(why)) => Some(why),
        Some(At::Hidden) if teams => Some(COMMITTED),
        _ => None,
    };
    let (next, done) = if let Some(why) = committed {
        let Some(rest) = rest else { return line(Mark::Skipped, target, format!("skipped: {why}")) };
        (rest, format!("taken out: {why}"))
    } else {
        let mut sel = block::select_entries(mems, |scope| ctx.label(scope), agent.shows_ids());
        // The agent tools stand in the user's own files only.
        if checkout.is_none() {
            sel.rules = ctx.rules();
            sel.tools = ctx.tool_lines(EntryKind::Tool, &agent.memory_text());
        }
        match block::splice(&current, &block::render_block(&sel, &INSTRUCTIONS)) {
            Ok(next) => (next, format!("{} memories", sel.entries.len())),
            Err(e) => return line(Mark::Failed, target, format!("skipped: {}", e)),
        }
    };
    if next == current {
        return line(Mark::Applied, target, done);
    }
    match write_text(path, &next, aside) {
        Ok(()) => line(Mark::Applied, target, done),
        Err(e) => line(Mark::Failed, target, format!("skipped: {}", e)),
    }
}

/// Writes `text` into the file at `path`, made in `aside`; no file when that
/// is nothing.
fn write_text(path: &Path, text: &str, aside: Option<&Path>) -> std::io::Result<()> {
    if text.trim().is_empty() {
        return std::fs::remove_file(path);
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    write_atomic(path, text, aside)
}

/// Every skill whose scope applies here, installed under its name here
/// (`installs`). A directory Atem wrote for a skill that has no such name any
/// more (deleted, no longer applied, renamed) is removed. `due`: this host
/// lost some of what was written here (`Store::due_checkouts`). With no
/// `checkout`, the user's own directory alone.
pub fn apply_skills(agent: Agent, ctx: &Ctx, checkout: Option<&Checkout>, skills: &[Skill], due: bool) -> Vec<ReportLine> {
    let mut report = Vec::new();
    for (level, checkout) in [(Level::User, None), (Level::Checkout, checkout)] {
        if level == Level::Checkout && checkout.is_none() {
            continue;
        }
        let Some(root) = agent.skills_dir(ctx, level) else { continue };
        let installs = installs(ctx, skills, level);
        report.extend(remove_left(left(&root, level, &installs), checkout, skills, due, ctx));
        for (n, (name, s)) in installs.iter().enumerate() {
            let dir = root.join(name);
            // The one whose own name it is has it, else the first.
            let taken = installs.iter().enumerate().any(|(other, (theirs, o))| {
                other != n && theirs == name && (o.name == *name || (s.name != *name && other < n))
            });
            report.push(if !valid_skill_name(&s.name) {
                line(Mark::Clash, display_path(&root, ctx), format!("skipped: invalid skill name {:?}", s.name))
            } else if taken {
                line(Mark::Clash, display_path(&dir, ctx), format!("skipped: another skill has that name ({})", ctx.label(&s.scope)))
            } else {
                apply_one_skill(&dir, checkout, s, ctx)
            });
        }
    }
    report
}

/// The directories in `root` that hold a skill of `level` and aren't in
/// `installs`.
fn left(root: &Path, level: Level, installs: &[(String, &Skill)]) -> Vec<(PathBuf, SkillMarker)> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root).into_iter().flatten().flatten().map(|e| e.path()).collect();
    dirs.sort();
    dirs.into_iter()
        .filter(|dir| !installs.iter().any(|(name, _)| dir.file_name().is_some_and(|at| at == name.as_str())))
        .filter_map(|dir| match skills_fs::dir_state(&dir) {
            DirState::Managed(marker) if Level::of(&marker.scope) == level => Some((dir, marker)),
            _ => None,
        })
        .collect()
}

/// Removes those of `left` that hold a skill of `skills`. One of a skill this
/// store doesn't have is left, unless a commit would take it in or these
/// files are `due`: then this host held the skill and may not any more. A
/// directory the user made stays then, and wherever a commit would take it in.
fn remove_left(left: Vec<(PathBuf, SkillMarker)>, checkout: Option<&Checkout>, skills: &[Skill], due: bool, ctx: &Ctx) -> Vec<ReportLine> {
    let at = |dir: &Path| checkout.map(|checkout| checkout.at(dir));
    left.iter()
        .filter(|(dir, marker)| {
            let known = skills.iter().any(|s| s.scope == marker.scope && s.name == marker.name);
            let committed = matches!(at(dir), Some(At::Committed(_)));
            if marker.by_hand { known && !committed } else { known || due || committed }
        })
        .map(|(dir, marker)| kept(dir, at(dir), marker, ctx).unwrap_or_else(|| remove_skill(dir, checkout, "removed", ctx)))
        .collect()
}

fn remove_skill(dir: &Path, checkout: Option<&Checkout>, why: impl Into<String>, ctx: &Ctx) -> ReportLine {
    match skills_fs::remove_skill_dir(dir, checkout.and_then(Checkout::unseen)) {
        Ok(()) => line(Mark::Applied, display_path(dir, ctx), why),
        Err(e) => line(Mark::Failed, display_path(dir, ctx), format!("skipped: {}", e)),
    }
}

/// Why the skill directory `dir` Atem wrote stays as it is, if it does: its
/// place is [`closed`], or it was edited by hand.
fn kept(dir: &Path, at: Option<At>, marker: &SkillMarker, ctx: &Ctx) -> Option<ReportLine> {
    let target = display_path(dir, ctx);
    if let Some(why) = closed(at, ctx) {
        return Some(line(Mark::Skipped, target, why));
    }
    skills_fs::is_drifted(dir, marker).then(|| {
        line(Mark::Skipped, target, format!("skipped: edited locally — run `atem skill add {}` to push the edit", dir.display()))
    })
}

/// Writes the skill `s` in `dir`. In a `checkout`, it is taken out of a
/// directory that a commit would take in, unless the user made that one.
fn apply_one_skill(dir: &Path, checkout: Option<&Checkout>, s: &Skill, ctx: &Ctx) -> ReportLine {
    let target = display_path(dir, ctx);
    let at = checkout.map(|checkout| checkout.at(dir));
    match skills_fs::dir_state(dir) {
        DirState::Unmanaged => return line(Mark::Clash, target, "skipped: unmanaged skill with same name"),
        DirState::Managed(marker) => {
            if let Some(kept) = kept(dir, at, &marker, ctx) {
                return kept;
            }
            if let (Some(At::Committed(why)), false) = (at, marker.by_hand) {
                return remove_skill(dir, checkout, format!("taken out: {why}"), ctx);
            }
            if marker.holds(s) {
                return line(Mark::Applied, target, format!("v{} (unchanged)", s.version));
            }
        }
        DirState::Missing => {
            if let Some(why) = closed(at, ctx) {
                return line(Mark::Skipped, target, why);
            }
        }
    }
    if let Some(At::Committed(why)) = at {
        return line(Mark::Skipped, target, format!("skipped: {why}"));
    }
    let written = match checkout {
        Some(checkout) => skills_fs::write_skill_dir(dir, &skills_fs::in_checkout(s), checkout.aside.as_deref()),
        None => skills_fs::write_skill_dir(dir, s, None),
    };
    match written {
        Ok(()) => line(Mark::Applied, target, format!("v{}", s.version)),
        Err(e) => line(Mark::Failed, target, format!("skipped: {}", e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::block::CREDENTIAL_INSTRUCTION;
    use crate::memory::model::{content_hash, skill_hash};
    use std::process::Command;

    fn apply_memory(agent: Agent, ctx: &Ctx, mems: &[Memory]) -> Vec<ReportLine> {
        super::apply_memory(agent, ctx, checkout(ctx, mems, &[]).unwrap().as_ref(), mems)
    }

    fn apply_skills(agent: Agent, ctx: &Ctx, skills: &[Skill], due: bool) -> Vec<ReportLine> {
        super::apply_skills(agent, ctx, checkout(ctx, &[], skills).unwrap().as_ref(), skills, due)
    }

    #[test]
    fn invalid_facts_are_not_applied() {
        let (_td, ctx) = setup();
        let mut old = m(Scope::Global, "DialF listens on TCP 8765", "cli", "x");
        old.invalid_at = Some(5);
        let new = m(Scope::Global, "DialF listens on TCP 9000", "cli", "x");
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
            labels: Default::default(),
            atem_id: "nixps-0001".into(),
            allow_tracked: false,
            groups: [(DIALF, "dialf"), (OPS, "ops"), (WEB, "web")]
                .map(|(id, address)| (id.to_string(), address.to_string()))
                .into(),
            applied: vec![dialf(), group(DIALF), group(OPS), Scope::Host("nixps-0001".into()), Scope::Global],
            unread: Vec::new(),
            tools: Vec::new(),
        };
        (td, ctx)
    }

    /// This host's groups: the checkout's repo is in the first two.
    const DIALF: &str = "11111111-1111-4111-8111-111111111111";
    const OPS: &str = "22222222-2222-4222-8222-222222222222";
    const WEB: &str = "33333333-3333-4333-8333-333333333333";
    /// A group it isn't in.
    const OTHER: &str = "44444444-4444-4444-8444-444444444444";

    fn dialf() -> Scope {
        Scope::Repo("github.com/acme/dialf".into())
    }

    fn group(id: &str) -> Scope {
        Scope::Group(id.into())
    }

    fn m(scope: Scope, content: &str, agent: &str, src: &str) -> Memory {
        Memory {
            id: format!("mem_{}", content_hash(content)), scope,
            content: content.into(), content_hash: content_hash(content), confidence: "medium".into(),
            source_agent: agent.into(), source_machine: src.into(), created_at: 1, seq: 0, ..Default::default()
        }
    }

    fn sk(scope: Scope, name: &str, version: i64, body: &str) -> Skill {
        let mut files = BTreeMap::new();
        files.insert("SKILL.md".to_string(), body.as_bytes().to_vec());
        Skill {
            scope, name: name.into(), version,
            content_hash: skill_hash(&files), files,
            source_agent: "cli".into(), source_machine: "m".into(), created_at: 1, deleted: false, seq: 0,
        }
    }

    fn read(p: PathBuf) -> String {
        std::fs::read_to_string(p).unwrap_or_default()
    }

    /// A repo is shown as Git spells it: by its recorded label, by the
    /// checkout's own before one is recorded, else by its key.
    #[test]
    fn a_repo_is_shown_as_git_spells_it() {
        let (_td, mut ctx) = setup();
        ctx.repo.as_mut().unwrap().label = "github.com/acme/DialF".into();
        assert_eq!(ctx.label(&dialf()), "repo DialF");
        ctx.labels = [("github.com/acme/hal", "github.com/Acme/HAL"), ("github.com/acme/dialf", "github.com/Acme/Dialf")]
            .map(|(key, label)| (key.to_string(), label.to_string()))
            .into();
        let shown = |key: &str| {
            let scope = Scope::Repo(key.into());
            (ctx.label(&scope), ctx.flag(&scope).unwrap_or_default())
        };
        for (key, name, flag) in [
            ("github.com/acme/dialf", "repo Dialf", "--repo github.com/Acme/Dialf"),
            ("github.com/acme/hal", "repo HAL", "--repo github.com/Acme/HAL"),
            ("github.com/acme/other", "repo other", "--repo github.com/acme/other"),
        ] {
            assert_eq!(shown(key), (name.to_string(), flag.to_string()));
        }
        let unnamed = format!("h1.0123abcd.{}", "a".repeat(64));
        assert_eq!(shown(&unnamed), ("repo (not known here yet)".into(), String::new()));
    }

    #[test]
    fn every_scope_that_applies_is_written_with_its_label() {
        let (_td, mut ctx) = setup();
        let mems = vec![
            m(Scope::Global, "Run tests before committing", "cli", "x"),
            m(Scope::Host("nixps-0001".into()), "nixps runs NixOS + Niri", "cli", "x"),
            m(Scope::Host("hal-0002".into()), "HAL9000 has the GPU", "cli", "x"),
            m(dialf(), "DialF uses TCP 8765", "cli", "x"),
            m(Scope::Repo("github.com/acme/other".into()), "Other uses 9999", "cli", "x"),
            // In two of the host's groups, both apply.
            m(group(DIALF), "Release on Tuesdays", "cli", "x"),
            m(group(OPS), "Page the ops channel", "cli", "x"),
            m(group(WEB), "Web ships daily", "cli", "x"),
        ];
        let entries = |path: PathBuf| -> Vec<String> {
            read(path).lines().filter_map(|l| l.strip_prefix("- ")).map(str::to_string).collect()
        };
        apply_memory(Agent::Claude, &ctx, &mems);
        let root = ctx.repo.as_ref().unwrap().root.clone();
        let mut user = entries(ctx.home.join(".claude/CLAUDE.md"));
        user.sort();
        assert_eq!(user, ["(global) Run tests before committing", "(host) nixps runs NixOS + Niri"]);
        let mut checkout = entries(root.join("CLAUDE.local.md"));
        checkout.sort();
        assert_eq!(checkout, [
            "(group dialf) Release on Tuesdays",
            "(group ops) Page the ops channel",
            "(repo dialf) DialF uses TCP 8765",
        ]);

        // A checkout outside the host's folders: no repo's or group's row.
        ctx.applied.retain(|scope| matches!(scope, Scope::Host(_) | Scope::Global));
        apply_memory(Agent::Claude, &ctx, &mems);
        assert!(entries(root.join("CLAUDE.local.md")).is_empty());
        assert_eq!(entries(ctx.home.join(".claude/CLAUDE.md")).len(), 2);
    }

    #[test]
    fn another_hosts_rows_and_those_of_a_group_it_isnt_in_are_not_kept() {
        let (_td, ctx) = setup();
        let hash = format!("h1.0123abcd.{}", "ab".repeat(32));
        let kept = |row: Result<RowScope, atem_client::rows::RowRefusal>| ctx.sent(&row.unwrap());
        assert!(ctx.sent(&RowScope::global()));
        assert!(kept(RowScope::for_host("nixps-0001")) && !kept(RowScope::for_host("hal-0002")));
        assert!(kept(RowScope::for_group(WEB)) && !kept(RowScope::for_group(OTHER)));
        assert!(kept(RowScope::read("repo", "", "", &hash)));
    }

    fn entry(kind: EntryKind, place: &str, text: Option<&str>) -> ToolEntry {
        ToolEntry { kind, place: place.into(), text: text.map(str::to_string) }
    }

    /// The rules, the tools, the facts, then what every block says: the first
    /// two only in the user's own files, whole, and in no way the facts'
    /// limits count them. The same again writes nothing.
    #[test]
    fn the_agent_tools_stand_before_the_facts_in_the_users_own_files() {
        use std::os::unix::fs::MetadataExt;
        let (_td, mut ctx) = setup();
        let long = "a rule ".repeat(140);
        ctx.tools = vec![
            entry(EntryKind::Rule, "", Some(&long)),
            entry(EntryKind::Rule, "Only in group ops: ", Some("One agent merges.")),
            entry(EntryKind::Tool, "", Some("To show a file, use atem serv files.")),
            entry(EntryKind::Tool, "Only in acme/DialF: ", None),
        ];
        let mut facts: Vec<Memory> = (0..60).map(|n| m(Scope::Global, &format!("fact {n}"), "cli", "x")).collect();
        facts.push(m(dialf(), "DialF uses TCP 8765", "cli", "x"));
        let write = |ctx: &Ctx| Agent::all().map(|agent| {
            let files = [agent.global_memory_file(ctx), agent.checkout_memory_file(&ctx.repo.as_ref().unwrap().root)];
            apply_memory(agent, ctx, &facts);
            let made = files.clone().map(|file| std::fs::metadata(file).unwrap().ino());
            (files.map(read), made)
        });
        let written = write(&ctx);
        let codex = [CODEX_CAPTURE_INSTRUCTION, CODEX_REPLACE_INSTRUCTION, VAULT_INSTRUCTION].join(" ");
        for (([user, checkout], _), memory) in written.iter().zip([VAULT_INSTRUCTION, &codex]) {
            let tools = format!(
                "{}\n- {long}\n- Only in group ops: One agent merges.\n\n- To show a file, use atem serv files.\n- Only in acme/DialF: {memory}\n\n- ",
                block::BEGIN
            );
            assert!(user.starts_with(&tools), "{user}");
            let end = format!("\n\n{}\n\n10 more facts are not shown here.", INSTRUCTIONS.join("\n"));
            assert!(user.contains(&end), "{user}");
            assert_eq!(user.matches("(global) fact ").count(), 50);
            // None of it in the checkout's.
            let (fact, rest) = checkout.split_once("(repo dialf) DialF uses TCP 8765\n\n").unwrap();
            assert!(fact.starts_with(&format!("{}\n- ", block::BEGIN)) && fact.lines().count() == 2, "{fact}");
            assert_eq!(rest, format!("{}\n{}\n", INSTRUCTIONS.join("\n"), block::END));
        }
        assert_eq!(write(&ctx), written, "no file is written again");

        // Without them, the facts and what every block says stay.
        ctx.tools.clear();
        for ([user, _], _) in write(&ctx) {
            assert!(user.starts_with(&format!("{}\n- ", block::BEGIN)) && user.contains(&INSTRUCTIONS.join("\n")), "{user}");
            assert!(!user.contains("a rule") && !user.contains("atem vault") && !user.contains("--agent codex"), "{user}");
        }
    }

    #[test]
    fn the_text_on_memory_and_vaults_is_within_what_the_apps_count_for_it() {
        for agent in Agent::all() {
            assert!(agent.memory_text().len() <= atem_client::credentials::tools::MEMORY_BYTES);
        }
    }

    #[test]
    fn codex_block_shows_short_ids() {
        let (_td, ctx) = setup();
        let mut f = m(Scope::Global, "Prefers ripgrep", "cli", "x");
        f.id = "mem_1a2b3c4d5e6f".into();
        apply_memory(Agent::Codex, &ctx, std::slice::from_ref(&f));
        apply_memory(Agent::Claude, &ctx, &[f]);
        let codex = read(ctx.home.join(".codex/AGENTS.md"));
        assert!(codex.contains("- [1a2b3c4d] (global) Prefers ripgrep"), "{codex}");
        let claude = read(ctx.home.join(".claude/CLAUDE.md"));
        assert!(claude.contains("- (global) Prefers ripgrep") && !claude.contains("[1a2b3c4d]"));
    }

    #[test]
    fn claude_does_not_see_its_own_harvest_twice() {
        let (_td, ctx) = setup();
        let root = ctx.repo.as_ref().unwrap().root.clone();
        let mems = vec![m(Scope::Repo("github.com/acme/dialf".into()), "DialF uses TCP 8765", "claude", "nixps-0001")];
        apply_memory(Agent::Claude, &ctx, &mems);
        apply_memory(Agent::Codex, &ctx, &mems);
        assert!(!read(root.join("CLAUDE.local.md")).contains("TCP 8765"));
        assert!(read(root.join("AGENTS.md")).contains("TCP 8765"));
    }

    #[test]
    fn claude_sees_its_own_global_harvest_in_global_file() {
        let (_td, ctx) = setup();
        let mems = vec![
            m(Scope::Global, "Prefers ripgrep", "claude", "nixps-0001"),
            m(Scope::Host("nixps-0001".into()), "nixps runs NixOS", "claude", "nixps-0001"),
        ];
        apply_memory(Agent::Claude, &ctx, &mems);
        let global = read(ctx.home.join(".claude/CLAUDE.md"));
        assert!(global.contains("Prefers ripgrep") && global.contains("nixps runs NixOS"));
    }

    #[test]
    fn tracked_group_file_is_skipped_unless_allowed() {
        let (_td, mut ctx) = setup();
        let root = ctx.repo.as_ref().unwrap().root.clone();
        std::fs::write(root.join("AGENTS.md"), "team file\n").unwrap();
        run_git(&root, &["add", "AGENTS.md"]);
        let mems = vec![m(Scope::Repo("github.com/acme/dialf".into()), "DialF uses TCP 8765", "cli", "x")];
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
    fn created_group_file_is_excluded_locally() {
        let (_td, ctx) = setup();
        apply_memory(Agent::Claude, &ctx, &[m(dialf(), "DialF uses TCP 8765", "cli", "x")]);
        let root = &ctx.repo.as_ref().unwrap().root;
        assert!(read(root.join(".git/info/exclude")).lines().any(|l| l == "/CLAUDE.local.md"));
    }

    /// A checkout gets a block for a fact, never for the instructions alone;
    /// one that is there is kept up to date.
    #[test]
    fn a_checkout_gets_no_file_for_nothing() {
        let (_td, ctx) = setup();
        let root = ctx.repo.as_ref().unwrap().root.clone();
        // Of a repo's rows, one that is Claude's own is in none of its files.
        let own = m(dialf(), "Noted by Claude here", "claude", "nixps-0001");
        for mems in [vec![], vec![m(Scope::Global, "Prefers ripgrep", "cli", "x"), own]] {
            apply_memory(Agent::Claude, &ctx, &mems);
            assert!(!root.join("CLAUDE.local.md").exists());
        }
        apply_memory(Agent::Codex, &ctx, &[]);
        assert!(!root.join("AGENTS.md").exists());
        assert!(read(ctx.home.join(".claude/CLAUDE.md")).contains(CREDENTIAL_INSTRUCTION));

        let fact = m(dialf(), "DialF uses TCP 8765", "cli", "x");
        for agent in Agent::all() {
            let file = agent.checkout_memory_file(&root);
            apply_memory(agent, &ctx, std::slice::from_ref(&fact));
            assert!(read(file.clone()).contains("TCP 8765"));
            apply_memory(agent, &ctx, &[]);
            let text = read(file);
            assert!(!text.contains("TCP 8765") && text.contains(CREDENTIAL_INSTRUCTION), "{text}");
        }
    }

    /// Nothing Atem writes in a checkout is in a commit of everything there,
    /// whatever links and ignore rules the repo has: neither where it is
    /// written now, nor what an older Atem left there without excluding it.
    /// Nothing is written or taken out behind a link.
    #[test]
    fn a_commit_of_everything_takes_in_nothing_of_atems() {
        const FILES: [&str; 4] = ["CLAUDE.local.md", "AGENTS.md", ".claude/skills/pager/SKILL.md", ".agents/skills/pager/SKILL.md"];
        /// What a repo has, made in its root and the user's home; what is
        /// staged; and which of [`FILES`] an agent finds Atem's in.
        type Case = (&'static str, fn(&Path, &Path), &'static [&'static str], &'static [usize]);
        fn put(root: &Path, file: &str, text: &str) {
            std::fs::write(root.join(file), text).unwrap();
        }
        fn link(root: &Path, at: &str, to: impl AsRef<Path>) {
            let at = root.join(at);
            let _ = if at.is_dir() { std::fs::remove_dir_all(&at) } else { std::fs::remove_file(&at) };
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(to, at).unwrap();
        }
        /// A repo of its own, around what is there.
        fn repo(root: &Path, at: &str) {
            let at = root.join(at);
            std::fs::create_dir_all(&at).unwrap();
            run_git(&at, &["init", "-q"]);
            run_git(&at, &["-c", "user.name=x", "-c", "user.email=x@x", "commit", "-q", "--allow-empty", "-m", "x"]);
        }
        /// Other text in `file`, which `rule` in the exclude file hides.
        fn hidden(root: &Path, file: &str, rule: &str) {
            let text = read(root.join(file));
            put(root, file, &format!("{text}other text\n"));
            put(root, ".git/info/exclude", rule);
        }
        let cases: [Case; 20] = [
            ("nothing", |_, _| {}, &[], &[0, 1, 2, 3]),
            ("a team file", |root, _| put(root, "AGENTS.md", "team file\n"), &["AGENTS.md"], &[0, 2, 3]),
            ("Claude's skills are Codex's", |root, _| link(root, ".claude/skills", "../.agents/skills"), &[".claude/skills"], &[0, 1, 2, 3]),
            ("Codex's folder is Claude's", |root, _| link(root, ".agents", ".claude"), &[".agents"], &[0, 1, 2, 3]),
            ("Claude's skills are a repo", |root, _| repo(root, ".claude/skills"), &[".claude/skills"], &[0, 1, 3]),
            ("Claude's skill is a repo", |root, _| repo(root, ".claude/skills/pager"), &[".claude/skills/pager"], &[0, 1, 3]),
            ("Claude's folder is a repo", |root, _| repo(root, ".claude"), &[".claude"], &[0, 1, 3]),
            ("Codex's folder is a repo", |root, _| repo(root, ".agents"), &[".agents"], &[0, 1, 2]),
            ("a team's text in Atem's file", |root, _| hidden(root, "AGENTS.md", "/AGENTS.md\n"), &[], &[0, 2, 3]),
            ("a note in Atem's file for Claude", |root, _| hidden(root, "CLAUDE.local.md", "/CLAUDE.local.md\n"), &[], &[0, 1, 2, 3]),
            ("a user's text in a file the user excludes", |root, _| hidden(root, "AGENTS.md", "AGENTS.md\n"), &[], &[0, 1, 2, 3]),
            ("a rule for Claude's skills", |root, _| put(root, ".gitignore", "!.claude/skills/**\n"), &[".gitignore"], &[0, 1, 3]),
            ("a rule for Codex's skills", |root, _| put(root, ".gitignore", "!.agents/skills/*\n"), &[".gitignore"], &[0, 1, 2]),
            ("a rule for folders", |root, _| put(root, ".gitignore", "!.claude/skills/*/\n"), &[".gitignore"], &[0, 1, 3]),
            ("a rule for a file", |root, _| put(root, ".gitignore", "!AGENTS.md\n"), &[".gitignore"], &[0, 2, 3]),
            // The skill has a `.gitignore` that says otherwise.
            ("rules for a skill's files", |root, _| put(root, ".gitignore", "!.claude/skills/pager/\n.claude/skills/pager/*\n"), &[".gitignore"], &[0, 1, 2, 3]),
            ("all but some names", |root, _| put(root, ".gitignore", "*\n!*/\n!*.md\n"), &[], &[]),
            ("a link to a tracked file", |root, _| {
                put(root, "CLAUDE.md", "team file\n");
                run_git(root, &["add", "CLAUDE.md"]);
                link(root, "AGENTS.md", "CLAUDE.md");
            }, &["AGENTS.md", "CLAUDE.md"], &[0, 2, 3]),
            // Claude reads Codex's there.
            ("a link to no file", |root, _| link(root, "CLAUDE.local.md", "AGENTS.md"), &["CLAUDE.local.md"], &[0, 1, 2, 3]),
            ("a link to the user's own", |root, home| link(root, "AGENTS.md", home.join(".codex/AGENTS.md")), &["AGENTS.md"], &[0, 2, 3]),
        ];
        let mems = [m(dialf(), "DialF uses TCP 8765", "cli", "x"), m(Scope::Global, "Prefers ripgrep", "cli", "x")];
        let mut pager = sk(dialf(), "pager", 1, "Page the ops channel: TCP 8765");
        pager.files.insert(".gitignore".into(), b"!*\n".to_vec());
        let skills = [pager];
        for (name, setup_repo, staged, written) in cases {
            for before in [false, true] {
                let (_td, ctx) = setup();
                let root = ctx.repo.as_ref().unwrap().root.clone();
                let apply = || {
                    let checkout = checkout(&ctx, &mems, &skills).unwrap();
                    for agent in Agent::all() {
                        super::apply_memory(agent, &ctx, checkout.as_ref(), &mems);
                        super::apply_skills(agent, &ctx, checkout.as_ref(), &skills, false);
                    }
                };
                if before {
                    apply();
                    put(&root, ".git/info/exclude", "");
                }
                setup_repo(&root, &ctx.home);
                apply();
                let holds = |file: &str| read(root.join(file)).contains("TCP 8765");
                let there: Vec<usize> = (0..4).filter(|n| holds(FILES[*n])).collect();
                assert_eq!(there, written, "{name}, before: {before}");
                for (at, staged) in [("", staged), (".claude/skills/pager", &[]), (".claude/skills", &[]), (".claude", &[]), (".agents", &[])] {
                    let at = root.join(at);
                    if !at.join(".git").exists() || at.is_symlink() {
                        continue;
                    }
                    run_git(&at, &["add", "-A"]);
                    let git = |args: &[&str]| {
                        let out = Command::new("git").arg("-C").arg(&at).args(args).output().unwrap();
                        String::from_utf8(out.stdout).unwrap()
                    };
                    let names = git(&["diff", "--cached", "--name-only"]);
                    assert_eq!(names.lines().collect::<Vec<_>>(), staged, "{name}, before: {before}");
                    let content = git(&["diff", "--cached"]);
                    assert!(!content.contains("TCP 8765") && !content.contains(block::RESERVED), "{name}, before: {before}: {content}");
                }
                for agent in Agent::all() {
                    assert!(read(agent.global_memory_file(&ctx)).contains("ripgrep"), "{name}, before: {before}");
                }
            }
        }
    }

    /// What a repo in the checkout has of its own is no business of Atem's, and
    /// a repo made in a skill stays when the skill is taken out.
    #[test]
    fn a_repo_in_the_checkout_keeps_what_it_has() {
        let (_td, ctx) = setup();
        let folder = ctx.repo.as_ref().unwrap().root.join(".claude/skills");
        let names = ["atems", "outer", "inner"];
        let skills = names.map(|name| sk(dialf(), name, 1, "x"));
        apply_skills(Agent::Claude, &ctx, &skills, false);
        run_git(&folder, &["add", "-f", "outer"]);
        run_git(&folder, &["init", "-q"]);
        run_git(&folder, &["add", "inner"]);
        run_git(&folder.join("atems"), &["init", "-q"]);
        apply_skills(Agent::Claude, &ctx, &skills, false);
        assert_eq!(names.map(|name| folder.join(name).join("SKILL.md").exists()), [false, true, true]);
        assert!(folder.join("atems/.git/HEAD").exists());
    }

    /// A block in a file with other text is taken out of it once Git doesn't
    /// ignore it any more; while Git does, it is kept up to date there.
    #[test]
    fn a_block_beside_other_text_is_there_while_git_ignores_the_file() {
        let (_td, ctx) = setup();
        let root = ctx.repo.as_ref().unwrap().root.clone();
        let (team, ignore) = (root.join("AGENTS.md"), root.join(".gitignore"));
        let writes = |fact: &str| apply_memory(Agent::Codex, &ctx, &[m(dialf(), fact, "cli", "x")])[1].mark;
        std::fs::write(&team, "team file\n").unwrap();
        std::fs::write(&ignore, "AGENTS.md\n").unwrap();
        for fact in ["TCP 8765", "TCP 9000"] {
            assert_eq!(writes(fact), Mark::Applied);
            let text = read(team.clone());
            assert!(text.starts_with("team file\n") && text.contains(fact) && text.matches("TCP").count() == 1, "{text}");
        }
        std::fs::remove_file(&ignore).unwrap();
        for mark in [Mark::Applied, Mark::Skipped] {
            assert_eq!(writes("TCP 9000"), mark);
            assert_eq!(read(team.clone()), "team file\n");
        }
    }

    /// A skill's directory the user made isn't excluded and stays; the next
    /// version is Atem's, so it goes there only once Git ignores it.
    #[test]
    fn a_skill_directory_the_user_made_is_not_hidden_from_git() {
        let (_td, ctx) = setup();
        let root = ctx.repo.as_ref().unwrap().root.clone();
        let dir = root.join(".claude/skills/pager");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("SKILL.md"), "mine").unwrap();
        std::fs::write(dir.join(".gitignore"), "*.log\n").unwrap();
        let mut mine = sk(dialf(), "pager", 1, "mine");
        mine.files = skills_fs::read_skill_dir(&dir).unwrap();
        skills_fs::adopt(&dir, &mine).unwrap();
        let ignore = root.join(".gitignore");
        let exclude = || read(root.join(".git/info/exclude")).contains("/.claude/skills/pager");
        let writes = |skill: &Skill| apply_skills(Agent::Claude, &ctx, std::slice::from_ref(skill), false).remove(0).detail;
        assert_eq!(writes(&mine), "v1 (unchanged)");
        assert!(!exclude());
        let next = sk(dialf(), "pager", 2, "theirs");
        std::fs::write(&ignore, "!.claude/skills/*\n").unwrap();
        assert_eq!(writes(&next), format!("skipped: {COMMITTED}"));
        assert_eq!(read(dir.join("SKILL.md")), "mine");
        std::fs::remove_file(&ignore).unwrap();
        assert_eq!(writes(&next), "v2");
        assert!(exclude());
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
        assert_eq!(report[0].mark, Mark::Failed);
        assert_eq!(read(f), broken);
    }

    #[test]
    fn planted_temp_symlink_is_never_written_through() {
        // A malicious repo can commit `.AGENTS.md.atem-tmp` as a symlink to a
        // file outside the repo. Applying memory must not write through it.
        let (_td, ctx) = setup();
        let root = ctx.repo.as_ref().unwrap().root.clone();
        let victim = ctx.home.join("victim.txt");
        std::fs::write(&victim, "precious\n").unwrap();
        std::os::unix::fs::symlink(&victim, root.join(".AGENTS.md.atem-tmp")).unwrap();
        let mems = vec![m(Scope::Repo("github.com/acme/dialf".into()), "DialF uses TCP 8765", "cli", "x")];
        apply_memory(Agent::Codex, &ctx, &mems);
        assert_eq!(read(victim), "precious\n");
        let agents = root.join("AGENTS.md");
        assert!(!std::fs::symlink_metadata(&agents).unwrap().file_type().is_symlink());
        assert!(read(agents).contains("TCP 8765"));
    }

    #[test]
    fn symlinked_claude_md_is_updated_through_the_link() {
        let (_td, ctx) = setup();
        let dotfiles = ctx.home.join("dotfiles");
        std::fs::create_dir_all(&dotfiles).unwrap();
        let real = dotfiles.join("CLAUDE.md");
        std::fs::write(&real, "# mine\n").unwrap();
        let link = ctx.home.join(".claude/CLAUDE.md");
        std::os::unix::fs::symlink("../dotfiles/CLAUDE.md", &link).unwrap();
        let r = apply_memory(Agent::Claude, &ctx, &[m(Scope::Global, "Prefers ripgrep", "cli", "x")]);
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
    fn rows_of_a_repo_this_host_cant_name_are_never_applied() {
        let (_td, ctx) = setup();
        let unnamed = "h1.0123abcd.abababababababababababababababababababababababababababababababab";
        let mems = vec![m(Scope::Repo(unnamed.into()), "Elsewhere deploys on Fridays", "cli", "x")];
        let skills = vec![sk(Scope::Repo(unnamed.into()), "ship", 1, "# ship")];
        for agent in Agent::all() {
            apply_memory(agent, &ctx, &mems);
            assert!(apply_skills(agent, &ctx, &skills, false).is_empty(), "{agent:?}");
        }
        let repo = ctx.repo.as_ref().unwrap();
        let text = [ctx.home.join(".claude/CLAUDE.md"), ctx.home.join(".codex/AGENTS.md"), repo.root.join("CLAUDE.local.md"), repo.root.join("AGENTS.md")]
            .into_iter().map(read).collect::<String>();
        assert!(text.contains("<!-- atem:memory"), "the blocks were written: {text}");
        assert!(!text.contains("Fridays"), "{text}");
        for dir in [".claude/skills", ".agents/skills"] {
            assert!(!repo.root.join(dir).join("ship").exists(), "{dir}");
        }
    }

    /// The directories under `root` and what each installed skill's text is.
    fn installed(root: &Path) -> Vec<(String, String)> {
        let mut dirs: Vec<(String, String)> = std::fs::read_dir(root).into_iter().flatten().flatten()
            .map(|e| (e.file_name().to_string_lossy().to_string(), read(e.path().join("SKILL.md"))))
            .collect();
        dirs.sort();
        dirs
    }

    fn named(names: &[(&str, &str)]) -> Vec<(String, String)> {
        names.iter().map(|(name, text)| (name.to_string(), text.to_string())).collect()
    }

    #[test]
    fn skills_that_share_a_name_keep_it_for_the_closest_scope() {
        let (_td, ctx) = setup();
        let host = || Scope::Host("nixps-0001".into());
        let user = ctx.home.join(".claude/skills");
        let checkout = ctx.repo.as_ref().unwrap().root.join(".claude/skills");
        let mut skills = vec![
            sk(dialf(), "deploy", 1, "repo"),
            sk(group(DIALF), "deploy", 1, "group"),
            sk(host(), "deploy", 1, "host"),
            sk(Scope::Global, "deploy", 1, "global"),
            sk(host(), "lint", 1, "host"),
            sk(Scope::Global, "lint", 1, "global"),
        ];
        apply_skills(Agent::Claude, &ctx, &skills, false);
        assert_eq!(installed(&checkout), named(&[("deploy", "repo"), ("deploy-group", "group")]));
        assert_eq!(installed(&user), named(&[
            ("deploy-global", "global"), ("deploy-host", "host"), ("lint", "host"), ("lint-global", "global"),
        ]));

        // Two groups' skills share it: each by its group's address.
        skills.push(sk(group(OPS), "deploy", 1, "ops"));
        apply_skills(Agent::Claude, &ctx, &skills, false);
        assert_eq!(installed(&checkout), named(&[("deploy", "repo"), ("deploy-dialf", "group"), ("deploy-ops", "ops")]));

        // The names go back once nothing else has them.
        skills.retain(|s| s.scope == Scope::Global);
        for scope in [dialf(), group(DIALF), group(OPS), host()] {
            let mut gone = sk(scope, "deploy", 2, "");
            gone.deleted = true;
            skills.push(gone.clone());
            gone.name = "lint".into();
            skills.push(gone);
        }
        apply_skills(Agent::Claude, &ctx, &skills, false);
        assert_eq!(installed(&checkout), named(&[]));
        assert_eq!(installed(&user), named(&[("deploy", "global"), ("lint", "global")]));
    }

    #[test]
    fn a_skill_named_as_another_ones_scoped_name_keeps_its_own() {
        let (_td, ctx) = setup();
        let skills = [
            sk(Scope::Global, "deploy", 1, "global"),
            sk(Scope::Host("nixps-0001".into()), "deploy", 1, "host"),
            sk(Scope::Global, "deploy-global", 1, "its own name"),
        ];
        let r = apply_skills(Agent::Claude, &ctx, &skills, false);
        assert_eq!(installed(&ctx.home.join(".claude/skills")), named(&[("deploy", "host"), ("deploy-global", "its own name")]));
        let clash: Vec<_> = r.iter().filter(|l| l.mark == Mark::Clash).collect();
        assert_eq!(clash.len(), 1);
        assert_eq!(clash[0].detail, "skipped: another skill has that name (global)");
    }

    #[test]
    fn a_skill_that_no_longer_applies_is_removed_from_the_checkout() {
        let (_td, mut ctx) = setup();
        let skills = [sk(dialf(), "run", 1, "# run"), sk(group(OPS), "page", 1, "# page")];
        apply_skills(Agent::Claude, &ctx, &skills, false);
        let dir = ctx.repo.as_ref().unwrap().root.join(".claude/skills");
        assert_eq!(installed(&dir).len(), 2);
        ctx.applied.retain(|scope| *scope != group(OPS));
        apply_skills(Agent::Claude, &ctx, &skills, false);
        assert_eq!(installed(&dir), named(&[("run", "# run")]));
        // A directory of a skill this store doesn't have is left.
        ctx.applied.push(group(OPS));
        apply_skills(Agent::Claude, &ctx, &skills, false);
        apply_skills(Agent::Claude, &ctx, &[], false);
        assert_eq!(installed(&dir).len(), 2);
    }

    #[test]
    fn skills_written_for_both_agents() {
        let (_td, ctx) = setup();
        let skills = vec![sk(Scope::Global, "deploy-check", 3, "# deploy")];
        let r1 = apply_skills(Agent::Claude, &ctx, &skills, false);
        let r2 = apply_skills(Agent::Codex, &ctx, &skills, false);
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
        let r = apply_skills(Agent::Claude, &ctx, &[sk(Scope::Global, "review", 1, "# theirs")], false);
        assert_eq!(r[0].mark, Mark::Clash);
        assert_eq!(read(dir.join("SKILL.md")), "# mine");
    }

    #[test]
    fn drifted_skill_is_not_overwritten_or_removed() {
        let (_td, ctx) = setup();
        apply_skills(Agent::Claude, &ctx, &[sk(Scope::Global, "demo", 1, "# v1")], false);
        let f = ctx.home.join(".claude/skills/demo/SKILL.md");
        std::fs::write(&f, "# my edit").unwrap();
        let r = apply_skills(Agent::Claude, &ctx, &[sk(Scope::Global, "demo", 2, "# v2")], false);
        assert_eq!(r[0].mark, Mark::Skipped);
        let at = ctx.home.join(".claude/skills/demo");
        assert_eq!(r[0].detail, format!("skipped: edited locally — run `atem skill add {}` to push the edit", at.display()));
        let mut gone = sk(Scope::Global, "demo", 3, "");
        gone.deleted = true;
        apply_skills(Agent::Claude, &ctx, &[gone], false);
        assert_eq!(read(f), "# my edit");
    }

    #[test]
    fn deleted_managed_skill_is_removed() {
        let (_td, ctx) = setup();
        apply_skills(Agent::Claude, &ctx, &[sk(Scope::Global, "demo", 1, "# v1")], false);
        let mut gone = sk(Scope::Global, "demo", 2, "");
        gone.deleted = true;
        let r = apply_skills(Agent::Claude, &ctx, &[gone], false);
        assert_eq!(r[0].detail, "removed");
        assert!(!ctx.home.join(".claude/skills/demo").exists());
    }

    #[test]
    fn a_repos_skill_is_only_in_its_checkout_and_excluded() {
        let (_td, ctx) = setup();
        let r = apply_skills(Agent::Claude, &ctx, &[
            sk(Scope::Repo("github.com/acme/dialf".into()), "dialf-run", 1, "# run"),
            sk(Scope::Repo("github.com/acme/other".into()), "other-run", 1, "# other"),
        ], false);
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
