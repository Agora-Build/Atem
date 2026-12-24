//! CLI handlers for `atem sync`, `atem memory …`, `atem skill …`.
use anyhow::{anyhow, bail, Result};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use crate::auth::PairingProblem;
use crate::cli::{MemoryCommands, SkillCommands};
use crate::memory::adapters::{skill_targets, valid_skill_name, Agent, Ctx, ReportLine};
use crate::memory::api::KnowledgeClient;
use crate::memory::block::{contains_reserved, one_line};
use crate::memory::harvest::claude_memory_dir;
use crate::memory::model::{content_hash, display_id, format_date, format_datetime, new_memory_id, now_secs, parse_confidence, parse_date, skill_hash, HeldSkill, Memory, Scope, Skill};
use crate::memory::project::{detect_repo, project_name, RepoInfo};
use crate::memory::secrets::{find_secrets, SecretFinding};
use crate::memory::skills_fs::{self, DirState, SkillMarker};
use crate::memory::store::{HarvestStatus, PendingOp, SearchQuery, Store, LAST_SYNC_AT};
use crate::memory::sync::{self, SyncOptions, SyncOutcome};

const ROTATE_WARNING: &str = "⚠ Rotate the credential: it may already be on other machines' disks or backups, so treat it as exposed.";

const NOT_PAIRED_HISTORY_MSG: &str = "Not paired with your Astation — run `atem pair`, then retry.";

fn check_history_name(name: &str) -> Result<()> {
    if !valid_skill_name(name) {
        bail!("Invalid skill name {:?}: use letters, digits, '-', '_' or '.'", name);
    }
    Ok(())
}

fn skill_scope(s: &str) -> Result<Scope> {
    let scope = Scope::parse(s)?;
    if scope == Scope::Machine {
        bail!("Skills support --scope global or project.");
    }
    Ok(scope)
}

/// One line per version, newest first (times in UTC).
fn render_skill_history(versions: &[crate::memory::api::SkillVersionInfo]) -> Vec<String> {
    versions.iter().enumerate().map(|(i, v)| {
        let label = if v.purged { "purged" } else if v.deleted { "deleted" } else if i == 0 { "latest" } else { "" };
        let files = if v.deleted || v.purged {
            String::new()
        } else if v.file_count == 1 {
            "1 file".to_string()
        } else {
            format!("{} files", v.file_count)
        };
        format!("v{:<3} {:<7}  {}  {:<12} {:<7} {}", v.version, label, format_datetime(v.created_at), truncate(&v.source_machine, 12), v.source_agent, files)
            .trim_end().to_string()
    }).collect()
}

pub fn store_path() -> PathBuf {
    crate::config::AtemConfig::config_dir().join("knowledge.db")
}

fn default_scope(in_repo: bool) -> Scope {
    if in_repo { Scope::Project } else { Scope::Global }
}

fn findings_message(findings: &[SecretFinding]) -> String {
    let list = findings.iter().map(|f| format!("  line {}: {} {}", f.line, f.kind, f.masked)).collect::<Vec<_>>().join("\n");
    format!(
        "This looks like a credential, so it was not stored:\n{}\nName the vault credential instead, e.g. \"DialF's OpenAI key is the vault credential dialf/openai\".",
        list
    )
}

/// What `memory add` does with the text, given the secret check.
#[derive(Debug, PartialEq)]
enum AddPlan {
    /// A possible credential and no `--force`: refuse.
    Refuse,
    /// `--force` over a finding: keep it on this machine only, never queued
    /// for sync — a credential value never leaves the machine.
    LocalOnly,
    /// No finding: store and sync.
    StoreAndSync,
}

fn add_plan(findings_empty: bool, forced: bool) -> AddPlan {
    match (findings_empty, forced) {
        (true, _) => AddPlan::StoreAndSync,
        (false, true) => AddPlan::LocalOnly,
        (false, false) => AddPlan::Refuse,
    }
}

const LOCAL_ONLY_MSG: &str = "Stored locally only — it looks like a credential, so it is never synced.";

fn harvest_enabled_in(config_toml: &str) -> bool {
    config_toml.parse::<toml::Value>().ok()
        .and_then(|v| v.get("memory")?.get("harvest_claude")?.as_bool())
        .unwrap_or(true)
}

fn harvest_enabled() -> bool {
    harvest_enabled_in(&std::fs::read_to_string(crate::config::AtemConfig::config_path()).unwrap_or_default())
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    format!("{}…", s.chars().take(max - 1).collect::<String>())
}

fn build_ctx(allow_tracked: bool) -> Result<Ctx> {
    #[cfg(test)]
    let home = crate::test_profile::dir().join("home");
    #[cfg(not(test))]
    let home = dirs::home_dir().ok_or_else(|| anyhow!("cannot find the home directory"))?;
    let cwd = std::env::current_dir()?;
    Ok(Ctx {
        home,
        repo: detect_repo(&cwd),
        atem_id: crate::identity::atem_id(&crate::auth::get_hostname()),
        allow_tracked,
    })
}

const NOT_CONFIGURED_MSG: &str = "Not paired with an Astation — run `atem pair`; changes stay queued.";
const NOT_PAIRED_MSG: &str = "Not paired with your Astation — run `atem pair`; changes stay queued.";

/// `NOT_PAIRED_MSG`, or for a paired profile whose session expired or was
/// refused, what to do instead (`atem pair` would only show the status).
fn not_paired_msg(paired: bool) -> String {
    if paired {
        format!("{} Changes stay queued.", crate::status::SESSION_GONE)
    } else {
        NOT_PAIRED_MSG.to_string()
    }
}

/// The error for skill history/restore without a usable pairing.
fn history_unpaired(paired: bool) -> anyhow::Error {
    anyhow!(not_paired_history_msg(paired))
}

/// Why skill history can't reach the relay: not verified, or not paired.
fn history_client_error(problem: PairingProblem) -> anyhow::Error {
    match problem {
        PairingProblem::NotVerified => anyhow!(crate::memory::crypto::NOT_VERIFIED),
        _ => history_unpaired(crate::status::current_profile_paired()),
    }
}

/// `NOT_PAIRED_HISTORY_MSG`, or the advice for a paired profile.
fn not_paired_history_msg(paired: bool) -> String {
    crate::status::pairing_advice(paired, NOT_PAIRED_HISTORY_MSG)
}

/// `Err` when no relay client can be built (no Astation configured, or no
/// pairing session). `crate::auth::require_pairing` should already have
/// caught this before any of these callers run, but `client()` resolves the
/// session itself so it never trusts a stale gate check. Relay reachability
/// is found out later, when a request actually goes out.
async fn client() -> Result<KnowledgeClient, PairingProblem> {
    let paired = crate::auth::pairing_session()?;
    // The one gate for relay data: an unverified device syncs nothing
    // (`crypto::require_verified`; a trust store that doesn't read is left
    // to the context, which reports it).
    let trust = crate::memory::trust::TrustStore::load_from(
        &crate::paths::CredPaths::default_paths().trust,
    );
    if trust.is_ok_and(|trust| trust.verified(&paired.astation_id).is_none()) {
        return Err(PairingProblem::NotVerified);
    }
    Ok(KnowledgeClient::new(
        paired.relay_base,
        crate::config::AtemConfig::ensure_instance_id(),
        paired.session_id,
        paired.astation_id,
    ))
}

/// `problem`: why `client()` couldn't build a client, if it couldn't.
/// `paired`: whether this profile is paired (`status::profile_paired`).
fn sync_status_line(out: &SyncOutcome, problem: Option<&PairingProblem>, paired: bool) -> String {
    match problem {
        Some(PairingProblem::NotConfigured) => NOT_CONFIGURED_MSG.to_string(),
        Some(PairingProblem::NotPaired) => not_paired_msg(paired),
        // `handle_sync` refuses an unverified device before its status
        // line, and `best_effort_sync` prints the gate's note itself: this
        // arm only keeps the match whole.
        Some(PairingProblem::NotVerified) => crate::memory::crypto::NOT_VERIFIED.to_string(),
        None if out.offline => "Relay unreachable — changes stay queued and sync next time.".to_string(),
        None if out.relay_error => format!(
            "Sync incomplete — pushed {} change(s), pulled {} update(s){}; the rest stay queued (see notes).",
            out.pushed, out.pulled, rebased_clause(out)
        ),
        None => format!("Pushed {} change(s), pulled {} update(s){}.", out.pushed, out.pulled, rebased_clause(out)),
    }
}

/// The skills re-based onto the Station's latest version this sync, if any.
fn rebased_clause(out: &SyncOutcome) -> String {
    match out.rebased {
        0 => String::new(),
        n => format!("; {n} skill edit(s) re-based, to be pushed at the next sync (see notes)"),
    }
}

fn print_outcome(out: &SyncOutcome, problem: Option<&PairingProblem>, paired: bool) {
    if let Some(h) = &out.harvest {
        println!("Harvested from Claude: {} new, {} outdated", h.added, h.invalidated);
        for hb in &h.held_back {
            println!("  held back (possible credential): {}", hb);
        }
    }
    println!("{}", sync_status_line(out, problem, paired));
    for n in &out.notes {
        println!("note: {}", n);
    }
    for line in &out.report {
        println!("{}", line.render());
    }
}

/// After a local change: push/pull/apply without harvesting; quiet offline.
async fn best_effort_sync(store: &Store, ctx: &Ctx) {
    best_effort_sync_report(store, ctx).await;
}

/// `best_effort_sync`, returning the apply report (empty if sync failed).
async fn best_effort_sync_report(store: &Store, ctx: &Ctx) -> Vec<ReportLine> {
    let c = client().await;
    if let Err(PairingProblem::NotVerified) = &c {
        eprintln!("note: {}", crate::memory::crypto::NOT_VERIFIED);
    }
    match sync::run_sync(store, c.as_ref().ok(), ctx, &SyncOptions { harvest: false, directory: true }).await {
        Ok(out) => {
            for n in &out.notes {
                eprintln!("note: {}", n);
            }
            out.report
        }
        Err(e) => {
            eprintln!("note: {}", e);
            Vec::new()
        }
    }
}

/// The apply-report lines about one skill (e.g. "skipped: edited locally").
fn skill_report_lines(report: &[ReportLine], ctx: &Ctx, scope: Scope, name: &str) -> Vec<String> {
    let targets = skill_targets(ctx, scope, name);
    report.iter().filter(|l| targets.contains(&l.target)).map(|l| l.render()).collect()
}

fn project_for_scope(scope: Scope, ctx: &Ctx, explicit: Option<String>) -> Result<String> {
    if scope != Scope::Project {
        return Ok(String::new());
    }
    explicit
        .or_else(|| ctx.repo.as_ref().map(|r| r.key.clone()))
        .ok_or_else(|| anyhow!("--scope project needs a git repo (or --project <key>)"))
}

/// What `atem skill add <dir>` publishes, and whether `dir` should carry
/// the resulting marker afterwards.
#[derive(Debug, PartialEq)]
struct SkillAddTarget {
    scope: Scope,
    project: String,
    name: String,
    /// True when `dir` is the managed copy of exactly this skill (accept the
    /// edit), or an unmanaged dir sitting where atem would write this skill
    /// for some agent (adopt it). Otherwise the dir's marker is left alone.
    write_marker: bool,
}

fn resolve_skill_add_target(dir: &Path, scope: Option<Scope>, name: Option<String>, ctx: &Ctx) -> Result<SkillAddTarget> {
    let state = skills_fs::dir_state(dir);
    let marker = match &state {
        DirState::Managed(m) => Some(m),
        _ => None,
    };
    // A managed dir already knows which skill it holds.
    let (scope, marker_project) = match (scope, marker) {
        (Some(s), _) => (s, None),
        (None, Some(m)) => (m.scope, Some(m.project.clone())),
        (None, None) => (Scope::Global, None),
    };
    if scope == Scope::Machine {
        bail!("Skills support --scope global or project.");
    }
    let project = match marker_project {
        Some(p) if scope != Scope::Project || !p.is_empty() => p,
        _ => project_for_scope(scope, ctx, None)?,
    };
    let name = name
        .or_else(|| dir.canonicalize().ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string())))
        .ok_or_else(|| anyhow!("Could not determine the skill name; pass --name"))?;
    if !valid_skill_name(&name) {
        bail!("Invalid skill name {:?}: use letters, digits, '-', '_' or '.'", name);
    }
    let write_marker = match &state {
        DirState::Managed(m) => m.scope == scope && m.project == project && m.name == name,
        DirState::Unmanaged => match dir.canonicalize() {
            Ok(here) => Agent::all().iter().any(|a| {
                a.skills_root(ctx, scope)
                    .and_then(|root| root.join(&name).canonicalize().ok())
                    .is_some_and(|target| target == here)
            }),
            Err(_) => false,
        },
        DirState::Missing => false,
    };
    Ok(SkillAddTarget { scope, project, name, write_marker })
}

fn where_label(m: &Memory, repo: Option<&RepoInfo>) -> String {
    match m.scope {
        Scope::Global => "global".into(),
        Scope::Machine => format!("machine:{}", m.machine),
        Scope::Project => format!("project:{}", project_name(&m.project, repo)),
    }
}

fn status(m: &Memory) -> &'static str {
    match (m.invalid_at, &m.superseded_by) {
        (None, _) => "valid",
        (Some(_), Some(_)) => "replaced",
        (Some(_), None) => "invalidated",
    }
}

/// `--full`: every field of one memory, the content whole (line breaks kept).
fn full_record(m: &Memory, repo: Option<&RepoInfo>) -> Vec<String> {
    let mut out = vec![
        m.id.clone(),
        format!("  status:       {}", status(m)),
        format!("  where:        {}", where_label(m, repo)),
        format!("  confidence:   {}", m.confidence),
        format!("  source:       {} @ {}", m.source_agent, m.source_machine),
        format!("  created_at:   {}", format_datetime(m.created_at)),
        format!("  valid_at:     {}", format_datetime(m.valid_from())),
        format!("  invalid_at:   {}", m.invalid_at.map(format_datetime).unwrap_or_else(|| "— (still valid)".into())),
    ];
    if let Some(next) = &m.superseded_by {
        out.push(format!("  replaced_by:  {}", next));
    }
    out.push(format!("  seq:          {}", if m.seq > 0 { m.seq.to_string() } else { "— (not synced yet)".into() }));
    let mut lines = m.content.lines();
    out.push(format!("  content:      {}", lines.next().unwrap_or("")));
    out.extend(lines.map(|l| format!("                {}", l)));
    out
}

fn print_memories(ms: &[Memory], repo: Option<&RepoInfo>, full: bool) {
    if ms.is_empty() {
        println!("(no memories)");
    }
    for (i, m) in ms.iter().enumerate() {
        if full {
            if i > 0 {
                println!();
            }
            for l in full_record(m, repo) {
                println!("{}", l);
            }
            continue;
        }
        let note = m.invalid_at.map(|t| format!("  (outdated since {})", format_date(t))).unwrap_or_default();
        println!("{:<13}  {:<24} {:<6} {}{}", display_id(&m.id), where_label(m, repo), m.confidence, truncate(&one_line(&m.content), 90), note);
    }
}

/// `memory list`'s default view: global, this machine, and the current
/// project (or exactly `--scope` / `--project`; everything with `--all`).
fn in_view(m: &Memory, scope: Option<Scope>, project: Option<&str>, all: bool, ctx: &Ctx) -> bool {
    if let Some(sf) = scope
        && m.scope != sf {
        return false;
    }
    if let Some(p) = project {
        return m.project == p;
    }
    if all {
        return true;
    }
    match m.scope {
        Scope::Global => true,
        Scope::Machine => m.machine == ctx.atem_id,
        Scope::Project => ctx.repo.as_ref().is_some_and(|r| r.key == m.project),
    }
}

/// A fact can't stop being true before it started: `end` must not be
/// earlier than `m.valid_from()`.
fn check_end(m: &Memory, end: i64) -> Result<()> {
    if end < m.valid_from() {
        bail!("{} can't end before it became valid ({}).", m.id, format_date(m.valid_from()));
    }
    Ok(())
}

/// Checks the end of `m`'s validity: an explicit `given` date, or `now` when
/// none was given. A future-dated fact can't be ended "now" either.
fn check_end_or_now(m: &Memory, given: Option<i64>, now: i64) -> Result<()> {
    check_end(m, given.unwrap_or(now))
}

/// Replacement chains via `superseded_by`, each oldest first; chains ordered
/// by their first memory's creation time. A successor not in `mems` ends
/// the chain; a memory reached twice stays in the first chain.
fn history_chains(mems: &[Memory]) -> Vec<Vec<Memory>> {
    use std::collections::{HashMap, HashSet};
    let by_id: HashMap<&str, &Memory> = mems.iter().map(|m| (m.id.as_str(), m)).collect();
    let has_pred: HashSet<&str> = mems.iter()
        .filter_map(|m| m.superseded_by.as_deref())
        .filter(|s| by_id.contains_key(s))
        .collect();
    let mut order: Vec<&Memory> = mems.iter().collect();
    order.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    let mut seen: HashSet<String> = HashSet::new();
    let mut chains = Vec::new();
    // Heads first, then anything left (only a cycle, which the relay never makes).
    let heads = order.iter().filter(|m| !has_pred.contains(m.id.as_str()));
    let rest = order.iter().filter(|m| has_pred.contains(m.id.as_str()));
    for start in heads.chain(rest) {
        let mut chain = Vec::new();
        let mut cur = Some(*start);
        while let Some(m) = cur {
            if !seen.insert(m.id.clone()) {
                break;
            }
            chain.push(m.clone());
            cur = m.superseded_by.as_deref().and_then(|s| by_id.get(s).copied());
        }
        if !chain.is_empty() {
            chains.push(chain);
        }
    }
    chains.sort_by(|a, b| a[0].created_at.cmp(&b[0].created_at).then(a[0].id.cmp(&b[0].id)));
    chains
}

fn validity_span(m: &Memory) -> String {
    format!("{} → {}", format_date(m.valid_from()), m.invalid_at.map(format_date).unwrap_or_else(|| "now".into()))
}

/// One numbered block per chain; later links indented under the first.
fn render_history(chains: &[Vec<Memory>], repo: Option<&RepoInfo>, full: bool) -> Vec<String> {
    if chains.is_empty() {
        return vec!["(no memories)".into()];
    }
    let mut out = Vec::new();
    for (i, chain) in chains.iter().enumerate() {
        for (j, m) in chain.iter().enumerate() {
            let lead = if j == 0 { format!("{:>3}. ", i + 1) } else { "     ".to_string() };
            if full {
                // The chain number, then each link's record indented under it.
                let rec = full_record(m, repo);
                out.push(format!("{}{}", lead, rec[0]));
                out.extend(rec[1..].iter().map(|l| format!("     {}", l)));
                continue;
            }
            out.push(format!("{}{:<13}  {:<24} {:<25} {}", lead, display_id(&m.id), where_label(m, repo), validity_span(m), truncate(&one_line(&m.content), 80)));
        }
    }
    out
}

fn files_under(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() && depth > 0 {
            files_under(&e.path(), depth - 1, out);
        } else if ft.is_file() {
            out.push(e.path());
        }
    }
}

/// How long `atem status` looks for credentials in the agents' files.
const SCAN_BUDGET: Duration = Duration::from_secs(1);

/// Credentials sitting in files atem reads or writes. Reported, never
/// uploaded. The flag: every file was read before `deadline`.
fn credential_findings(ctx: &Ctx, deadline: Instant) -> (Vec<String>, bool) {
    let mut files = Vec::new();
    for agent in Agent::all() {
        if !agent.discover(ctx) {
            continue;
        }
        files.push(agent.global_memory_file(ctx));
        if let Some(r) = &ctx.repo {
            files.push(agent.project_memory_file(&r.root));
        }
        for scope in [Scope::Global, Scope::Project] {
            if let Some(root) = agent.skills_root(ctx, scope) {
                files_under(&root, 4, &mut files);
            }
        }
    }
    if let Some(r) = &ctx.repo {
        files_under(&claude_memory_dir(&ctx.home, &r.root), 0, &mut files);
    }
    let mut out = Vec::new();
    for f in files {
        if Instant::now() >= deadline {
            return (out, false);
        }
        // Regular files only: a FIFO would block.
        if !std::fs::metadata(&f).is_ok_and(|m| m.is_file()) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&f) else { continue };
        let Ok(text) = std::str::from_utf8(&bytes) else { continue };
        for s in find_secrets(text) {
            out.push(format!("{}:{}  {} {}", f.display(), s.line, s.kind, s.masked));
        }
    }
    (out, true)
}

pub async fn handle_sync(no_harvest: bool, allow_tracked: bool) -> Result<()> {
    crate::auth::require_pairing("Atem Memory")?;
    let ctx = build_ctx(allow_tracked)?;
    let store = Store::open(&store_path())?;
    let c = client().await;
    if let Err(PairingProblem::NotVerified) = &c {
        print_apply(&store, &ctx);
        bail!(crate::memory::crypto::NOT_VERIFIED);
    }
    let opts = SyncOptions { harvest: !no_harvest && harvest_enabled(), directory: true };
    let out = match sync::run_sync(&store, c.as_ref().ok(), &ctx, &opts).await {
        Ok(out) => out,
        Err(error) => {
            print_apply(&store, &ctx);
            return Err(error);
        }
    };
    print_outcome(&out, c.as_ref().err(), crate::status::current_profile_paired());
    Ok(())
}

/// A sync that can't run still writes the managed blocks and skills from the
/// local store, as every sync ends (`sync::apply_all`).
fn print_apply(store: &Store, ctx: &Ctx) {
    match sync::apply_all(store, ctx) {
        Ok(report) => {
            for line in report {
                println!("{}", line.render());
            }
        }
        Err(error) => eprintln!("note: {error:#}"),
    }
}

/// `memory rm`: delete a memory named by a full id or a unique prefix / short
/// id, and queue the delete. Returns the full id.
fn remove_memory(store: &Store, input: &str) -> Result<String> {
    let id = store.resolve_memory_id(input)?;
    store.mark_memory_deleted(&id)?;
    store.enqueue(&PendingOp::DeleteMemory { id: id.clone() })?;
    Ok(id)
}

/// `memory rm --purge`: like rm, and harvest never brings the text back. A memory
/// removed earlier still matches by its full id. Returns the full id.
fn purge_memory(store: &Store, input: &str) -> Result<String> {
    let id = match store.get_memory(input.trim())? {
        Some(m) => m.id,
        None => store.resolve_memory_id(input)?,
    };
    store.mark_memory_deleted(&id)?;
    store.enqueue(&PendingOp::DeleteMemory { id: id.clone() })?;
    for mut e in store.harvest_entries_for_memory(&id)? {
        e.status = HarvestStatus::Excluded;
        store.harvest_put(&e)?;
    }
    Ok(id)
}

pub async fn handle_memory(command: MemoryCommands) -> Result<()> {
    crate::auth::require_pairing("Atem Memory")?;
    match command {
        MemoryCommands::Add { content, scope, project, confidence, agent, force, valid_at } => {
            let ctx = build_ctx(false)?;
            let valid_at = valid_at.as_deref().map(parse_date).transpose()?;
            if contains_reserved(&content) {
                bail!("The text contains the reserved token `atem:memory:`.");
            }
            let findings = find_secrets(&content);
            let plan = add_plan(findings.is_empty(), force);
            if plan == AddPlan::Refuse {
                bail!(findings_message(&findings));
            }
            let scope = match scope {
                Some(s) => Scope::parse(&s)?,
                None => default_scope(ctx.repo.is_some()),
            };
            let project = project_for_scope(scope, &ctx, project)?;
            let machine = if scope == Scope::Machine { ctx.atem_id.clone() } else { String::new() };
            let confidence = parse_confidence(&confidence)?;
            let store = Store::open(&store_path())?;
            let hash = content_hash(&content);
            if let Some(existing) = store.find_live_by_hash(scope, &project, &machine, &hash)? {
                println!("Already stored as {}", existing.id);
                return Ok(());
            }
            let m = Memory {
                id: new_memory_id(), scope, project, machine, content, content_hash: hash, confidence,
                source_agent: agent, source_machine: ctx.atem_id.clone(), created_at: now_secs(), valid_at, seq: 0, ..Default::default()
            };
            store.upsert_memory(&m)?;
            println!("Added {} ({})", m.id, where_label(&m, ctx.repo.as_ref()));
            if plan == AddPlan::LocalOnly {
                println!("{}", LOCAL_ONLY_MSG);
                return Ok(());
            }
            store.enqueue(&PendingOp::AddMemory { memory: m.clone() })?;
            best_effort_sync(&store, &ctx).await;
        }
        MemoryCommands::List { scope, project, all, history, full } => {
            let ctx = build_ctx(false)?;
            let store = Store::open(&store_path())?;
            let scope_f = scope.map(|s| Scope::parse(&s)).transpose()?;
            match history {
                None => {
                    let shown: Vec<Memory> = store.live_memories()?.into_iter()
                        .filter(|m| in_view(m, scope_f, project.as_deref(), all, &ctx)).collect();
                    print_memories(&shown, ctx.repo.as_ref(), full);
                }
                Some(None) => {
                    let shown: Vec<Memory> = store.history_memories()?.into_iter()
                        .filter(|m| in_view(m, scope_f, project.as_deref(), all, &ctx)).collect();
                    for l in render_history(&history_chains(&shown), ctx.repo.as_ref(), full) {
                        println!("{}", l);
                    }
                }
                Some(Some(id)) => {
                    let id = store.resolve_memory_id(&id)?;
                    let chains: Vec<Vec<Memory>> = history_chains(&store.history_memories()?)
                        .into_iter().filter(|c| c.iter().any(|m| m.id == id)).collect();
                    for l in render_history(&chains, ctx.repo.as_ref(), full) {
                        println!("{}", l);
                    }
                }
            }
        }
        MemoryCommands::Search { text, scope, project, history, limit, full } => {
            let store = Store::open(&store_path())?;
            let scope = scope.map(|s| Scope::parse(&s)).transpose()?;
            let hits = store.search_memories(&SearchQuery { text, scope, project, history, limit })?;
            let repo = std::env::current_dir().ok().and_then(|d| detect_repo(&d));
            print_memories(&hits, repo.as_ref(), full);
        }
        MemoryCommands::Rm { id, purge: true, yes } => {
            let ctx = build_ctx(false)?;
            let store = Store::open(&store_path())?;
            // The id and scope only: a purged memory may hold a credential.
            let (full_id, scope) = match store.get_memory(id.trim())? {
                Some(m) => (m.id, m.scope.as_str().to_string()),
                None => {
                    let full = store.resolve_memory_id(&id)?;
                    let scope = store.get_memory(&full)?.map(|m| m.scope.as_str().to_string()).unwrap_or_default();
                    (full, scope)
                }
            };
            let what = if scope.is_empty() { full_id.clone() } else { format!("{full_id} ({scope})") };
            if !crate::cli::confirm_destructive(
                &format!("Purge memory {what} from the relay and every machine? This can't be undone."),
                yes,
            )? {
                println!("Cancelled; nothing was purged.");
                return Ok(());
            }
            let id = purge_memory(&store, &full_id)?;
            println!("Purged {}. Its text is removed from the relay and from other machines at their next sync.", id);
            println!("{}", ROTATE_WARNING);
            best_effort_sync(&store, &ctx).await;
        }
        MemoryCommands::Rm { id, purge: false, .. } => {
            let ctx = build_ctx(false)?;
            let store = Store::open(&store_path())?;
            let id = remove_memory(&store, &id)?;
            println!("Removed {}", id);
            best_effort_sync(&store, &ctx).await;
        }
        MemoryCommands::Replace { id, content, valid_at } => {
            let ctx = build_ctx(false)?;
            if contains_reserved(&content) {
                bail!("The text contains the reserved token `atem:memory:`.");
            }
            let findings = find_secrets(&content);
            if !findings.is_empty() {
                bail!(findings_message(&findings));
            }
            let valid_at = valid_at.as_deref().map(parse_date).transpose()?;
            let store = Store::open(&store_path())?;
            let old_id = store.resolve_memory_id(&id)?;
            let old = store.get_memory(&old_id)?.ok_or_else(|| anyhow!("No memory {}", id))?;
            if let Some(at) = old.invalid_at {
                bail!(
                    "{} is already outdated (since {}){}. See `atem memory list --history {}`.",
                    old.id, format_date(at),
                    old.superseded_by.as_deref().map(|s| format!(", replaced by {}", s)).unwrap_or_default(),
                    old.id
                );
            }
            check_end_or_now(&old, valid_at, now_secs())?;
            let new_id = sync::replace_memory(&store, &old, &content, valid_at, "cli", &ctx.atem_id)?;
            println!("Replaced {} with {}", old.id, new_id);
            best_effort_sync(&store, &ctx).await;
        }
        MemoryCommands::Invalidate { id, at } => {
            let ctx = build_ctx(false)?;
            let given = at.as_deref().map(parse_date).transpose()?;
            let at = given.unwrap_or_else(now_secs);
            let store = Store::open(&store_path())?;
            let id = store.resolve_memory_id(&id)?;
            if let Some(m) = store.get_memory(&id)?
                && m.invalid_at.is_none() {
                check_end_or_now(&m, given, at)?;
            }
            if sync::invalidate_and_queue(&store, &id, at, None)? {
                println!("Marked {} outdated as of {}. It's kept in `atem memory list --history`.", id, format_date(at));
                best_effort_sync(&store, &ctx).await;
            } else {
                println!("{} is already outdated; nothing changed.", id);
            }
        }
    }
    Ok(())
}

pub async fn handle_skill(command: SkillCommands) -> Result<()> {
    crate::auth::require_pairing("Atem Memory")?;
    let ctx = build_ctx(false)?;
    let store = Store::open(&store_path())?;
    match command {
        SkillCommands::Add { dir, scope, name } => {
            let dir = PathBuf::from(dir);
            let files = skills_fs::read_skill_dir(&dir)?;
            let problems = crate::memory::secrets::skill_file_problems(&files);
            if !problems.is_empty() {
                bail!(
                    "Refusing to add the skill — possible credentials (or unreadable files) found:\n  {}\nRemove the credential values; refer to credentials by name only.",
                    problems.join("\n  ")
                );
            }
            let scope = scope.map(|s| Scope::parse(&s)).transpose()?;
            let SkillAddTarget { scope, project, name, write_marker } = resolve_skill_add_target(&dir, scope, name, &ctx)?;
            let base_version = store.get_skill(scope, &project, &name)?.map(|s| s.version).unwrap_or(0);
            let hash = skill_hash(&files);
            let skill = Skill {
                scope, project: project.clone(), name: name.clone(), version: base_version + 1, content_hash: hash.clone(), files,
                source_agent: "cli".into(), source_machine: ctx.atem_id.clone(), created_at: now_secs(), deleted: false, seq: 0,
            };
            store.put_skill(&skill)?;
            store.enqueue(&PendingOp::PushSkill { skill: skill.clone(), base_version })?;
            // An edit made in this skill's own managed dir (accept it there), or
            // a hand-made dir at this skill's location (adopt it).
            if write_marker {
                skills_fs::write_marker(&dir, &SkillMarker { name, version: skill.version, hash, scope, project })?;
            }
            println!("Added skill {} v{} ({})", skill.name, skill.version, scope.as_str());
            best_effort_sync(&store, &ctx).await;
        }
        SkillCommands::List => {
            let skills = store.live_skills()?;
            if skills.is_empty() {
                println!("(no skills)");
            }
            for s in skills {
                let where_ = if s.scope == Scope::Project { format!("project:{}", project_name(&s.project, ctx.repo.as_ref())) } else { "global".into() };
                println!("{:<28} v{:<4} {:<24} {} file(s)", s.name, s.version, where_, s.files.len());
            }
        }
        SkillCommands::Rm { name, scope, purge: true, version, all_versions, yes } => {
            let scope = Scope::parse(&scope)?;
            let project = project_for_scope(scope, &ctx, None)?;
            let versions = if all_versions {
                None
            } else {
                Some(vec![version.ok_or_else(|| anyhow!("Pass --version <n> or --all-versions"))?])
            };
            // Who pushed the version and when, as `atem skill history` shows
            // it (best effort: without the relay the question goes without;
            // not asked with --yes).
            let history = || async {
                if yes {
                    return None;
                }
                match client().await {
                    Ok(c) => c.skill_versions(scope, &project, &name).await.ok(),
                    Err(_) => None,
                }
            };
            let confirm = |question: &str| crate::cli::confirm_destructive(question, yes);
            if !purge_skill(&store, scope, &project, &name, versions, history, confirm).await? {
                println!("Cancelled; nothing was purged.");
                return Ok(());
            }
            println!("Purged skill {}. Other machines remove it at their next sync (locally edited copies are reported, not deleted).", name);
            println!("{}", ROTATE_WARNING);
            best_effort_sync(&store, &ctx).await;
        }
        SkillCommands::Rm { name, scope, purge: false, .. } => {
            let scope = Scope::parse(&scope)?;
            let project = project_for_scope(scope, &ctx, None)?;
            let cur = store.get_skill(scope, &project, &name)?.filter(|s| !s.deleted)
                .ok_or_else(|| anyhow!("No skill {} ({})", name, scope.as_str()))?;
            let mut t = cur.clone();
            t.deleted = true;
            t.version += 1;
            t.files.clear();
            t.content_hash.clear();
            store.put_skill(&t)?;
            store.enqueue(&PendingOp::DeleteSkill { scope, project, name: name.clone() })?;
            println!("Removed skill {}", name);
            best_effort_sync(&store, &ctx).await;
        }
        SkillCommands::History { name, scope } => {
            check_history_name(&name)?;
            let scope = skill_scope(&scope)?;
            let project = project_for_scope(scope, &ctx, None)?;
            let c = client().await.map_err(history_client_error)?;
            let versions = c.skill_versions(scope, &project, &name).await
                .map_err(|e| sync::skill_history_error(e, &name, None))?;
            if versions.is_empty() {
                println!("No history for skill {} ({}).", name, scope.as_str());
            }
            for l in render_skill_history(&versions) {
                println!("{}", l);
            }
        }
        SkillCommands::Restore { name, version, scope } => {
            check_history_name(&name)?;
            let scope = skill_scope(&scope)?;
            let project = project_for_scope(scope, &ctx, None)?;
            let c = client().await.map_err(history_client_error)?;
            let restored = sync::restore_skill(&store, &c, &ctx.atem_id, scope, &project, &name, version).await?;
            println!("Restored {} v{} as v{}.", name, version, restored.version);
            let report = best_effort_sync_report(&store, &ctx).await;
            for l in skill_report_lines(&report, &ctx, scope, &name) {
                println!("{}", l);
            }
        }
    }
    Ok(())
}

/// `atem skill rm --purge`: a purge of named versions is refused while the skill
/// has an edit here that hasn't synced (`sync::check_purge`), before the
/// question and again in the transaction that queues it (an edit queued
/// while the question waited counts too). `history` gives the relay's
/// history for the question (`purged_version_label`); `confirm` asks it.
/// Queues the purge with the local tombstone (when it hits the local
/// copy's version); `Ok(false)` when it was declined.
async fn purge_skill<H, HF>(
    store: &Store,
    scope: Scope,
    project: &str,
    name: &str,
    versions: Option<Vec<i64>>,
    history: H,
    confirm: impl FnOnce(&str) -> Result<bool>,
) -> Result<bool>
where
    H: FnOnce() -> HF,
    HF: std::future::Future<Output = Option<Vec<crate::memory::api::SkillVersionInfo>>>,
{
    sync::check_purge(store, scope, project, name, versions.as_deref())?;
    let which = match &versions {
        None => "every version".to_string(),
        Some(v) => purged_version_label(v[0], history().await.as_deref()),
    };
    if !confirm(&format!("Erase {which} of skill '{name}' ({}) from the relay and every machine? This can't be undone.", scope.as_str()))? {
        return Ok(false);
    }
    store.in_transaction(|| {
        sync::check_purge(store, scope, project, name, versions.as_deref())?;
        if let Some(cur) = store.get_skill(scope, project, name)? {
            let hits_latest = versions.as_ref().map(|v| v.contains(&cur.version)).unwrap_or(true);
            if hits_latest {
                let mut t = cur.clone();
                t.deleted = true;
                t.files.clear();
                t.content_hash.clear();
                store.put_skill(&t)?;
            }
        }
        store.enqueue(&PendingOp::PurgeSkill { scope, project: project.to_string(), name: name.to_string(), versions: versions.clone() })
    })?;
    Ok(true)
}

/// `skill rm --purge --version <n>`'s name for the version in its question: with
/// the machine that pushed it and when (UTC), as `atem skill history` shows
/// them, when `history` (the relay's, if it could be read) lists it; an
/// already purged version or a delete marker says so instead.
fn purged_version_label(version: i64, history: Option<&[crate::memory::api::SkillVersionInfo]>) -> String {
    match history.map(|history| history.iter().find(|v| v.version == version)) {
        Some(Some(v)) if v.purged => format!("version {version} (already purged)"),
        Some(Some(v)) if v.deleted => format!("version {version} (a delete marker, no files)"),
        Some(Some(v)) if v.source_machine.is_empty() => format!("version {version} (pushed {} UTC)", format_datetime(v.created_at)),
        Some(Some(v)) => format!("version {version} (pushed by {}, {} UTC)", v.source_machine, format_datetime(v.created_at)),
        Some(None) => format!("version {version} (not in the relay's history of this skill)"),
        None => format!("version {version}"),
    }
}

/// `atem status`'s `Memory:` lines: what the local store (`db`) holds and
/// waits to sync, the agents found under `home`, and what needs the owner's
/// attention (only when there is any). Read only and offline: a store that
/// doesn't read says why, and is never made or migrated here.
pub fn status_lines(db: &Path, home: Option<&Path>, cwd: Option<&Path>) -> Vec<String> {
    let mut out = match Store::open_read_only(db) {
        Ok(Some(store)) => store_status(&store, now_secs()).unwrap_or_else(|e| vec![format!("unknown ({e:#})")]),
        Ok(None) => vec!["nothing stored yet; never synced".into()],
        Err(e) => vec![format!("unknown ({e:#})")],
    };
    let Some(home) = home else { return out };
    // Never `identity::atem_id`: it may write one. Nothing here reads it.
    let ctx = Ctx { home: home.to_path_buf(), repo: cwd.and_then(detect_repo), atem_id: String::new(), allow_tracked: false };
    let project = ctx.repo.as_ref().map(|r| r.label.as_str()).unwrap_or("(not in a git repo)");
    let agents: Vec<String> = Agent::all().iter()
        .map(|a| format!("{} {}", a.name(), if a.discover(&ctx) { "found" } else { "not installed" }))
        .collect();
    out.push(format!("project {}; agents: {}", project, agents.join(", ")));
    let (findings, complete) = credential_findings(&ctx, Instant::now() + SCAN_BUDGET);
    if !findings.is_empty() {
        out.push("credential findings (never uploaded — move them to the vault):".into());
        out.extend(findings.into_iter().map(|f| format!("  {f}")));
    }
    if !complete {
        out.push("credential check incomplete: too many files to read here".into());
    }
    out
}

fn store_status(store: &Store, now: i64) -> Result<Vec<String>> {
    let live = store.live_memories()?;
    let outdated = store.history_memories()?.len() - live.len();
    let skills = store.live_skills()?;
    let last = store.get_state(LAST_SYNC_AT)?;
    let last = if last == 0 { "never synced".to_string() } else { format!("last sync {}s ago", now - last) };
    let mut out = vec![format!(
        "{} valid, {} outdated (kept as history); {} skill(s); {} change(s) waiting to sync; {}",
        live.len(), outdated, skills.len(), store.pending_count()?, last
    )];
    let unknown = (
        live.iter().filter(|m| m.has_unresolved_project()).count(),
        skills.iter().filter(|s| s.has_unresolved_project()).count(),
    );
    if unknown != (0, 0) {
        out.push(format!(
            "not known: {} memories, {} skills of projects this machine doesn't know yet (kept, not applied; `atem sync` in a project's checkout applies its own)",
            unknown.0, unknown.1
        ));
    }
    out.extend(held_skills_line(&store.held_skills()?));
    let local_only = store.local_only_count()?;
    if local_only > 0 {
        out.push(format!("local only: {local_only} memories never synced (refused by the relay, or added with --force); kept on this machine"));
    }
    let held_back = store.held_back_count()?;
    if held_back > 0 {
        out.push(format!("held back: {held_back} harvested memory file(s) (possible credentials)"));
    }
    let forks = store.multi_successors()?;
    if !forks.is_empty() {
        out.push("replaced more than once (more than one valid successor — replace or invalidate all but one):".into());
        out.extend(forks.into_iter().map(|(old, news)| format!("  {} → {}", old, news.join(", "))));
    }
    Ok(out)
}

/// `atem status`'s line for skill versions held because they don't
/// open here (`model::HeldSkill`): how many, and which.
pub fn held_skills_line(held: &[HeldSkill]) -> Option<String> {
    if held.is_empty() {
        return None;
    }
    let which: Vec<String> = held.iter().map(|h| format!("{} v{}", h.name, h.version)).collect();
    Some(format!(
        "unreadable: {} skill version(s) that don't open on this machine ({}); held, never installed, until a later version replaces them",
        held.len(), which.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_names_the_held_skill_versions() {
        assert_eq!(held_skills_line(&[]), None);
        let held = |name: &str, version| HeldSkill {
            scope: Scope::Global, project: String::new(), name: name.into(), version, seq: 9,
            reason: "encrypted field authentication failed".into(),
        };
        assert_eq!(
            held_skills_line(&[held("deploy", 2), held("lint", 5)]).unwrap(),
            "unreadable: 2 skill version(s) that don't open on this machine (deploy v2, lint v5); held, never installed, until a later version replaces them"
        );
    }

    #[test]
    fn status_lines_read_the_store_and_write_nothing() {
        let td = tempfile::tempdir().unwrap();
        let db = td.path().join("knowledge.db");
        // No store: nothing is made.
        assert_eq!(status_lines(&db, None, None), vec!["nothing stored yet; never synced"]);
        assert!(!db.exists());

        let store = Store::open(&db).unwrap();
        store.upsert_memory(&hist("mem_a", "A", 1, None, None)).unwrap();
        store.upsert_memory(&hist("mem_b", "B", 1, Some(2), None)).unwrap();
        store.put_skill(&global_skill("deploy", 2)).unwrap();
        store.enqueue(&PendingOp::DeleteMemory { id: "mem_x".into() }).unwrap();
        drop(store);
        let home = td.path().join("home");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::write(home.join(".claude/CLAUDE.md"), "key sk-abcdefghijklmnopqrstuvwx").unwrap();
        let before = crate::status::tests::snapshot(td.path());
        let lines = status_lines(&db, Some(&home), None);
        assert_eq!(crate::status::tests::snapshot(td.path()), before);
        assert_eq!(lines[0], "1 valid, 1 outdated (kept as history); 1 skill(s); 1 change(s) waiting to sync; never synced");
        assert!(lines[1].starts_with("local only: "), "{lines:?}");
        assert_eq!(lines[2], "project (not in a git repo); agents: claude found, codex not installed");
        assert!(lines[3].starts_with("credential findings"), "{lines:?}");
        assert!(lines[4].contains("sk-…uvwx") && !lines[4].contains("abcdefghijklmnop"), "{lines:?}");

        // Out of time: said, never silently a clean result.
        let ctx = Ctx { home, repo: None, atem_id: String::new(), allow_tracked: false };
        assert_eq!(credential_findings(&ctx, Instant::now()), (Vec::new(), false));

        // One that isn't a store is left as it is.
        std::fs::write(&db, "not a database, just some text that is long enough").unwrap();
        assert!(status_lines(&db, None, None)[0].starts_with("unknown ("));
        assert!(std::fs::read_to_string(&db).unwrap().starts_with("not a database"));
    }

    /// A sync that can't run (an unverified device) still applies.
    #[test]
    fn a_refused_sync_still_writes_the_managed_blocks() {
        let (_td, ctx) = skill_ctx();
        let store = Store::open_in_memory().unwrap();
        store.upsert_memory(&hist("mem_a", "port 8765 is the relay", 1, None, None)).unwrap();
        print_apply(&store, &ctx);
        let block = std::fs::read_to_string(ctx.home.join(".claude/CLAUDE.md")).unwrap();
        assert!(block.contains("port 8765 is the relay"), "{block}");
    }

    fn hist(id: &str, content: &str, created: i64, invalid_at: Option<i64>, superseded_by: Option<&str>) -> Memory {
        Memory {
            id: id.into(), scope: Scope::Global, content: content.into(), content_hash: content_hash(content),
            confidence: "high".into(), source_agent: "cli".into(), source_machine: "m".into(), created_at: created,
            invalid_at, superseded_by: superseded_by.map(str::to_string), ..Default::default()
        }
    }

    #[test]
    fn history_chains_run_oldest_first() {
        let ms = vec![
            hist("mem_c", "port 9100", 30, None, None),
            hist("mem_x", "unrelated", 5, None, None),
            hist("mem_a", "port 8765", 10, Some(20), Some("mem_b")),
            hist("mem_b", "port 9000", 20, Some(30), Some("mem_c")),
        ];
        let chains: Vec<Vec<String>> = history_chains(&ms).into_iter().map(|c| c.into_iter().map(|m| m.id).collect()).collect();
        assert_eq!(chains, vec![vec!["mem_x".to_string()], vec!["mem_a".into(), "mem_b".into(), "mem_c".into()]]);
        let lines = render_history(&history_chains(&ms), None, false);
        assert!(lines[0].starts_with("  1. x "), "{}", lines[0]);
        assert!(lines[1].starts_with("  2. a ") && lines[1].contains("1970-01-01 → 1970-01-01"), "{}", lines[1]);
        assert!(lines[2].starts_with("     b "), "{}", lines[2]);
        assert!(lines[3].starts_with("     c ") && lines[3].contains("→ now"), "{}", lines[3]);
        let full = render_history(&history_chains(&ms), None, true);
        assert!(full.iter().any(|l| l == "  2. mem_a"), "{:?}", full);
        assert!(full.iter().any(|l| l.contains("status:       replaced")), "{:?}", full);
        assert!(full.iter().any(|l| l.contains("replaced_by:  mem_b")), "{:?}", full);
        assert_eq!(render_history(&[], None, false), vec!["(no memories)".to_string()]);
    }

    #[test]
    fn full_record_shows_every_timestamp_and_the_whole_content() {
        let mut m = hist("mem_8245ecf61c944756afcca86b8c16e6fe", "line one\nline two", 86_400, Some(2 * 86_400), Some("mem_next"));
        m.valid_at = Some(3_600 + 86_400);
        let rec = full_record(&m, None);
        assert_eq!(rec[0], "mem_8245ecf61c944756afcca86b8c16e6fe");
        let has = |s: &str| rec.iter().any(|l| l.contains(s));
        assert!(has("created_at:   1970-01-02 00:00"), "{:?}", rec);
        assert!(has("valid_at:     1970-01-02 01:00"), "{:?}", rec);
        assert!(has("invalid_at:   1970-01-03 00:00"), "{:?}", rec);
        assert!(has("replaced_by:  mem_next") && has("status:       replaced"), "{:?}", rec);
        assert!(has("seq:          — (not synced yet)"), "{:?}", rec);
        assert!(has("content:      line one") && rec.last().unwrap().ends_with("line two"), "{:?}", rec);
    }

    #[test]
    fn validity_commands_parse() {
        use clap::Parser;
        let ok = |args: &[&str]| crate::cli::Cli::try_parse_from(args).is_ok();
        assert!(ok(&["atem", "memory", "replace", "1a2b3c4d", "new fact"]));
        assert!(ok(&["atem", "memory", "replace", "1a2b3c4d", "new fact", "--valid-at", "2026-09-30"]));
        assert!(ok(&["atem", "memory", "invalidate", "mem_x", "--at", "1790000000"]));
        assert!(ok(&["atem", "memory", "add", "x", "--valid-at", "2026-09-30"]));
        let history = |args: &[&str]| match crate::cli::Cli::try_parse_from(args).unwrap().command {
            Some(crate::cli::Commands::Memory { command: MemoryCommands::List { history, .. } }) => history,
            _ => panic!("not memory list"),
        };
        assert_eq!(history(&["atem", "memory", "list"]), None);
        assert_eq!(history(&["atem", "memory", "list", "--history"]), Some(None));
        assert_eq!(history(&["atem", "memory", "list", "--history", "1a2b"]), Some(Some("1a2b".to_string())));
        assert_eq!(history(&["atem", "memory", "list", "--history", "--all"]), Some(None));
    }

    #[test]
    fn a_fact_cannot_end_before_it_became_valid() {
        let mut m = hist("mem_a", "port 8765", 1_790_000_000, None, None);
        assert!(check_end(&m, 1_790_000_000).is_ok());
        assert!(check_end(&m, 1_790_000_001).is_ok());
        let err = check_end(&m, 1_789_000_000).unwrap_err().to_string();
        assert!(err.contains("can't end before it became valid (2026-09-21)"), "{err}");
        m.valid_at = Some(1_700_000_000);
        assert!(check_end(&m, 1_789_000_000).is_ok());
    }

    #[test]
    fn ending_a_future_dated_fact_now_is_refused() {
        let mut m = hist("mem_f", "port 8765", 1_790_000_000, None, None);
        m.valid_at = Some(1_800_000_000);
        let err = check_end_or_now(&m, None, 1_790_000_000).unwrap_err().to_string();
        assert!(err.contains("can't end before it became valid"), "{err}");
        assert!(check_end_or_now(&m, None, 1_800_000_000).is_ok());
        assert!(check_end_or_now(&m, Some(1_800_000_001), 1_790_000_000).is_ok());
    }

    #[test]
    fn rm_and_purge_accept_short_ids() {
        let s = Store::open_in_memory().unwrap();
        s.upsert_memory(&hist("mem_1a2b3c4d5e", "A", 1, None, None)).unwrap();
        s.upsert_memory(&hist("mem_1a2bffff", "B", 1, None, None)).unwrap();
        s.upsert_memory(&hist("mem_9f8e7d", "C", 1, None, None)).unwrap();
        assert!(remove_memory(&s, "1a2b").unwrap_err().to_string().contains("more than one"));
        assert!(remove_memory(&s, "zz").unwrap_err().to_string().contains("No memory"));
        assert_eq!(remove_memory(&s, "1a2b3c").unwrap(), "mem_1a2b3c4d5e");
        assert!(s.get_memory("mem_1a2b3c4d5e").unwrap().unwrap().is_deleted());
        assert!(matches!(&s.pending().unwrap()[0].1, PendingOp::DeleteMemory { id } if id == "mem_1a2b3c4d5e"));
        assert!(remove_memory(&s, "mem_1a2b3c4d5e").unwrap_err().to_string().contains("No memory"));

        assert_eq!(purge_memory(&s, "mem_1a2bf").unwrap(), "mem_1a2bffff");
        assert_eq!(purge_memory(&s, "9f8e").unwrap(), "mem_9f8e7d");
        // A memory removed earlier can still be purged by its full id.
        assert_eq!(purge_memory(&s, "mem_1a2b3c4d5e").unwrap(), "mem_1a2b3c4d5e");
        assert!(purge_memory(&s, "zz").unwrap_err().to_string().contains("No memory"));
        let deletes: Vec<String> = s.pending().unwrap().into_iter().filter_map(|(_, op)| match op {
            PendingOp::DeleteMemory { id } => Some(id),
            _ => None,
        }).collect();
        assert_eq!(deletes, vec!["mem_1a2b3c4d5e", "mem_1a2bffff", "mem_9f8e7d", "mem_1a2b3c4d5e"]);
    }

    #[test]
    fn search_command_parses() {
        use clap::Parser;
        let ok = |args: &[&str]| crate::cli::Cli::try_parse_from(args).is_ok();
        assert!(ok(&["atem", "memory", "search", "tcp port"]));
        assert!(ok(&["atem", "memory", "search", "端口", "--scope", "project", "--project", "github.com/a/b", "--history", "--limit", "5"]));
        assert!(!ok(&["atem", "memory", "search", "x", "--limit", "many"]));
    }

    #[test]
    fn default_scope_depends_on_repo() {
        assert_eq!(default_scope(true), Scope::Project);
        assert_eq!(default_scope(false), Scope::Global);
    }

    #[test]
    fn findings_message_is_masked_and_actionable() {
        let msg = findings_message(&crate::memory::secrets::find_secrets("sk-abcdefghijklmnopqrstuvwx"));
        assert!(msg.contains("sk-…uvwx"));
        assert!(!msg.contains("abcdefghijklmnop"));
        assert!(msg.contains("vault credential"));
    }

    #[test]
    fn forced_credential_is_stored_locally_but_never_synced() {
        assert_eq!(add_plan(true, false), AddPlan::StoreAndSync);
        assert_eq!(add_plan(true, true), AddPlan::StoreAndSync); // --force without a finding changes nothing
        assert_eq!(add_plan(false, true), AddPlan::LocalOnly);
        assert_eq!(add_plan(false, false), AddPlan::Refuse);
        assert!(LOCAL_ONLY_MSG.contains("never synced"));
    }

    #[test]
    fn harvest_switch_defaults_on() {
        assert!(harvest_enabled_in(""));
        assert!(!harvest_enabled_in("[memory]\nharvest_claude = false\n"));
        assert!(harvest_enabled_in("[memory]\nharvest_claude = true\n"));
    }

    fn skill_ctx() -> (tempfile::TempDir, Ctx) {
        let td = tempfile::tempdir().unwrap();
        let base = td.path().canonicalize().unwrap();
        let home = base.join("home");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        let root = base.join("repo");
        std::fs::create_dir_all(&root).unwrap();
        let ctx = Ctx {
            home,
            repo: Some(crate::memory::project::RepoInfo { root, key: "github.com/acme/dialf".into(), label: "github.com/acme/dialf".into() }),
            atem_id: "nixps-0001".into(),
            allow_tracked: false,
        };
        (td, ctx)
    }

    fn project_skill(name: &str) -> Skill {
        let mut files = std::collections::BTreeMap::new();
        files.insert("SKILL.md".to_string(), b"# s".to_vec());
        Skill {
            scope: Scope::Project, project: "github.com/acme/dialf".into(), name: name.into(), version: 4,
            content_hash: skill_hash(&files), files,
            source_agent: "cli".into(), source_machine: "m".into(), created_at: 1, deleted: false, seq: 0,
        }
    }

    #[test]
    fn skill_add_from_managed_project_dir_keeps_project_scope() {
        let (_td, ctx) = skill_ctx();
        let dir = ctx.repo.as_ref().unwrap().root.join(".claude/skills/dialf-run");
        skills_fs::write_skill_dir(&dir, &project_skill("dialf-run")).unwrap();
        std::fs::write(dir.join("SKILL.md"), "# edited").unwrap();
        let t = resolve_skill_add_target(&dir, None, None, &ctx).unwrap();
        assert_eq!(t, SkillAddTarget {
            scope: Scope::Project, project: "github.com/acme/dialf".into(), name: "dialf-run".into(), write_marker: true,
        });
        // Explicitly pushing it somewhere else leaves this dir's marker alone.
        let g = resolve_skill_add_target(&dir, Some(Scope::Global), None, &ctx).unwrap();
        assert_eq!((g.scope, g.project.as_str(), g.write_marker), (Scope::Global, "", false));
        let renamed = resolve_skill_add_target(&dir, None, Some("other".into()), &ctx).unwrap();
        assert!(!renamed.write_marker);
    }

    #[test]
    fn skill_add_adopts_dir_at_own_target_location() {
        let (td, ctx) = skill_ctx();
        let own = ctx.home.join(".claude/skills/review");
        std::fs::create_dir_all(&own).unwrap();
        std::fs::write(own.join("SKILL.md"), "# mine").unwrap();
        let t = resolve_skill_add_target(&own, None, None, &ctx).unwrap();
        assert_eq!((t.scope, t.name.as_str(), t.write_marker), (Scope::Global, "review", true));
        // Same dir pushed as a project skill isn't at that scope's location.
        assert!(!resolve_skill_add_target(&own, Some(Scope::Project), None, &ctx).unwrap().write_marker);
        // A skill dir anywhere else stays unmanaged.
        let elsewhere = td.path().join("src/review");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("SKILL.md"), "# mine").unwrap();
        assert!(!resolve_skill_add_target(&elsewhere, None, None, &ctx).unwrap().write_marker);
        assert!(resolve_skill_add_target(&own, Some(Scope::Machine), None, &ctx).is_err());
    }

    #[test]
    fn memory_add_agent_is_cli_or_codex() {
        use clap::Parser;
        let parse = |agent: &str| crate::cli::Cli::try_parse_from(["atem", "memory", "add", "x", "--agent", agent]);
        assert!(parse("cli").is_ok());
        assert!(parse("codex").is_ok());
        assert!(parse("claude").is_err());
        assert!(parse("anything").is_err());
    }

    #[test]
    fn sync_status_line_distinguishes_pairing_problems_from_offline() {
        let offline = SyncOutcome { offline: true, ..Default::default() };
        assert_eq!(sync_status_line(&offline, Some(&PairingProblem::NotConfigured), false), NOT_CONFIGURED_MSG);
        assert_eq!(sync_status_line(&offline, Some(&PairingProblem::NotPaired), false), NOT_PAIRED_MSG);
        // A paired profile (temp dir with a pairing) is told to unpair first.
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::paths::ProfilePaths::in_dir(dir.path());
        crate::pairing::tests::paired_record("a-1").save(&paths.pairing).unwrap();
        let paired = crate::status::profile_paired(&crate::profile::Sources::in_dir(dir.path()));
        assert_eq!(sync_status_line(&offline, Some(&PairingProblem::NotPaired), paired), not_paired_msg(true));
        assert_eq!(history_unpaired(paired).to_string(), crate::status::SESSION_GONE);
        assert!(NOT_CONFIGURED_MSG.contains("atem pair") && NOT_CONFIGURED_MSG.contains("stay queued"));
        assert!(NOT_PAIRED_MSG.contains("atem pair") && NOT_PAIRED_MSG.contains("stay queued"));
        assert_eq!(
            not_paired_msg(true),
            "The saved Astation session expired or was refused. Run `atem unpair`, then `atem pair`. Changes stay queued."
        );
        assert_eq!(not_paired_history_msg(false), NOT_PAIRED_HISTORY_MSG);
        assert_eq!(not_paired_history_msg(true), crate::status::SESSION_GONE);
        assert!(sync_status_line(&offline, None, false).starts_with("Relay unreachable"));
        let done = SyncOutcome { pushed: 2, pulled: 3, ..Default::default() };
        assert_eq!(sync_status_line(&done, None, false), "Pushed 2 change(s), pulled 3 update(s).");
        let rebased = SyncOutcome { pushed: 0, pulled: 1, rebased: 1, ..Default::default() };
        assert_eq!(
            sync_status_line(&rebased, None, false),
            "Pushed 0 change(s), pulled 1 update(s); 1 skill edit(s) re-based, to be pushed at the next sync (see notes)."
        );
        let partial = SyncOutcome { pushed: 1, relay_error: true, ..Default::default() };
        assert!(sync_status_line(&partial, None, false).starts_with("Sync incomplete — pushed 1 change(s)"));
    }

    #[test]
    fn pairing_gate_message_is_byte_identical_to_before() {
        // Locks the exact text memory commands have always shown; the shared
        // gate now lives in `crate::auth`, but this text must not drift.
        assert_eq!(
            crate::auth::pairing_gate_message("Atem Memory"),
            "Atem Memory works only on machines paired with your Astation. Run `atem pair` (Astation approves this machine), then retry."
        );
    }

    #[test]
    fn truncate_keeps_short_text() {
        assert_eq!(truncate("abc", 10), "abc");
        assert_eq!(truncate(&"x".repeat(20), 10), format!("{}…", "x".repeat(9)));
    }

    fn info(version: i64, machine: &str, agent: &str, files: i64, deleted: bool, purged: bool, at: i64) -> crate::memory::api::SkillVersionInfo {
        crate::memory::api::SkillVersionInfo {
            version, created_at: at, source_agent: agent.into(), source_machine: machine.into(), file_count: files, deleted, purged,
        }
    }

    #[test]
    fn skill_history_lines() {
        let lines = render_skill_history(&[
            info(5, "mac-mini", "claude", 4, false, false, 1_791_036_600),
            info(4, "genie", "codex", 1, false, false, 1_791_036_540),
            info(2, "mac-mini", "cli", 0, true, false, 1_790_000_000),
            info(1, "genie", "claude", 0, true, true, 1_789_000_000),
        ]);
        assert!(lines[0].starts_with("v5   latest   2026-10-03 14:10") && lines[0].contains("mac-mini") && lines[0].ends_with("4 files"), "{}", lines[0]);
        assert!(!lines[1].contains("latest") && lines[1].contains("2026-10-03 14:09") && lines[1].ends_with("1 file"), "{}", lines[1]);
        assert!(lines[2].contains("deleted") && !lines[2].contains("file"), "{}", lines[2]);
        assert!(lines[3].contains("purged") && !lines[3].contains("deleted"), "{}", lines[3]);
    }

    /// The purge question names the version's author machine and time when
    /// the relay's history has them.
    #[test]
    fn the_version_purge_question_names_who_pushed_it_and_when() {
        let history = [info(5, "mac-mini", "claude", 4, false, false, 1_791_036_600), info(4, "", "codex", 1, false, false, 1_791_036_540)];
        assert_eq!(purged_version_label(5, Some(&history)), "version 5 (pushed by mac-mini, 2026-10-03 14:10 UTC)");
        assert_eq!(purged_version_label(4, Some(&history)), "version 4 (pushed 2026-10-03 14:09 UTC)");
        assert_eq!(purged_version_label(3, Some(&history)), "version 3 (not in the relay's history of this skill)");
        assert_eq!(purged_version_label(3, None), "version 3");
        // Already purged, or a delete marker: no author or files to show.
        let gone = [info(2, "mac-mini", "cli", 0, true, false, 1_790_000_000), info(1, "genie", "claude", 0, true, true, 1_789_000_000)];
        assert_eq!(purged_version_label(2, Some(&gone)), "version 2 (a delete marker, no files)");
        assert_eq!(purged_version_label(1, Some(&gone)), "version 1 (already purged)");
    }

    fn global_skill(name: &str, version: i64) -> Skill {
        let mut files = std::collections::BTreeMap::new();
        files.insert("SKILL.md".to_string(), b"# s".to_vec());
        Skill {
            scope: Scope::Global, project: String::new(), name: name.into(), version,
            content_hash: skill_hash(&files), files,
            source_agent: "cli".into(), source_machine: "m".into(), created_at: 1, deleted: false, seq: 1,
        }
    }

    fn purges(s: &Store) -> Vec<PendingOp> {
        s.pending().unwrap().into_iter().map(|(_, op)| op).filter(|op| matches!(op, PendingOp::PurgeSkill { .. })).collect()
    }

    /// The handler's checks: a version purge is refused before the question
    /// while the skill has a queued push (nothing asked, nothing fetched),
    /// and again after it when an edit was queued while it waited (nothing
    /// queued, the local copy untouched); `--all-versions` goes either way;
    /// a version purge with nothing unsynced goes, with the question naming
    /// the version, and tombstones the local copy when it is that version.
    #[tokio::test]
    async fn the_purge_command_checks_before_and_after_its_question() {
        let no_history = || async { panic!("the history was read for a refused purge") };
        let never = |_: &str| -> Result<bool> { panic!("asked for a refused purge") };
        // A queued push: refused before anything.
        let s = Store::open_in_memory().unwrap();
        let mine = global_skill("deploy", 2);
        s.put_skill(&mine).unwrap();
        s.enqueue(&PendingOp::PushSkill { skill: mine.clone(), base_version: 1 }).unwrap();
        let err = purge_skill(&s, Scope::Global, "", "deploy", Some(vec![1]), no_history, never).await.unwrap_err();
        assert!(err.to_string().contains("Run `atem sync`, then check `atem skill history deploy`"), "{err}");
        assert!(purges(&s).is_empty());
        // --all-versions goes.
        let asked = std::cell::RefCell::new(String::new());
        let yes = |question: &str| -> Result<bool> {
            *asked.borrow_mut() = question.to_string();
            Ok(true)
        };
        assert!(purge_skill(&s, Scope::Global, "", "deploy", None, no_history, yes).await.unwrap());
        assert!(asked.borrow().starts_with("Erase every version of skill 'deploy' (global)"), "{}", asked.borrow());
        assert_eq!(purges(&s).len(), 1);

        // Nothing unsynced, but another process queues an edit while the
        // question waits: refused after it, nothing queued or changed.
        let s = Store::open_in_memory().unwrap();
        s.put_skill(&global_skill("deploy", 2)).unwrap();
        let history = || async { Some(vec![crate::memory::api::SkillVersionInfo {
            version: 2, created_at: 1_791_036_600, source_agent: "cli".into(), source_machine: "genie".into(), file_count: 1, deleted: false, purged: false,
        }]) };
        let edit_meanwhile = |question: &str| -> Result<bool> {
            assert!(question.starts_with("Erase version 2 (pushed by genie, 2026-10-03 14:10 UTC) of skill 'deploy'"), "{question}");
            let edit = global_skill("deploy", 3);
            s.enqueue(&PendingOp::PushSkill { skill: edit, base_version: 2 }).unwrap();
            Ok(true)
        };
        let err = purge_skill(&s, Scope::Global, "", "deploy", Some(vec![2]), history, edit_meanwhile).await.unwrap_err();
        assert!(err.to_string().contains("hasn't synced yet"), "{err}");
        assert!(purges(&s).is_empty());
        assert!(!s.get_skill(Scope::Global, "", "deploy").unwrap().unwrap().deleted);

        // Nothing unsynced: the version purge is queued, the local copy
        // (that version) tombstoned; declining changes nothing.
        let s = Store::open_in_memory().unwrap();
        s.put_skill(&global_skill("deploy", 2)).unwrap();
        assert!(!purge_skill(&s, Scope::Global, "", "deploy", Some(vec![2]), || async { None }, |_: &str| Ok(false)).await.unwrap());
        assert!(purges(&s).is_empty());
        assert!(purge_skill(&s, Scope::Global, "", "deploy", Some(vec![2]), || async { None }, |_: &str| Ok(true)).await.unwrap());
        assert_eq!(purges(&s), vec![PendingOp::PurgeSkill { scope: Scope::Global, project: String::new(), name: "deploy".into(), versions: Some(vec![2]) }]);
        assert!(s.get_skill(Scope::Global, "", "deploy").unwrap().unwrap().deleted);
    }

    #[test]
    fn skill_history_commands_parse() {
        use clap::Parser;
        let ok = |args: &[&str]| crate::cli::Cli::try_parse_from(args).is_ok();
        assert!(ok(&["atem", "skill", "history", "demo"]));
        assert!(ok(&["atem", "skill", "history", "demo", "--scope", "project"]));
        assert!(ok(&["atem", "skill", "restore", "demo", "--version", "4"]));
        assert!(!ok(&["atem", "skill", "restore", "demo"]));
    }

    #[test]
    fn history_skill_name_is_checked_locally() {
        assert!(check_history_name("deploy-check").is_ok());
        for bad in ["", "..", "a/b", "deploy check"] {
            let e = check_history_name(bad).unwrap_err().to_string();
            assert!(e.starts_with("Invalid skill name") && e.contains("letters, digits"), "{bad:?}: {e}");
        }
    }

    #[test]
    fn restore_report_keeps_only_that_skills_lines() {
        use crate::memory::adapters::{Mark, ReportLine};
        let td = tempfile::tempdir().unwrap();
        let ctx = Ctx { home: td.path().to_path_buf(), repo: None, atem_id: "m1".into(), allow_tracked: false };
        let l = |target: &str, detail: &str| ReportLine { mark: Mark::Clash, target: target.into(), detail: detail.into() };
        let report = vec![
            l("~/.claude/CLAUDE.md", "3 memories"),
            l("~/.claude/skills/demo", "skipped: edited locally"),
            l("~/.agents/skills/demo", "skipped: unmanaged skill with same name"),
            l("~/.claude/skills/demo2", "v1"),
        ];
        let got = skill_report_lines(&report, &ctx, Scope::Global, "demo");
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[0].contains("edited locally") && got[1].contains("unmanaged skill"));
        assert!(skill_report_lines(&report, &ctx, Scope::Project, "demo").is_empty());
    }
}
