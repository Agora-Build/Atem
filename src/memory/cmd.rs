//! CLI handlers for `atem sync`, `atem memory …`, `atem skill …`.
use anyhow::{anyhow, bail, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use crate::auth::PairingProblem;
use crate::cli::{MemoryCommands, ScopeArgs, SkillCommands};
use atem_client::credentials::tools::EntryKind;
use crate::memory::adapters::{skill_targets, tool_lines, valid_skill_name, Agent, Ctx, ReportLine};
use crate::memory::api::KnowledgeClient;
use crate::memory::block::{contains_reserved, one_line};
use crate::memory::harvest::claude_memory_dir;
use crate::memory::model::{ago, content_hash, display_id, format_date, format_datetime, new_memory_id, now_secs, parse_confidence, parse_date, skill_hash, HeldSkill, Memory, Scope, Skill};
use crate::memory::place::{agent_tools, Here};
use crate::memory::repo::detect_repo;
use crate::memory::secrets::{find_secrets, SecretFinding};
use crate::memory::skills_fs::{self, DirState};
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
    crate::paths::ProfilePaths::default_paths().knowledge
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
        PairingProblem::NotVerified(why) => anyhow!(why),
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
    // The one gate for relay data: an unverified device syncs nothing.
    let host = crate::memory::crypto::require_verified(
        &crate::paths::CredPaths::default_paths(),
        &paired.astation_id,
    )
    .map_err(|why| PairingProblem::NotVerified(format!("{why:#}")))?;
    Ok(KnowledgeClient::new(
        paired.relay_base,
        host,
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
        Some(PairingProblem::NotVerified(why)) => why.clone(),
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
        for why in &h.not_saved {
            println!("  {why}");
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
    if let Err(PairingProblem::NotVerified(why)) = &c {
        eprintln!("note: {why}");
    }
    match sync::run_sync(store, c.as_ref().ok(), ctx, &SyncOptions { harvest: None }).await {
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
fn skill_report_lines(report: &[ReportLine], ctx: &Ctx, skills: &[Skill], scope: &Scope, name: &str) -> Vec<String> {
    let targets = skill_targets(ctx, skills, scope, name);
    report.iter().filter(|l| targets.contains(&l.target)).map(|l| l.render()).collect()
}

/// What `atem skill add <dir>` publishes, and whether `dir` should carry
/// the resulting marker afterwards.
#[derive(Debug, PartialEq)]
struct SkillAddTarget {
    scope: Scope,
    name: String,
    /// True when `dir` is the managed copy of exactly this skill (accept the
    /// edit), or an unmanaged dir sitting where atem would write this skill
    /// for some agent (adopt it). Otherwise the dir's marker is left alone.
    write_marker: bool,
}

/// The scope a skill directory's marker names: a managed directory already
/// knows which skill it holds.
fn marked_scope(dir: &Path) -> Option<Scope> {
    match skills_fs::dir_state(dir) {
        DirState::Managed(marker) => Some(marker.scope),
        _ => None,
    }
}

fn resolve_skill_add_target(dir: &Path, scope: Scope, name: Option<String>, ctx: &Ctx) -> Result<SkillAddTarget> {
    let state = skills_fs::dir_state(dir);
    let marked = match &state {
        // Its directory may be named after its scope too (`adapters::installs`).
        DirState::Managed(m) if m.scope == scope => Some(m.name.clone()),
        _ => None,
    };
    let name = name
        .or(marked)
        .or_else(|| dir.canonicalize().ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string())))
        .ok_or_else(|| anyhow!("Could not determine the skill name; pass --name"))?;
    if !valid_skill_name(&name) {
        bail!("Invalid skill name {:?}: use letters, digits, '-', '_' or '.'", name);
    }
    let write_marker = match &state {
        DirState::Managed(m) => m.scope == scope && m.name == name,
        DirState::Unmanaged => match dir.canonicalize() {
            Ok(here) => Agent::all().iter().any(|a| {
                a.skills_root(ctx, &scope)
                    .and_then(|root| root.join(&name).canonicalize().ok())
                    .is_some_and(|target| target == here)
            }),
            Err(_) => false,
        },
        DirState::Missing => false,
    };
    Ok(SkillAddTarget { scope, name, write_marker })
}

fn status(m: &Memory) -> &'static str {
    match (m.invalid_at, &m.superseded_by) {
        (None, _) => "valid",
        (Some(_), Some(_)) => "replaced",
        (Some(_), None) => "invalidated",
    }
}

/// `--full`: every field of one memory, the content whole (line breaks kept).
fn full_record(m: &Memory, ctx: &Ctx) -> Vec<String> {
    let mut out = vec![
        m.id.clone(),
        format!("  status:       {}", status(m)),
        format!("  scope:        {}", ctx.label(&m.scope)),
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

/// What `memory list` shows first: the rules agents on this host read, which
/// the owner sets in Astation.
fn rule_lines(ctx: &Ctx) -> Result<Vec<String>> {
    let rules = tool_lines(&agent_tools(ctx)?, EntryKind::Rule, "");
    if rules.is_empty() {
        return Ok(Vec::new());
    }
    let rules = rules.into_iter().map(|rule| format!("- {rule}"));
    Ok(["Rules from Astation (set there, in Agent Tools):".into()].into_iter().chain(rules).chain([String::new()]).collect())
}

fn print_memories(ms: &[Memory], ctx: &Ctx, full: bool) {
    if ms.is_empty() {
        println!("(no memories)");
    }
    for (i, m) in ms.iter().enumerate() {
        if full {
            if i > 0 {
                println!();
            }
            for l in full_record(m, ctx) {
                println!("{}", l);
            }
            continue;
        }
        let note = m.invalid_at.map(|t| format!("  (outdated since {})", format_date(t))).unwrap_or_default();
        println!("{:<13}  {:<24} {:<6} {}{}", display_id(&m.id), ctx.label(&m.scope), m.confidence, truncate(&one_line(&m.content), 90), note);
    }
}

/// What `memory list` shows: the scopes that apply where it runs, the one
/// `told` names, or every one (`all`).
async fn view(here: &Here, told: &ScopeArgs, all: bool) -> Result<impl Fn(&Memory) -> bool> {
    let shown = match (all, told.is_none()) {
        (true, _) => None,
        (false, true) => Some(here.ctx.applied.clone()),
        (false, false) => Some(vec![here.scope(told).await?]),
    };
    Ok(move |m: &Memory| shown.as_ref().is_none_or(|shown| shown.contains(&m.scope)))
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
fn render_history(chains: &[Vec<Memory>], ctx: &Ctx, full: bool) -> Vec<String> {
    if chains.is_empty() {
        return vec!["(no memories)".into()];
    }
    let mut out = Vec::new();
    for (i, chain) in chains.iter().enumerate() {
        for (j, m) in chain.iter().enumerate() {
            let lead = if j == 0 { format!("{:>3}. ", i + 1) } else { "     ".to_string() };
            if full {
                // The chain number, then each link's record indented under it.
                let rec = full_record(m, ctx);
                out.push(format!("{}{}", lead, rec[0]));
                out.extend(rec[1..].iter().map(|l| format!("     {}", l)));
                continue;
            }
            out.push(format!("{}{:<13}  {:<24} {:<25} {}", lead, display_id(&m.id), ctx.label(&m.scope), validity_span(m), truncate(&one_line(&m.content), 80)));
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

/// Credentials sitting in files atem reads or writes. Reported, never uploaded.
fn credential_findings(ctx: &Ctx) -> Vec<String> {
    let mut files = Vec::new();
    for agent in Agent::all() {
        if !agent.discover(ctx) {
            continue;
        }
        files.push(agent.global_memory_file(ctx));
        if let Some(r) = &ctx.repo {
            files.push(agent.checkout_memory_file(&r.root));
        }
        for root in agent.skills_roots(ctx) {
            files_under(&root, 4, &mut files);
        }
    }
    if let Some(r) = &ctx.repo {
        files_under(&claude_memory_dir(&ctx.home, &r.root), 0, &mut files);
    }
    let mut out = Vec::new();
    for f in files {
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
    out
}

pub async fn handle_sync(no_harvest: bool, allow_tracked: bool) -> Result<()> {
    crate::auth::require_pairing("Atem Memory")?;
    let here = Here::current(allow_tracked)?;
    let ctx = &here.ctx;
    let store = Store::open(&store_path())?;
    let c = client().await;
    if let Err(PairingProblem::NotVerified(why)) = &c {
        print_apply(&store, ctx);
        print_credential_findings(ctx);
        bail!(why.clone());
    }
    let harvest = (!no_harvest && harvest_enabled()).then(|| here.note_scopes());
    let opts = SyncOptions { harvest };
    let out = match sync::run_sync(&store, c.as_ref().ok(), ctx, &opts).await {
        Ok(out) => out,
        Err(error) => {
            print_apply(&store, ctx);
            print_credential_findings(ctx);
            return Err(error);
        }
    };
    print_outcome(&out, c.as_ref().err(), crate::status::current_profile_paired());
    print_credential_findings(ctx);
    Ok(())
}

/// What the runtime does by itself (`runtime/memory_pass.rs`): `atem sync` in
/// each different checkout that `folders` are in, or once outside any when
/// they are in none. One that can't be synced (Git doesn't answer there) is
/// left out; once the Station can't be reached, the others still take in
/// their notes. Why not all of it was synced, if so, quotes no fact.
pub async fn sync_folders(folders: &[PathBuf]) -> Result<()> {
    let client = client().await.map_err(|problem| anyhow!(sync_status_line(&SyncOutcome::default(), Some(&problem), true)))?;
    let paths = crate::paths::ProfilePaths::default_paths();
    let store = Store::open(&paths.knowledge)?;
    let (mut checkouts, mut unfinished) = (BTreeMap::new(), Vec::new());
    for folder in folders {
        match detect_repo(folder) {
            Ok(repo) => checkouts.extend(repo.map(|repo| (repo.root.clone(), repo))),
            Err(error) => unfinished.push(format!("{error:#}")),
        }
    }
    let mut places: Vec<_> = checkouts.into_values().map(Some).collect();
    if places.is_empty() {
        places.push(None);
    }
    let mut client = Some(&client);
    for repo in places {
        let here = Here::of(&paths, repo, false)?;
        let harvest = harvest_enabled().then(|| here.note_scopes());
        match sync::run_sync(&store, client, &here.ctx, &SyncOptions { harvest }).await {
            Ok(out) => {
                unfinished.extend(out.unfinished());
                client = client.filter(|_| !out.offline);
            }
            Err(error) => unfinished.push(format!("{error:#}")),
        }
    }
    unfinished.dedup();
    if unfinished.is_empty() { Ok(()) } else { Err(anyhow!(unfinished.join("; "))) }
}

/// `atem sync`'s last lines: the credentials in the agents' files, if any.
fn print_credential_findings(ctx: &Ctx) {
    let findings = credential_findings(ctx);
    if !findings.is_empty() {
        println!("Credentials found in the agents' files (never uploaded; keep them in Astation instead):");
        for f in findings {
            println!("  {}", f);
        }
    }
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
        MemoryCommands::Add { content, scope, confidence, agent, force, valid_at } => {
            let here = Here::current(false)?;
            let ctx = &here.ctx;
            let valid_at = valid_at.as_deref().map(parse_date).transpose()?;
            if contains_reserved(&content) {
                bail!("The text contains the reserved token `atem:memory:`.");
            }
            let findings = find_secrets(&content);
            let plan = add_plan(findings.is_empty(), force);
            if plan == AddPlan::Refuse {
                bail!(findings_message(&findings));
            }
            let scope = here.scope(&scope).await?;
            let confidence = parse_confidence(&confidence)?;
            let store = Store::open(&store_path())?;
            let hash = content_hash(&content);
            if let Some(existing) = store.find_live_by_hash(&scope, &hash)? {
                println!("Already stored as {}", existing.id);
                return Ok(());
            }
            let m = Memory {
                id: new_memory_id(), scope, content, content_hash: hash, confidence,
                source_agent: agent, source_machine: ctx.atem_id.clone(), created_at: now_secs(), valid_at, seq: 0, ..Default::default()
            };
            store.upsert_memory(&m)?;
            println!("Added {} ({})", m.id, ctx.label(&m.scope));
            if plan == AddPlan::LocalOnly {
                println!("{}", LOCAL_ONLY_MSG);
                return Ok(());
            }
            store.enqueue(&PendingOp::AddMemory { memory: m.clone() })?;
            best_effort_sync(&store, ctx).await;
        }
        MemoryCommands::List { scope, all, history, full } => {
            let here = Here::current(false)?;
            let ctx = &here.ctx;
            let in_view = view(&here, &scope, all).await?;
            let store = Store::open(&store_path())?;
            match history {
                None => {
                    for line in rule_lines(ctx)? {
                        println!("{line}");
                    }
                    let shown: Vec<Memory> = store.live_memories()?.into_iter().filter(&in_view).collect();
                    print_memories(&shown, ctx, full);
                }
                Some(None) => {
                    let shown: Vec<Memory> = store.history_memories()?.into_iter().filter(&in_view).collect();
                    for l in render_history(&history_chains(&shown), ctx, full) {
                        println!("{}", l);
                    }
                }
                Some(Some(id)) => {
                    let id = store.resolve_memory_id(&id)?;
                    let chains: Vec<Vec<Memory>> = history_chains(&store.history_memories()?)
                        .into_iter().filter(|c| c.iter().any(|m| m.id == id)).collect();
                    for l in render_history(&chains, ctx, full) {
                        println!("{}", l);
                    }
                }
            }
        }
        MemoryCommands::Search { text, scope, history, limit, full } => {
            let here = Here::current(false)?;
            let scope = if scope.is_none() { None } else { Some(here.scope(&scope).await?) };
            let store = Store::open(&store_path())?;
            let hits = store.search_memories(&SearchQuery { text, scope, history, limit })?;
            print_memories(&hits, &here.ctx, full);
        }
        MemoryCommands::Rm { id, purge: true, yes } => {
            let ctx = Here::current(false)?.ctx;
            let store = Store::open(&store_path())?;
            // The id and scope only: a purged memory may hold a credential.
            let (full_id, scope) = match store.get_memory(id.trim())? {
                Some(m) => (m.id, m.scope.name().to_string()),
                None => {
                    let full = store.resolve_memory_id(&id)?;
                    let scope = store.get_memory(&full)?.map(|m| m.scope.name().to_string()).unwrap_or_default();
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
            let ctx = Here::current(false)?.ctx;
            let store = Store::open(&store_path())?;
            let id = remove_memory(&store, &id)?;
            println!("Removed {}", id);
            best_effort_sync(&store, &ctx).await;
        }
        MemoryCommands::Replace { id, content, valid_at } => {
            let ctx = Here::current(false)?.ctx;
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
            let ctx = Here::current(false)?.ctx;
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
    let here = Here::current(false)?;
    let ctx = &here.ctx;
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
            let scope = match marked_scope(&dir).filter(|_| scope.is_none()) {
                Some(marked) => marked,
                None => here.scope(&scope).await?,
            };
            let SkillAddTarget { scope, name, write_marker } = resolve_skill_add_target(&dir, scope, name, ctx)?;
            let base_version = store.get_skill(&scope, &name)?.map(|s| s.version).unwrap_or(0);
            let skill = Skill {
                scope, name, version: base_version + 1, content_hash: skill_hash(&files), files,
                source_agent: "cli".into(), source_machine: ctx.atem_id.clone(), created_at: now_secs(), deleted: false, seq: 0,
            };
            store.put_skill(&skill)?;
            store.enqueue(&PendingOp::PushSkill { skill: skill.clone(), base_version })?;
            // An edit made in this skill's own managed dir (accept it there), or
            // a hand-made dir at this skill's location (adopt it).
            if write_marker {
                skills_fs::adopt(&dir, &skill)?;
            }
            println!("Added skill {} v{} ({})", skill.name, skill.version, ctx.label(&skill.scope));
            best_effort_sync(&store, ctx).await;
        }
        SkillCommands::List => {
            let skills = store.live_skills()?;
            if skills.is_empty() {
                println!("(no skills)");
            }
            for s in skills {
                println!("{:<28} v{:<4} {:<24} {} file(s)", s.name, s.version, ctx.label(&s.scope), s.files.len());
            }
        }
        SkillCommands::Rm { name, scope, purge: true, version, all_versions, yes } => {
            let scope = here.scope(&scope).await?;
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
                    Ok(c) => c.skill_versions(&scope, &name).await.ok(),
                    Err(_) => None,
                }
            };
            let confirm = |question: &str| crate::cli::confirm_destructive(question, yes);
            if !purge_skill(&store, ctx, &scope, &name, versions, history, confirm).await? {
                println!("Cancelled; nothing was purged.");
                return Ok(());
            }
            println!("Purged skill {}. Other machines remove it at their next sync (locally edited copies are reported, not deleted).", name);
            println!("{}", ROTATE_WARNING);
            best_effort_sync(&store, ctx).await;
        }
        SkillCommands::Rm { name, scope, purge: false, .. } => {
            let scope = here.scope(&scope).await?;
            let cur = store.get_skill(&scope, &name)?.filter(|s| !s.deleted)
                .ok_or_else(|| anyhow!("No skill {} ({})", name, ctx.label(&scope)))?;
            let mut t = cur.clone();
            t.deleted = true;
            t.version += 1;
            t.files.clear();
            t.content_hash.clear();
            store.put_skill(&t)?;
            store.enqueue(&PendingOp::DeleteSkill { scope, name: name.clone() })?;
            println!("Removed skill {}", name);
            best_effort_sync(&store, ctx).await;
        }
        SkillCommands::History { name, scope } => {
            check_history_name(&name)?;
            let scope = here.scope(&scope).await?;
            let c = client().await.map_err(history_client_error)?;
            let versions = c.skill_versions(&scope, &name).await
                .map_err(|e| sync::skill_history_error(e, ctx, &scope, &name, None))?;
            if versions.is_empty() {
                println!("No history for skill {} ({}).", name, ctx.label(&scope));
            }
            for l in render_skill_history(&versions) {
                println!("{}", l);
            }
        }
        SkillCommands::Restore { name, version, scope } => {
            check_history_name(&name)?;
            let scope = here.scope(&scope).await?;
            let c = client().await.map_err(history_client_error)?;
            let restored = sync::restore_skill(&store, &c, ctx, &scope, &name, version).await?;
            println!("Restored {} v{} as v{}.", name, version, restored.version);
            let report = best_effort_sync_report(&store, ctx).await;
            for l in skill_report_lines(&report, ctx, &store.live_skills()?, &scope, &name) {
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
    ctx: &Ctx,
    scope: &Scope,
    name: &str,
    versions: Option<Vec<i64>>,
    history: H,
    confirm: impl FnOnce(&str) -> Result<bool>,
) -> Result<bool>
where
    H: FnOnce() -> HF,
    HF: std::future::Future<Output = Option<Vec<crate::memory::api::SkillVersionInfo>>>,
{
    sync::check_purge(store, ctx, scope, name, versions.as_deref())?;
    let which = match &versions {
        None => "every version".to_string(),
        Some(v) => purged_version_label(v[0], history().await.as_deref()),
    };
    if !confirm(&format!("Erase {which} of skill '{name}' ({}) from the relay and every machine? This can't be undone.", ctx.label(scope)))? {
        return Ok(false);
    }
    store.in_transaction(|| {
        sync::check_purge(store, ctx, scope, name, versions.as_deref())?;
        if let Some(cur) = store.get_skill(scope, name)? {
            let hits_latest = versions.as_ref().map(|v| v.contains(&cur.version)).unwrap_or(true);
            if hits_latest {
                let mut t = cur.clone();
                t.deleted = true;
                t.files.clear();
                t.content_hash.clear();
                store.put_skill(&t)?;
            }
        }
        store.enqueue(&PendingOp::PurgeSkill { scope: scope.clone(), name: name.to_string(), versions: versions.clone() })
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
/// waits to sync, and what in it needs the owner's attention (only when there
/// is any). Reads that one file and starts no process: a store that doesn't
/// read says why, and is never made or migrated here.
pub fn status_lines(db: &Path) -> Vec<String> {
    match Store::open_read_only(db) {
        Ok(Some(store)) => store_status(&store, now_secs()).unwrap_or_else(|e| vec![format!("unknown ({e:#})")]),
        Ok(None) => vec!["nothing stored yet; never synced".into()],
        Err(e) => vec![format!("unknown ({e:#})")],
    }
}

fn store_status(store: &Store, now: i64) -> Result<Vec<String>> {
    let live = store.live_memories()?;
    let outdated = store.history_memories()?.len() - live.len();
    let skills = store.live_skills()?;
    let last = store.get_state(LAST_SYNC_AT)?;
    let last = if last == 0 { "never synced".to_string() } else { format!("last sync {}", ago(now - last)) };
    let mut out = vec![format!(
        "{} valid, {} outdated (kept as history); {} skill(s); {} change(s) waiting to sync; {}",
        live.len(), outdated, skills.len(), store.pending_count()?, last
    )];
    let unknown = (
        live.iter().filter(|m| m.scope.is_unnamed()).count(),
        skills.iter().filter(|s| s.scope.is_unnamed()).count(),
    );
    if unknown != (0, 0) {
        out.push(format!(
            "not known: {} memories, {} skills of repos this host doesn't know yet (kept, not applied; `atem sync` in a repo's checkout applies its own)",
            unknown.0, unknown.1
        ));
    }
    out.extend(held_skills_line(&store.held_skills()?));
    let local_only = store.local_only_count()?;
    if local_only > 0 {
        out.push(format!("local only: {local_only} memories never synced (refused by the relay, or added with --force); kept on this host"));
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
        "unreadable: {} skill version(s) that don't open on this host ({}); held, never installed, until a later version replaces them",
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
            scope: Scope::Global, name: name.into(), version, seq: 9,
            reason: "encrypted field authentication failed".into(),
        };
        assert_eq!(
            held_skills_line(&[held("deploy", 2), held("lint", 5)]).unwrap(),
            "unreadable: 2 skill version(s) that don't open on this host (deploy v2, lint v5); held, never installed, until a later version replaces them"
        );
    }

    #[test]
    fn status_lines_read_the_store_and_write_nothing() {
        let td = tempfile::tempdir().unwrap();
        let db = td.path().join("knowledge.db");
        // No store: nothing is made.
        assert_eq!(status_lines(&db), vec!["nothing stored yet; never synced"]);
        assert!(!db.exists());

        let store = Store::open(&db).unwrap();
        store.upsert_memory(&hist("mem_a", "A", 1, None, None)).unwrap();
        store.upsert_memory(&hist("mem_b", "B", 1, Some(2), None)).unwrap();
        store.put_skill(&global_skill("deploy", 2)).unwrap();
        store.enqueue(&PendingOp::DeleteMemory { id: "mem_x".into() }).unwrap();
        drop(store);
        let before = crate::status::tests::snapshot(td.path());
        let lines = status_lines(&db);
        assert_eq!(crate::status::tests::snapshot(td.path()), before);
        assert_eq!(lines[0], "1 valid, 1 outdated (kept as history); 1 skill(s); 1 change(s) waiting to sync; never synced");
        assert!(lines[1].starts_with("local only: "), "{lines:?}");
        assert_eq!(lines.len(), 2, "{lines:?}");

        for (secs, age) in [(185, "last sync 3 min ago"), (90_000, "last sync 1 day ago")] {
            let store = Store::open(&db).unwrap();
            store.set_state(LAST_SYNC_AT, now_secs() - secs).unwrap();
            assert!(status_lines(&db)[0].ends_with(age), "{age}");
        }

        // One that isn't a store is left as it is.
        std::fs::write(&db, "not a database, just some text that is long enough").unwrap();
        assert!(status_lines(&db)[0].starts_with("unknown ("));
        assert!(std::fs::read_to_string(&db).unwrap().starts_with("not a database"));
    }

    /// What a sync that can't run does instead (`tests/memory_binary.rs`
    /// runs such syncs).
    #[test]
    fn print_apply_writes_the_managed_blocks() {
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
        let (_td, ctx) = skill_ctx();
        let ms = vec![
            hist("mem_c", "port 9100", 30, None, None),
            hist("mem_x", "unrelated", 5, None, None),
            hist("mem_a", "port 8765", 10, Some(20), Some("mem_b")),
            hist("mem_b", "port 9000", 20, Some(30), Some("mem_c")),
        ];
        let chains: Vec<Vec<String>> = history_chains(&ms).into_iter().map(|c| c.into_iter().map(|m| m.id).collect()).collect();
        assert_eq!(chains, vec![vec!["mem_x".to_string()], vec!["mem_a".into(), "mem_b".into(), "mem_c".into()]]);
        let lines = render_history(&history_chains(&ms), &ctx, false);
        assert!(lines[0].starts_with("  1. x "), "{}", lines[0]);
        assert!(lines[1].starts_with("  2. a ") && lines[1].contains("1970-01-01 → 1970-01-01"), "{}", lines[1]);
        assert!(lines[2].starts_with("     b "), "{}", lines[2]);
        assert!(lines[3].starts_with("     c ") && lines[3].contains("→ now"), "{}", lines[3]);
        let full = render_history(&history_chains(&ms), &ctx, true);
        assert!(full.iter().any(|l| l == "  2. mem_a"), "{:?}", full);
        assert!(full.iter().any(|l| l.contains("status:       replaced")), "{:?}", full);
        assert!(full.iter().any(|l| l.contains("replaced_by:  mem_b")), "{:?}", full);
        assert_eq!(render_history(&[], &ctx, false), vec!["(no memories)".to_string()]);
    }

    #[test]
    fn full_record_shows_every_timestamp_and_the_whole_content() {
        let (_td, ctx) = skill_ctx();
        let mut m = hist("mem_8245ecf61c944756afcca86b8c16e6fe", "line one\nline two", 86_400, Some(2 * 86_400), Some("mem_next"));
        m.valid_at = Some(3_600 + 86_400);
        let rec = full_record(&m, &ctx);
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
        assert!(ok(&["atem", "memory", "search", "端口", "--repo", "github.com/a/b", "--history", "--limit", "5"]));
        assert!(!ok(&["atem", "memory", "search", "x", "--limit", "many"]));
        assert!(!ok(&["atem", "memory", "search", "x", "--scope", "machine"]));
        assert!(!ok(&["atem", "memory", "search", "x", "--scope", "repo", "--group", "dialf"]));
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

    fn dialf() -> Scope {
        Scope::Repo("github.com/acme/dialf".into())
    }

    fn skill_ctx() -> (tempfile::TempDir, Ctx) {
        let td = tempfile::tempdir().unwrap();
        let base = td.path().canonicalize().unwrap();
        let home = base.join("home");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        let root = base.join("repo");
        std::fs::create_dir_all(&root).unwrap();
        let ctx = Ctx {
            profile: base.join("profile"),
            home,
            repo: Some(crate::memory::repo::RepoInfo { root, key: "github.com/acme/dialf".into(), label: "github.com/acme/dialf".into() }),
            labels: Default::default(),
            atem_id: "nixps-0001".into(),
            allow_tracked: false,
            groups: Default::default(),
            applied: vec![dialf(), Scope::Host("nixps-0001".into()), Scope::Global],
            unread: Vec::new(),
        };
        (td, ctx)
    }

    fn repo_skill(name: &str) -> Skill {
        let mut files = std::collections::BTreeMap::new();
        files.insert("SKILL.md".to_string(), b"# s".to_vec());
        Skill {
            scope: dialf(), name: name.into(), version: 4,
            content_hash: skill_hash(&files), files,
            source_agent: "cli".into(), source_machine: "m".into(), created_at: 1, deleted: false, seq: 0,
        }
    }

    #[test]
    fn skill_add_from_a_managed_dir_keeps_its_scope_and_name() {
        let (_td, ctx) = skill_ctx();
        // Installed under another name (`adapters::installs`).
        let dir = ctx.repo.as_ref().unwrap().root.join(".claude/skills/dialf-run-repo");
        skills_fs::write_skill_dir(&dir, &repo_skill("dialf-run"), None).unwrap();
        std::fs::write(dir.join("SKILL.md"), "# edited").unwrap();
        assert_eq!(marked_scope(&dir), Some(dialf()));
        let t = resolve_skill_add_target(&dir, dialf(), None, &ctx).unwrap();
        assert_eq!(t, SkillAddTarget { scope: dialf(), name: "dialf-run".into(), write_marker: true });
        // Explicitly pushing it somewhere else leaves this dir's marker alone.
        let g = resolve_skill_add_target(&dir, Scope::Global, Some("dialf-run".into()), &ctx).unwrap();
        assert_eq!((g.scope, g.write_marker), (Scope::Global, false));
        let renamed = resolve_skill_add_target(&dir, dialf(), Some("other".into()), &ctx).unwrap();
        assert!(!renamed.write_marker);
    }

    #[test]
    fn skill_add_adopts_dir_at_own_target_location() {
        let (td, ctx) = skill_ctx();
        let own = ctx.home.join(".claude/skills/review");
        std::fs::create_dir_all(&own).unwrap();
        std::fs::write(own.join("SKILL.md"), "# mine").unwrap();
        assert_eq!(marked_scope(&own), None);
        for scope in [Scope::Global, Scope::Host("nixps-0001".into())] {
            let t = resolve_skill_add_target(&own, scope.clone(), None, &ctx).unwrap();
            assert_eq!(t, SkillAddTarget { scope, name: "review".into(), write_marker: true });
        }
        // Same dir pushed as a repo's skill isn't at that scope's location.
        assert!(!resolve_skill_add_target(&own, dialf(), None, &ctx).unwrap().write_marker);
        // A skill dir anywhere else stays unmanaged.
        let elsewhere = td.path().join("src/review");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("SKILL.md"), "# mine").unwrap();
        assert!(!resolve_skill_add_target(&elsewhere, Scope::Global, None, &ctx).unwrap().write_marker);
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
            scope: Scope::Global, name: name.into(), version,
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
        let err = purge_skill(&s, &skill_ctx().1, &Scope::Global, "deploy", Some(vec![1]), no_history, never).await.unwrap_err();
        assert!(err.to_string().contains("Run `atem sync`, then check them before purging one. See `atem skill history deploy --scope global`."), "{err}");
        assert!(purges(&s).is_empty());
        // --all-versions goes.
        let asked = std::cell::RefCell::new(String::new());
        let yes = |question: &str| -> Result<bool> {
            *asked.borrow_mut() = question.to_string();
            Ok(true)
        };
        assert!(purge_skill(&s, &skill_ctx().1, &Scope::Global, "deploy", None, no_history, yes).await.unwrap());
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
        let err = purge_skill(&s, &skill_ctx().1, &Scope::Global, "deploy", Some(vec![2]), history, edit_meanwhile).await.unwrap_err();
        assert!(err.to_string().contains("hasn't synced yet"), "{err}");
        assert!(purges(&s).is_empty());
        assert!(!s.get_skill(&Scope::Global, "deploy").unwrap().unwrap().deleted);

        // Nothing unsynced: the version purge is queued, the local copy
        // (that version) tombstoned; declining changes nothing.
        let s = Store::open_in_memory().unwrap();
        s.put_skill(&global_skill("deploy", 2)).unwrap();
        assert!(!purge_skill(&s, &skill_ctx().1, &Scope::Global, "deploy", Some(vec![2]), || async { None }, |_: &str| Ok(false)).await.unwrap());
        assert!(purges(&s).is_empty());
        assert!(purge_skill(&s, &skill_ctx().1, &Scope::Global, "deploy", Some(vec![2]), || async { None }, |_: &str| Ok(true)).await.unwrap());
        assert_eq!(purges(&s), vec![PendingOp::PurgeSkill { scope: Scope::Global, name: "deploy".into(), versions: Some(vec![2]) }]);
        assert!(s.get_skill(&Scope::Global, "deploy").unwrap().unwrap().deleted);
    }

    #[test]
    fn skill_history_commands_parse() {
        use clap::Parser;
        let ok = |args: &[&str]| crate::cli::Cli::try_parse_from(args).is_ok();
        assert!(ok(&["atem", "skill", "history", "demo"]));
        assert!(ok(&["atem", "skill", "history", "demo", "--scope", "group"]));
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
        let ctx = Ctx {
            profile: td.path().join("profile"), home: td.path().to_path_buf(), repo: None, labels: Default::default(), atem_id: "m1".into(), allow_tracked: false,
            groups: Default::default(), applied: vec![Scope::Host("m1".into()), Scope::Global], unread: Vec::new(),
        };
        let l = |target: &str, detail: &str| ReportLine { mark: Mark::Clash, target: target.into(), detail: detail.into() };
        let report = vec![
            l("~/.claude/CLAUDE.md", "3 memories"),
            l("~/.claude/skills/demo", "skipped: edited locally"),
            l("~/.agents/skills/demo", "skipped: unmanaged skill with same name"),
            l("~/.claude/skills/demo2", "v1"),
        ];
        let skills = [global_skill("demo", 1), global_skill("demo2", 1)];
        let got = skill_report_lines(&report, &ctx, &skills, &Scope::Global, "demo");
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[0].contains("edited locally") && got[1].contains("unmanaged skill"));
        assert!(skill_report_lines(&report, &ctx, &skills, &Scope::Host("m1".into()), "demo").is_empty());
    }
}
