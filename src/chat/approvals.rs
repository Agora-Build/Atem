//! Agent permission prompts answered from Astation (approvals, step 1b):
//! the shared `PermissionRequest` hook script, what an approval card shows
//! (`ApprovalInfo`, redacted here) and the decision a hook prints.
//!
//! The hook (`approval_hook.sh`) finds the session through
//! `ATEM_APPROVAL_DIR`: it writes the request to
//! `<dir>/approvals/req-<id>.json` (its pid in `pid-<id>`) and waits for
//! `dec-<id>.json`, which holds the exact output for the agent (empty: "no
//! decision", the agent asks as usual). Claude gets the variable inside its
//! per-launch hook command; Codex gets it from the worker's environment and
//! runs one stable command from `~/.codex/hooks.json` (`chat::codex`).
//!
//! Codex can't take a persistent decision: its docs reserve
//! `updatedPermissions` ("fail closed today"). Its cards offer an Atem
//! session rule instead (r7.2) for a shell command only: "Always allow this
//! command" for the rest of this agent process (file-change cards offer
//! Allow once and Deny), kept and matched by the worker
//! (`runtime::worker_approvals`) on the exact, unredacted request
//! (`RuleMatch`); the hook itself only ever gets a plain allow.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::session_protocol::host::ApprovalInfo;
use crate::session_protocol::wire::{
    AlwaysRule, ApprovalDecision, MAX_ALWAYS_RULES, MAX_APPROVAL_SUMMARY_BYTES,
    MAX_APPROVAL_TOOL_BYTES, MAX_RULE_TEXT_BYTES,
};
use atem_client::session::questions::{
    MAX_ANSWER_TEXT_BYTES, MAX_DESCRIPTION_BYTES, MAX_HEADER_BYTES, MAX_LABEL_BYTES, MAX_OPTIONS,
    MAX_PLAN_BYTES, MAX_QUESTION_BYTES, MAX_QUESTIONS, Question, QuestionAnswer, QuestionOption,
};

/// The hook script (POSIX sh).
pub const SCRIPT: &str = include_str!("approval_hook.sh");
/// The environment variable naming the session directory.
pub const ENV: &str = "ATEM_APPROVAL_DIR";
/// The script's file name in a Claude session directory.
pub const SCRIPT_NAME: &str = "approval-hook.sh";
/// Hook timeouts (seconds): Claude shows its main agent's dialog meanwhile, and a
/// request without one ends long before (`worker_approvals`); Codex holds its
/// prompt until the hook returns.
pub const CLAUDE_TIMEOUT: u64 = 24 * 60 * 60;
pub const CODEX_TIMEOUT: u64 = 300;
/// What a deny without a message tells the agent.
pub const DEFAULT_DENY: &str = "Denied from Astation";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Agent {
    Claude,
    Codex,
}

impl Agent {
    pub fn timeout_secs(self) -> u64 {
        match self {
            Agent::Claude => CLAUDE_TIMEOUT,
            Agent::Codex => CODEX_TIMEOUT,
        }
    }
}

impl Agent {
    /// Its table in config.toml (`[claude]`, `[codex]`).
    fn config_table(self) -> &'static str {
        match self {
            Agent::Claude => "claude",
            Agent::Codex => "codex",
        }
    }

    /// Its setting there: `[claude] approvals_hook` (the approval hook in
    /// Claude's per-launch settings), `[codex] hooks` (all of Atem's
    /// entries in Codex's hooks.json: approvals and chat).
    fn config_key(self) -> &'static str {
        match self {
            Agent::Claude => "approvals_hook",
            Agent::Codex => "hooks",
        }
    }
}

/// `[claude] approvals_hook` / `[codex] hooks` in config.toml, when set.
pub fn read_setting(config: &Path, agent: Agent) -> anyhow::Result<Option<bool>> {
    use anyhow::Context;
    let text = match std::fs::read_to_string(config) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let value: toml::Value =
        toml::from_str(&text).with_context(|| format!("{} isn't valid TOML", config.display()))?;
    Ok(value
        .get(agent.config_table())
        .and_then(|c| c.get(agent.config_key()))
        .and_then(toml::Value::as_bool))
}

/// Whether a session launched now gets approvals from Astation, from the
/// profile's config.toml: Claude unless `[claude] approvals_hook = false`
/// (never asked), Codex only once `[codex] hooks = true` (asked by
/// `atem agent launch codex`; it also covers Codex chat). An unreadable
/// config.toml turns both off.
pub fn enabled(config: &Path, agent: Agent) -> bool {
    match read_setting(config, agent) {
        Ok(set) => set.unwrap_or(agent == Agent::Claude),
        Err(error) => {
            eprintln!("atem worker: approvals from Astation are off: {error:#}");
            false
        }
    }
}

/// `<dir>/approvals`.
pub fn approvals_dir(dir: &Path) -> PathBuf {
    dir.join("approvals")
}

pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Writes the script to `path` (0600) unless it already holds it; replaced
/// atomically, never through a symlink.
pub fn install_script(path: &Path) -> std::io::Result<()> {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
        && std::fs::read(path).is_ok_and(|b| b == SCRIPT.as_bytes())
    {
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    crate::runtime::worker::write_atomic(path, SCRIPT.as_bytes())
}

/// Claude's `PermissionRequest` hook command for session directory `dir`
/// (the script installed there).
pub fn claude_command(dir: &Path) -> String {
    format!(
        "{ENV}={} exec /bin/sh {} claude {CLAUDE_TIMEOUT}",
        shell_quote(&dir.to_string_lossy()),
        shell_quote(&dir.join(SCRIPT_NAME).to_string_lossy())
    )
}

/// Claude's `PostToolUse` command telling the worker a tool ran.
pub fn claude_post_command(dir: &Path) -> String {
    format!(
        "{ENV}={} exec /bin/sh {} post",
        shell_quote(&dir.to_string_lossy()),
        shell_quote(&dir.join(SCRIPT_NAME).to_string_lossy())
    )
}

/// One line, no control characters, at most `max` bytes (cut at a char
/// boundary, ending with `…` when cut).
fn bounded(text: &str, max: usize) -> String {
    bounded_with(text, max, &[])
}

/// As `bounded`, the control characters `kept` left in.
fn bounded_with(text: &str, max: usize, kept: &[char]) -> String {
    let clean: String = text
        .replace("\r\n", "\n")
        .chars()
        .map(|c| match c {
            c if c.is_control() && !kept.contains(&c) => ' ',
            c => c,
        })
        .collect();
    let clean = clean.trim();
    if clean.len() <= max {
        return clean.to_string();
    }
    let mut end = max.saturating_sub('…'.len_utf8());
    while !clean.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &clean[..end])
}

/// Secrets redacted first (a cut can't leave part of one), then bounded.
fn redacted(text: &str, max: usize) -> String {
    redacted_with(text, max, &[])
}

fn redacted_with(text: &str, max: usize, kept: &[char]) -> String {
    bounded_with(&crate::memory::secrets::redact_secrets(text), max, kept)
}

/// Claude Code's tools that ask the person something (their answer goes with
/// `updatedInput`) and say so on the card.
pub const ASK: &str = "AskUserQuestion";
pub const PLAN: &str = "ExitPlanMode";

/// What `ASK` and `PLAN` put on the card: the questions or the plan, whole
/// texts redacted, then cut to the contract's bounds (session-v1 §6a
/// "Questions and plans"). `None`: a form the card can't show, so the
/// terminal asks alone: more or fewer questions or options than fit, two
/// questions with the same text (Claude's answers are keyed by it) or options
/// with the same label (an answer names it alone), an empty text that may not
/// be, another type. An option's other fields are left out.
pub fn asked(tool: &str, input: &Value) -> Option<(Option<Vec<Question>>, Option<String>)> {
    // Never an empty text: what is left of it would be nothing to choose.
    let filled = |t: String| (!t.is_empty()).then_some(t);
    if tool == PLAN {
        let plan = input.get("plan")?.as_str()?;
        let plan = filled(redacted_with(plan, MAX_PLAN_BYTES, &['\n', '\t']))?;
        return Some((None, Some(plan)));
    }
    let asked = input.get("questions")?.as_array()?;
    if !(1..=MAX_QUESTIONS).contains(&asked.len()) {
        return None;
    }
    let mut texts: Vec<&str> = Vec::new();
    let mut questions = Vec::new();
    for q in asked {
        // A caption that isn't there is empty.
        let caption = |of: &Value, field: &str| match of.get(field) {
            None => Some(String::new()),
            Some(v) => v.as_str().map(str::to_string),
        };
        let text = q.get("question")?.as_str()?;
        if texts.contains(&text) {
            return None;
        }
        texts.push(text);
        let options = q.get("options")?.as_array()?;
        if !(1..=MAX_OPTIONS).contains(&options.len()) {
            return None;
        }
        let labels: Vec<_> = options.iter().map(|o| o.get("label")).collect();
        if (1..labels.len()).any(|n| labels[..n].contains(&labels[n])) {
            return None;
        }
        questions.push(Question {
            header: redacted(&caption(q, "header")?, MAX_HEADER_BYTES),
            question: filled(redacted_with(text, MAX_QUESTION_BYTES, &['\n']))?,
            multi_select: match q.get("multiSelect") {
                None => false,
                Some(several) => several.as_bool()?,
            },
            options: options
                .iter()
                .map(|o| {
                    Some(QuestionOption {
                        label: filled(redacted(o.get("label")?.as_str()?, MAX_LABEL_BYTES))?,
                        description: redacted_with(
                            &caption(o, "description")?,
                            MAX_DESCRIPTION_BYTES,
                            &['\n'],
                        ),
                    })
                })
                .collect::<Option<_>>()?,
        });
    }
    Some((Some(questions), None))
}

/// The answers for a device's screen, as they were sent but for the secrets.
pub fn shown_answers(answers: &[QuestionAnswer]) -> Vec<QuestionAnswer> {
    let shown = |t: &String| redacted_with(t, MAX_ANSWER_TEXT_BYTES, &['\n', '\t']);
    let answers = answers.iter();
    answers
        .map(|a| QuestionAnswer {
            options: a.options.clone(),
            text: a.text.as_ref().map(shown).filter(|t| !t.is_empty()),
        })
        .collect()
}

/// What a call of Claude's that asks the person says: the first question, or
/// the plan's first line that isn't empty.
pub fn asks<'a>(tool: &str, input: &'a Value) -> Option<&'a str> {
    let text = match tool {
        ASK => input.pointer("/questions/0/question")?.as_str()?,
        PLAN => input.get("plan")?.as_str()?,
        _ => return None,
    };
    match tool {
        PLAN => text.lines().find(|l| !l.trim().is_empty()),
        _ => Some(text),
    }
}

/// The tool of an MCP server, as both agents name it: `mcp__<server>__<tool>`.
pub fn is_mcp(tool: &str) -> bool {
    tool.starts_with("mcp__")
}

/// What an MCP call asks, for its tool part: the first line of its text, or of one in
/// an object of a list (`queries[0].query`), else its whole input; empty when it has
/// none. Redacted.
pub fn mcp_asks(input: &Value) -> String {
    let text = mcp_text(input).or_else(|| {
        let lists = input.as_object()?.values().filter_map(Value::as_array);
        lists.flatten().find_map(mcp_text)
    });
    match text.and_then(|text| text.lines().find(|line| !line.trim().is_empty())) {
        Some(line) => crate::memory::secrets::redact_secrets(line.trim()),
        None => mcp_input(input).unwrap_or_default(),
    }
}

/// The first text of `input` under a usual name that isn't blank.
fn mcp_text(input: &Value) -> Option<&str> {
    ["query", "q", "search", "question", "prompt", "text", "url"]
        .iter()
        .filter_map(|name| input.get(name)?.as_str())
        .find(|text| !text.trim().is_empty())
}

/// The whole input of an MCP call as one line of JSON; `None` when it has no fields.
/// Redacted text by text: in the line a break is `\n`, which joins what follows it,
/// and an address would seem to go on into the next field.
fn mcp_input(input: &Value) -> Option<String> {
    use crate::memory::secrets::redact_secrets;
    fn redact(value: &Value) -> Value {
        match value {
            Value::String(text) => redact_secrets(text).into(),
            Value::Array(values) => values.iter().map(redact).collect(),
            Value::Object(fields) => {
                let mut clean = serde_json::Map::new();
                for (name, value) in fields {
                    let name = redact_secrets(name);
                    // Two that look the same now both stay.
                    let (mut unique, mut n) = (name.clone(), clean.len());
                    while clean.contains_key(&unique) {
                        n += 1;
                        unique = format!("{name}*{n}");
                    }
                    clean.insert(unique, redact(value));
                }
                clean.into()
            }
            other => other.clone(),
        }
    }
    let empty = input.is_null() || input.as_object().is_some_and(|fields| fields.is_empty());
    (!empty).then(|| redact(input).to_string())
}

/// The card's summary: Bash's command's first line, a file tool's path, a web
/// page's address or what is searched for, `apply_patch`'s files, the first
/// question, a plan's first line, else the tool's name; never their full inputs. Redacted. Of an MCP call all that goes out,
/// since all of it is allowed: its text when that is the only field, else the whole
/// input.
pub fn summary(tool: &str, input: &Value) -> String {
    let s = |k: &str| input.get(k).and_then(Value::as_str);
    if is_mcp(tool) {
        let alone = input.as_object().is_some_and(|fields| fields.len() == 1);
        return match mcp_text(input).filter(|_| alone) {
            Some(text) => redacted(text, MAX_APPROVAL_SUMMARY_BYTES),
            None => bounded(
                &mcp_input(input).unwrap_or_else(|| tool.to_string()),
                MAX_APPROVAL_SUMMARY_BYTES,
            ),
        };
    }
    let text = match tool {
        "Bash" | "shell" | "exec_command" => s("command")
            .map(|c| c.lines().find(|l| !l.trim().is_empty()).unwrap_or(""))
            .map(str::to_string),
        "apply_patch" => s("command").map(|patch| {
            let files: Vec<&str> = patch
                .lines()
                .filter_map(|l| {
                    ["*** Add File: ", "*** Update File: ", "*** Delete File: "]
                        .iter()
                        .find_map(|p| l.strip_prefix(p))
                })
                .collect();
            if files.is_empty() {
                tool.to_string()
            } else {
                files.join(", ")
            }
        }),
        ASK | PLAN => asks(tool, input).map(str::to_string),
        "WebFetch" => s("url").map(str::to_string),
        "WebSearch" => s("query").map(str::to_string),
        _ => s("file_path")
            .or_else(|| s("notebook_path"))
            .or_else(|| s("path"))
            .map(str::to_string),
    };
    let text = text.filter(|text| !text.trim().is_empty());
    redacted(
        &text.unwrap_or_else(|| tool.to_string()),
        MAX_APPROVAL_SUMMARY_BYTES,
    )
}

/// Where a Claude suggestion applies, in words.
fn scope(destination: Option<&str>) -> String {
    match destination {
        Some("session") => "this session only".into(),
        Some("localSettings") => "this project, only you (.claude/settings.local.json)".into(),
        Some("projectSettings") => "this project, shared (.claude/settings.json)".into(),
        Some("userSettings") => "all your projects (~/.claude/settings.json)".into(),
        Some("cliArg") => "this launch only".into(),
        Some(other) => format!("{other} settings"),
        None => "as Claude proposes".into(),
    }
}

/// A Claude `permission_suggestions` entry as a rule the card offers, or
/// `None` when it isn't an allow rule (removals, deny/ask rules, bypass).
fn rule_label(suggestion: &Value) -> Option<String> {
    let s = |k: &str| suggestion.get(k).and_then(Value::as_str);
    let label = match s("type")? {
        "addRules" => {
            if s("behavior").is_some_and(|b| b != "allow") {
                return None;
            }
            let rules: Vec<String> = suggestion
                .get("rules")?
                .as_array()?
                .iter()
                .filter_map(|r| {
                    let tool = r.get("toolName")?.as_str()?;
                    Some(match r.get("ruleContent").and_then(Value::as_str) {
                        Some(content) if !content.is_empty() => format!("{tool}({content})"),
                        _ => tool.to_string(),
                    })
                })
                .collect();
            if rules.is_empty() {
                return None;
            }
            format!("Allow {}", rules.join(", "))
        }
        "addDirectories" => {
            let dirs: Vec<&str> = suggestion
                .get("directories")?
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .collect();
            if dirs.is_empty() {
                return None;
            }
            format!("Allow access to {}", dirs.join(", "))
        }
        "setMode" => match s("mode")? {
            "bypassPermissions" => return None,
            "acceptEdits" => "Accept edits without asking".into(),
            mode => format!("Switch to {mode} mode"),
        },
        _ => return None,
    };
    Some(label)
}

fn rule_id(index: usize, suggestion: &Value) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(suggestion.to_string().as_bytes());
    let hex: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
    format!("r{index}-{hex}")
}

/// The scope of an Atem session rule.
pub const SESSION_SCOPE: &str = "session";
/// The command part of a session rule's label, at most.
const LABEL_SUBJECT_BYTES: usize = 120;
/// The cwd part of a session rule's label, at most.
const LABEL_CWD_BYTES: usize = 80;
/// The only `tool_input` keys a shell request may carry to get a session
/// rule: anything else could change what runs and isn't matched.
const RULE_INPUT_KEYS: [&str; 2] = ["command", "description"];

/// What an Atem session rule allows, from the unredacted request: the tool
/// and the exact full command in the exact cwd (the hook's session cwd).
/// Compared byte for byte: no prefix, glob or normalisation. Only shell
/// commands: file changes never get a rule. Never leaves the worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    pub tool: String,
    pub command: String,
    pub cwd: String,
}

/// An Atem session rule offered on a card (or kept by the worker): what
/// the card shows, and what it matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRule {
    pub rule: AlwaysRule,
    pub matcher: RuleMatch,
}

/// A request as the hook wrote it, with the raw rules to echo back.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub info: ApprovalInfo,
    /// `rule_id` → the agent's own suggestion, echoed as `updatedPermissions`.
    pub rules: Vec<(String, Value)>,
    pub tool_name: String,
    /// As the agent sent it: never the card's texts, which are cut.
    pub tool_input: Value,
    /// The agent that asked (Claude).
    pub asker: Option<Asker>,
    /// The Claude session whose main agent asked: the end of its turn ends
    /// the wait. `None`: a subagent asked (`claude::main_session`), or Codex.
    pub main_session: Option<String>,
    /// The Codex turn whose main agent asked (`turn_id`): its end takes the
    /// dialog down. `None`: a subagent asked (`agent_id`), or Claude.
    pub main_turn: Option<String>,
    /// The session was in a mode that asks less than `default` before the plan
    /// (`claude::ClaudeAdapter::asks_less`), as the worker knows it.
    pub asks_less: bool,
    /// What the request is, for Atem session rules (Codex shell commands;
    /// `None` otherwise: file changes, other tools, extra input, no cwd).
    pub matcher: Option<RuleMatch>,
    /// The Atem session rule its card offers (Codex), also in
    /// `info.always_rules`.
    pub session_rule: Option<SessionRule>,
}

/// What a Codex request is, exactly: a shell command (`Bash`, `shell`,
/// `exec_command`) whose `tool_input` is a string `command` and at most a
/// `description`, in the hook's session `cwd`. Anything else (file changes,
/// other tools, extra input keys, no cwd) gets no rule.
fn rule_match(tool: &str, input: &Value, cwd: Option<&str>) -> Option<RuleMatch> {
    if !matches!(tool, "Bash" | "shell" | "exec_command") {
        return None;
    }
    let cwd = cwd.filter(|c| !c.is_empty())?.to_string();
    let fields = input.as_object()?;
    if fields
        .keys()
        .any(|k| !RULE_INPUT_KEYS.contains(&k.as_str()))
    {
        return None;
    }
    let command = fields.get("command").and_then(Value::as_str)?;
    Some(RuleMatch {
        tool: tool.to_string(),
        command: command.to_string(),
        cwd,
    })
}

/// A new session rule id: `s-` and 16 random hex characters.
fn session_rule_id() -> String {
    let hex = uuid::Uuid::new_v4().simple().to_string();
    format!("s-{}", &hex[..16])
}

/// The rule a card offers for `matcher`: "Always allow `<command's first
/// line>` in <cwd> for this session" (a longer command says how many more
/// lines it has), redacted and bounded.
fn session_rule(matcher: &RuleMatch) -> SessionRule {
    let mut lines = matcher.command.lines().filter(|l| !l.trim().is_empty());
    let first = lines.next().unwrap_or("");
    let more = lines.count();
    let mut subject = format!("`{}`", redacted(first, LABEL_SUBJECT_BYTES));
    if more > 0 {
        subject.push_str(&format!(
            " (+{more} more line{})",
            if more == 1 { "" } else { "s" }
        ));
    }
    let cwd = &matcher.cwd;
    let label = format!(
        "Always allow {subject} in {} for this session",
        redacted(cwd, LABEL_CWD_BYTES)
    );
    SessionRule {
        rule: AlwaysRule {
            rule_id: session_rule_id(),
            label: bounded(&label, MAX_RULE_TEXT_BYTES),
            scope: SESSION_SCOPE.into(),
        },
        matcher: matcher.clone(),
    }
}

/// A Claude agent, as its hooks name it: the session and, for a subagent, its
/// id.
pub type Asker = (String, Option<String>);

/// The agent whose hook got `input`.
pub fn asker(input: &Value) -> Option<Asker> {
    let session = input.get("session_id")?.as_str()?;
    let subagent = match input.get("agent_id") {
        None | Some(Value::Null) => None,
        Some(id) => Some(id.as_str()?.to_string()),
    };
    Some((session.to_string(), subagent))
}

/// What the card shows for `input` (the hook's stdin): tool, redacted
/// summary and, for Claude, its questions or plan, else its own allow
/// suggestions (labels redacted). `None`: no card, the agent asks alone.
pub fn request(agent: Agent, input: &Value) -> Option<Request> {
    let tool_name = input.get("tool_name")?.as_str()?.to_string();
    let tool_input = input.get("tool_input").cloned().unwrap_or(Value::Null);
    let asks = agent == Agent::Claude && matches!(tool_name.as_str(), ASK | PLAN);
    let (questions, plan) = match asks {
        true => asked(&tool_name, &tool_input)?,
        false => (None, None),
    };
    let mut tool = bounded(&tool_name, MAX_APPROVAL_TOOL_BYTES);
    if tool.is_empty() {
        tool = "unknown".into();
    }
    let mut rules = Vec::new();
    let mut always_rules = Vec::new();
    // None beside a question or a plan: a rule answers neither.
    if agent == Agent::Claude
        && !asks
        && let Some(suggestions) = input
            .get("permission_suggestions")
            .and_then(Value::as_array)
    {
        for (i, suggestion) in suggestions.iter().enumerate() {
            if always_rules.len() >= MAX_ALWAYS_RULES {
                break;
            }
            let Some(label) = rule_label(suggestion) else {
                continue;
            };
            let id = rule_id(i, suggestion);
            always_rules.push(AlwaysRule {
                rule_id: id.clone(),
                label: redacted(&label, MAX_RULE_TEXT_BYTES),
                scope: redacted(
                    &scope(suggestion.get("destination").and_then(Value::as_str)),
                    MAX_RULE_TEXT_BYTES,
                ),
            });
            rules.push((id, suggestion.clone()));
        }
    }
    // Codex: an Atem session rule for exactly this request.
    let matcher = (agent == Agent::Codex)
        .then(|| {
            rule_match(
                &tool_name,
                &tool_input,
                input.get("cwd").and_then(Value::as_str),
            )
        })
        .flatten();
    let session_rule = matcher.as_ref().map(session_rule);
    if let Some(r) = &session_rule {
        always_rules.push(r.rule.clone());
    }
    Some(Request {
        info: ApprovalInfo {
            approval_id: None,
            summary: summary(&tool_name, &tool_input),
            tool,
            always_rules,
            questions,
            plan,
        },
        asker: (agent == Agent::Claude).then(|| asker(input)).flatten(),
        rules,
        tool_name,
        tool_input,
        main_session: (agent == Agent::Claude)
            .then(|| super::claude::main_session(input))
            .flatten()
            .map(str::to_string),
        main_turn: (agent == Agent::Codex && input.get("agent_id").is_none_or(Value::is_null))
            .then(|| input.get("turn_id")?.as_str().map(str::to_string))
            .flatten(),
        asks_less: false,
        matcher,
        session_rule,
    })
}

impl Request {
    /// `input`, of the same tool's own `PostToolUse` by the agent `by`, is
    /// about this question or plan: it was answered. The same questions come
    /// back with the answers beside them; a plan's input comes back empty
    /// (2.1.358), and an agent asks for one plan at a time.
    pub fn answered_by(&self, tool: &str, input: &Value, by: Option<&Asker>) -> bool {
        let same = match tool {
            ASK => self.tool_input.get("questions") == input.get("questions"),
            PLAN => true,
            _ => false,
        };
        same && self.tool_name == tool && by.is_some() && self.asker.as_ref() == by
    }

    /// The card no longer offers its session rule (the session holds as
    /// many as it may).
    pub fn withdraw_session_rule(&mut self) {
        if let Some(r) = self.session_rule.take() {
            self.info
                .always_rules
                .retain(|x| x.rule_id != r.rule.rule_id);
        }
    }
}

fn output(decision: &str) -> String {
    format!(
        r#"{{"hookSpecificOutput":{{"hookEventName":"PermissionRequest","decision":{decision}}}}}"#
    )
}

/// A plain allow, as the hook prints it.
pub fn allow_output() -> String {
    output(r#"{"behavior":"allow"}"#)
}

/// An allow with the input the agent goes on with (`updatedInput`): Claude
/// Code leaves a question or a plan open after a plain one (2.1.358).
fn allow_input(input: Value) -> Value {
    serde_json::json!({"behavior": "allow", "updatedInput": input})
}

/// `answers` as Claude Code takes them, with the questions `input` it asked:
/// each question's text with the chosen labels and then the person's own
/// words, joined with `, `.
fn answered_input(input: &Value, answers: &[QuestionAnswer]) -> Option<Value> {
    let questions = input.get("questions")?.as_array()?;
    if questions.len() != answers.len() {
        return None;
    }
    let mut given = serde_json::Map::new();
    for (question, answer) in questions.iter().zip(answers) {
        let options = question.get("options")?.as_array()?;
        let label = |n: &u32| options.get(*n as usize)?.get("label")?.as_str();
        let mut chosen: Vec<&str> = answer.options.iter().map(label).collect::<Option<_>>()?;
        chosen.extend(answer.text.as_deref());
        let text = question.get("question")?.as_str()?;
        given.insert(text.to_string(), Value::String(chosen.join(", ")));
    }
    let mut input = input.clone();
    input
        .as_object_mut()?
        .insert("answers".into(), Value::Object(given));
    Some(input)
}

/// What the hook prints for a decision: the same shape for both agents;
/// `allow_always` echoes the chosen suggestion as `updatedPermissions`, or
/// for the request's Atem session rule is a plain allow (the worker keeps
/// the rule); `None` when `rule_id` is neither. A deny without a message
/// gets `DEFAULT_DENY`. `answer` and a plan's yes give the agent its own
/// input back, a question's with `answers`; `None` when they don't fit.
///
/// A plan's yes gives no more rights than there were before the plan. Claude Code
/// goes back to the mode from before it, but Shift+Tab passes "accept edits" on
/// the way to the plan mode (2.1.358). So the yes sets the mode that asks, unless
/// the session was in one that asks less ([`Request::asks_less`]).
pub fn decision_output(
    request: &Request,
    decision: ApprovalDecision,
    rule_id: Option<&str>,
    message: Option<&str>,
    answers: Option<&[QuestionAnswer]>,
) -> Option<String> {
    Some(match decision {
        ApprovalDecision::Answer => {
            request.info.questions.as_ref()?;
            let input = answered_input(&request.tool_input, answers?)?;
            output(&allow_input(input).to_string())
        }
        ApprovalDecision::AllowOnce if request.info.questions.is_some() => return None,
        ApprovalDecision::AllowOnce if request.info.plan.is_some() => {
            let mut yes = allow_input(request.tool_input.clone());
            if !request.asks_less {
                let ask = serde_json::json!({"type": "setMode", "mode": "default",
                    "destination": "session"});
                yes["updatedPermissions"] = Value::Array(vec![ask]);
            }
            output(&yes.to_string())
        }
        ApprovalDecision::AllowOnce => allow_output(),
        ApprovalDecision::AllowAlways => {
            let id = rule_id?;
            if request
                .session_rule
                .as_ref()
                .is_some_and(|r| r.rule.rule_id == id)
            {
                return Some(allow_output());
            }
            let (_, rule) = request.rules.iter().find(|(r, _)| r == id)?;
            output(&format!(
                r#"{{"behavior":"allow","updatedPermissions":[{rule}]}}"#
            ))
        }
        ApprovalDecision::Deny => {
            let message = message
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .unwrap_or(DEFAULT_DENY);
            output(&format!(
                r#"{{"behavior":"deny","message":{}}}"#,
                Value::String(message.to_string())
            ))
        }
    })
}

const SHELLS: [&str; 8] = ["sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "busybox"];

fn is_shell(name: &str) -> bool {
    SHELLS.contains(&name)
}

/// How a hook process relates to the session's agent, from the hook's
/// parent pid (the hook script records `$PPID`: in `pid-<id>` for a
/// PermissionRequest, in each Codex event file's first line). Codex's hook
/// command is the same for every session and its environment reaches a
/// `codex` run by a tool too, so only this tells the session's own agent
/// from a nested one (`runtime::worker_approvals`, `chat::codex::adapter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ancestry {
    /// Its parent is the agent, or a shell (that didn't exec) whose parent is.
    Direct,
    /// Through a non-shell child of the agent (`child`): a wrapper such as
    /// npm's `codex`, which runs the real binary as its child — or a
    /// `codex` the agent itself started without a shell. Ambiguous.
    Wrapped { child: u32 },
    /// Not started by the agent (e.g. a `codex` started inside the session
    /// through a shell is deeper).
    Foreign,
}

/// How a hook whose parent is `parent` relates to the agent `agent`.
pub fn started_by(parent: u32, agent: u32) -> Ancestry {
    use crate::runtime::adopt::process_parent_and_name;
    let mut q = parent;
    if q == agent {
        return Ancestry::Direct;
    }
    let Some((up, name)) = process_parent_and_name(q) else {
        return Ancestry::Foreign;
    };
    if is_shell(&name) {
        q = up;
        if q == agent {
            return Ancestry::Direct;
        }
    }
    match process_parent_and_name(q) {
        Some((up, name)) if !is_shell(&name) && up == agent => Ancestry::Wrapped { child: q },
        _ => Ancestry::Foreign,
    }
}

/// Who a Codex hook must have been started by: the session's agent (the
/// PTY child) — or, once a hook through a wrapper pinned the session
/// (npm's `codex` is node running the real binary as its child), that
/// child, the real binary. Then the real binary's own hooks are `Direct`
/// (so `/new` re-pins) and a `codex` it started without a shell is still
/// `Wrapped` (it can't re-pin). Shared by the approvals and the Codex chat
/// adapter, each with its own pin.
///
/// A wrapped hook read after its parent exited can't be traced: it counts
/// as `Foreign` (dropped). Harmless for events: the rollout's end record
/// is authoritative.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HookAgent {
    agent: Option<u32>,
    /// The real binary, once a wrapped hook pinned the session.
    real: Option<u32>,
}

impl HookAgent {
    pub fn new(agent: Option<u32>) -> Self {
        Self { agent, real: None }
    }

    /// How a hook whose parent is `parent` relates to the agent; `Foreign`
    /// when the agent is unknown.
    pub fn ancestry(&self, parent: u32) -> Ancestry {
        match self.real.or(self.agent) {
            Some(agent) => started_by(parent, agent),
            None => Ancestry::Foreign,
        }
    }

    /// `pid` is the agent itself (the real binary once known).
    pub fn is_agent(&self, pid: u32) -> bool {
        self.real.or(self.agent) == Some(pid)
    }

    /// A hook with `ancestry` pinned the session (nothing was pinned): one
    /// through a wrapper makes the wrapper's child the agent from now on.
    pub fn pinned_by(&mut self, ancestry: Ancestry) {
        if let Ancestry::Wrapped { child } = ancestry
            && self.real.is_none()
        {
            self.real = Some(child);
        }
    }
}

#[cfg(test)]
mod tests;
