//! The agent tools (credentials.md "Agent tools"): what the `atem.tools`
//! row in the `global` scope holds, the built-in entries, and the one list
//! agents read.
//!
//! ```json
//! {"v":1,"kind":"tools",
//!  "tools":[{"id","name"?,"command"?,"on","scopes":[{"scope","id"?}],"text"?}],
//!  "rules":[…]}
//! ```
//!
//! - `tools` and `rules`: 0 to 32 entries each, in the order agents see.
//! - `id`: 1 to 32 of `[a-z0-9-]`, there once in the row: a built-in
//!   entry's ([`BUILT_IN`]) of that kind, or the owner's own, which begins
//!   with `my-`.
//! - `on`: the tick. `scopes`: 1 to 64, each once, where the entry applies.
//! - `name` (a display name, for the apps) and, on a tool, `command` (1 to
//!   64 of `[A-Za-z0-9._+-]`): on an entry of the owner's only.
//! - `text`: what agents read, 1 to 300 characters for a tool and 1 to
//!   1,000 for a rule, in NFC, on one line, with no control or format
//!   character and no `atem:memory:`. A built-in entry has it only where
//!   the owner changed the words, and `memory` never has one.
//!
//! An [`AgentTools`] keeps every rule above, whoever made it. The limit for
//! the texts that are on ([`MAX_TEXTS_BYTES`]) counts the built-in texts
//! too, which change with this crate, so it is checked where a row is
//! written ([`AgentTools::check_to_save`]) and a row that was within it
//! never becomes unreadable.
use super::index::Scope;
use super::json::{Json, Sink};
use super::list::{MAX_ENTRY_SCOPES, each_once, read_scope, write_scopes};
use super::sealed::Content;
use super::{CredResult, Refusal};
use crate::identity::DisplayName;
use crate::session::framing::{is_format, is_line_break};
use std::collections::BTreeSet;
use unicode_normalization::is_nfc;

/// The row holds 0 to 32 tools and 0 to 32 rules.
pub const MAX_KIND_ENTRIES: usize = 32;
/// An id's longest length.
pub const MAX_ID_LEN: usize = 32;
/// A command's longest length.
pub const MAX_COMMAND_LEN: usize = 64;
/// A tool's text is 1 to 300 characters (Unicode scalars).
pub const MAX_TOOL_TEXT: usize = 300;
/// A rule's text is 1 to 1,000 characters.
pub const MAX_RULE_TEXT: usize = 1000;
/// The texts of the entries that are on are at most 8,192 bytes together.
pub const MAX_TEXTS_BYTES: usize = 8192;
/// What `memory` counts, whose text the host writes for each agent.
pub const MEMORY_BYTES: usize = 600;

/// The built-in tool whose text the host writes.
const MEMORY: &str = "memory";
/// What the id of an entry the owner made begins with.
const OWN_ID: &str = "my-";
/// What marks the host's own block in the agents' instruction files.
const BLOCK_MARK: &str = "atem:memory:";

/// Whether an entry is a command agents may use or a rule they follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    Tool,
    Rule,
}

/// An entry every account has, with its words in this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltIn {
    pub id: &'static str,
    pub kind: EntryKind,
    /// For the apps.
    pub name: &'static str,
    pub command: Option<&'static str>,
    /// What agents read. None for `memory`: the host writes it.
    pub text: Option<&'static str>,
    /// The tick while the row doesn't hold the entry.
    pub on: bool,
}

/// The built-in entries, in the order they have while the row doesn't hold
/// them. One added later is off by default.
pub const BUILT_IN: [BuiltIn; 5] = [
    BuiltIn {
        id: "files",
        kind: EntryKind::Tool,
        name: "Show files",
        command: None,
        text: Some(
            "To show the user a file, page or picture, serve only the folder it needs with atem serv files, and give every address it prints. Give the links only to the user and to agents the user names.",
        ),
        on: true,
    },
    BuiltIn {
        id: MEMORY,
        kind: EntryKind::Tool,
        name: "Memory and vaults",
        command: None,
        text: None,
        on: true,
    },
    BuiltIn {
        id: "dialf",
        kind: EntryKind::Tool,
        name: "Phone control",
        command: Some("dialf"),
        text: Some(
            "To see or control a connected phone, use dialf. Start with dialf --help. Ask the user before a call or a text.",
        ),
        on: false,
    },
    BuiltIn {
        id: "audictl",
        kind: EntryKind::Tool,
        name: "Audio devices",
        command: Some("audictl"),
        text: Some(
            "To list or change this host's audio devices, volume or sample rate, use audictl. Start with audictl --help.",
        ),
        on: false,
    },
    BuiltIn {
        id: "review",
        kind: EntryKind::Rule,
        name: "Review on a web page",
        command: None,
        text: Some(
            "For work that needs a review, make an HTML page with its text in the page itself and show it with atem serv files. Send the agents the user names the command that atem serv files prints for agents, with atem message send. Put their comments on the page. When all of them agree, update the page and tell the user. Building it still needs the user's yes.",
        ),
        on: true,
    },
];

/// The built-in entry `id` names.
pub fn built_in(id: &str) -> Option<&'static BuiltIn> {
    BUILT_IN.iter().find(|b| b.id == id)
}

/// 1 to 32 of `[a-z0-9-]`.
pub fn id_ok(id: &str) -> bool {
    (1..=MAX_ID_LEN).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn command_ok(command: &str) -> bool {
    (1..=MAX_COMMAND_LEN).contains(&command.len())
        && command
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn text_ok(text: &str, kind: EntryKind) -> bool {
    let most = match kind {
        EntryKind::Tool => MAX_TOOL_TEXT,
        EntryKind::Rule => MAX_RULE_TEXT,
    };
    (1..=most).contains(&text.chars().count())
        && is_nfc(text)
        && !text
            .chars()
            .any(|c| c.is_control() || is_format(c) || is_line_break(c))
        && !text.contains(BLOCK_MARK)
}

/// One entry as the row holds it, not yet checked: [`AgentTools::new`]
/// checks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolsEntry {
    pub id: String,
    pub on: bool,
    pub scopes: Vec<Scope>,
    /// On an entry of the owner's only.
    pub name: Option<String>,
    /// On a tool of the owner's only.
    pub command: Option<String>,
    /// On a built-in entry only where the owner changed the words.
    pub text: Option<String>,
}

/// Which rule a row breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolsCode {
    /// More than 32 tools or 32 rules.
    Count,
    /// An id outside its rule.
    Id,
    /// An id that is no built-in entry's of its kind and doesn't begin with
    /// `my-`.
    UnknownId,
    /// An id that is in the row twice.
    IdTwice,
    /// A member the entry can't have: a built-in entry's `name` or
    /// `command`, a rule's `command`, a `text` for `memory`.
    Member,
    /// The `name` of an entry of the owner's, or none.
    Name,
    /// The `command` of a tool of the owner's, or none.
    Command,
    /// The `text`, or none on an entry of the owner's.
    Text,
    /// Not 1 to 64 scopes, each once, or one that isn't a scope.
    Scopes,
    /// The texts that are on are over 8,192 bytes together.
    Total,
    /// The row is over a sealed value's 65,536 bytes.
    Size,
}

impl ToolsCode {
    /// The stable code.
    pub const fn code(self) -> &'static str {
        match self {
            ToolsCode::Count => "count",
            ToolsCode::Id => "id",
            ToolsCode::UnknownId => "unknown_id",
            ToolsCode::IdTwice => "id_twice",
            ToolsCode::Member => "member",
            ToolsCode::Name => "name",
            ToolsCode::Command => "command",
            ToolsCode::Text => "text",
            ToolsCode::Scopes => "scopes",
            ToolsCode::Total => "total",
            ToolsCode::Size => "size",
        }
    }

    /// The reason in words, for a [`Refusal`].
    const fn reason(self) -> &'static str {
        match self {
            ToolsCode::Count => "the agent tools are 0 to 32 tools and 0 to 32 rules",
            ToolsCode::Id => "an agent tool's id is 1 to 32 of [a-z0-9-]",
            ToolsCode::UnknownId => {
                "an agent tool's id is a built-in one of its kind or begins with my-"
            }
            ToolsCode::IdTwice => "an agent tool's id is there once",
            ToolsCode::Member => {
                "a built-in agent tool has no name and no command, a rule no command and memory no text"
            }
            ToolsCode::Name => "an agent tool's name is outside the display-name rule",
            ToolsCode::Command => "an agent tool's command is 1 to 64 of [A-Za-z0-9._+-]",
            ToolsCode::Text => {
                "an agent tool's text is one line of 1 to 300 characters, a rule's 1 to 1,000, in NFC, with no control or format character and no atem:memory:"
            }
            ToolsCode::Scopes => "an agent tool's scopes are 1 to 64, each once",
            ToolsCode::Total => {
                "the texts of the agent tools that are on are at most 8,192 bytes together"
            }
            ToolsCode::Size => "a sealed value is at most 65,536 bytes",
        }
    }
}

/// Why a row can't be saved: which rule, and which entry. It carries no
/// text of the row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ToolsRefusal {
    pub code: ToolsCode,
    /// The list it is about; none for [`ToolsCode::Total`] and
    /// [`ToolsCode::Size`].
    pub kind: Option<EntryKind>,
    /// The entry's place in that list, from 0; none for the list itself.
    pub index: Option<usize>,
}

impl ToolsRefusal {
    pub(super) fn whole(code: ToolsCode) -> ToolsRefusal {
        ToolsRefusal {
            code,
            kind: None,
            index: None,
        }
    }
}

impl From<ToolsRefusal> for Refusal {
    fn from(refused: ToolsRefusal) -> Refusal {
        Refusal::malformed(refused.code.reason())
    }
}

/// An entry as agents see it, a built-in one with its words filled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownEntry {
    pub id: String,
    pub kind: EntryKind,
    pub built_in: bool,
    /// Whether the owner changed a built-in entry's words: without `text`
    /// in the row, the original ones are back.
    pub text_changed: bool,
    pub on: bool,
    pub scopes: Vec<Scope>,
    pub name: String,
    pub command: Option<String>,
    /// None for `memory`: the host writes it for each agent.
    pub text: Option<String>,
}

/// What the `atem.tools` row holds; with no entry it says the same as no
/// row.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentTools {
    tools: Vec<ToolsEntry>,
    rules: Vec<ToolsEntry>,
}

impl AgentTools {
    /// What a reader has when it finds no `atem.tools` row, or no directory
    /// yet.
    pub fn empty() -> AgentTools {
        AgentTools::default()
    }

    /// The row by the table's rules. Refused: the first rule broken, the
    /// tools before the rules, each entry in its place.
    pub fn new(tools: Vec<ToolsEntry>, rules: Vec<ToolsEntry>) -> Result<AgentTools, ToolsRefusal> {
        let row = AgentTools { tools, rules };
        let mut ids = BTreeSet::new();
        for (kind, entries) in row.kinds() {
            count_ok(kind, entries.len())?;
            for (index, entry) in entries.iter().enumerate() {
                entry_ok(kind, entry)
                    .and_then(|()| match ids.insert(entry.id.as_str()) {
                        true => Ok(()),
                        false => Err(ToolsCode::IdTwice),
                    })
                    .map_err(|code| ToolsRefusal {
                        code,
                        kind: Some(kind),
                        index: Some(index),
                    })?;
            }
        }
        Ok(row)
    }

    pub fn tools(&self) -> &[ToolsEntry] {
        &self.tools
    }

    pub fn rules(&self) -> &[ToolsEntry] {
        &self.rules
    }

    fn kinds(&self) -> [(EntryKind, &[ToolsEntry]); 2] {
        [
            (EntryKind::Tool, &self.tools),
            (EntryKind::Rule, &self.rules),
        ]
    }

    /// Every entry in the order agents see: the rules, then the tools, and
    /// in each the built-in entries the row doesn't hold, everywhere and
    /// with their default tick, before the row's own.
    pub fn effective(&self) -> Vec<ShownEntry> {
        let mut shown = Vec::new();
        for (kind, entries) in self.kinds().into_iter().rev() {
            for built_in in BUILT_IN.iter().filter(|b| b.kind == kind) {
                if !entries.iter().any(|entry| entry.id == built_in.id) {
                    shown.push(ShownEntry {
                        id: built_in.id.to_owned(),
                        kind,
                        built_in: true,
                        text_changed: false,
                        on: built_in.on,
                        scopes: vec![Scope::Global],
                        name: built_in.name.to_owned(),
                        command: built_in.command.map(str::to_owned),
                        text: built_in.text.map(str::to_owned),
                    });
                }
            }
            for entry in entries {
                let built_in = built_in(&entry.id);
                let words = |own: &Option<String>, original: Option<&str>| {
                    own.clone().or_else(|| original.map(str::to_owned))
                };
                shown.push(ShownEntry {
                    id: entry.id.clone(),
                    kind,
                    built_in: built_in.is_some(),
                    text_changed: built_in.is_some() && entry.text.is_some(),
                    on: entry.on,
                    scopes: entry.scopes.clone(),
                    name: words(&entry.name, built_in.map(|b| b.name)).unwrap_or_default(),
                    command: words(&entry.command, built_in.and_then(|b| b.command)),
                    text: words(&entry.text, built_in.and_then(|b| b.text)),
                });
            }
        }
        shown
    }

    /// The bytes of the texts that are on, wherever they apply, the
    /// built-in ones included and `memory` as [`MEMORY_BYTES`].
    pub fn total_bytes(&self) -> usize {
        self.effective()
            .iter()
            .filter(|entry| entry.on)
            .map(|entry| entry.text.as_ref().map_or(MEMORY_BYTES, String::len))
            .sum()
    }

    /// What a row keeps besides the table's rules when it is written:
    /// [`ToolsCode::Total`], then [`ToolsCode::Size`].
    pub fn check_to_save(&self) -> Result<(), ToolsRefusal> {
        if self.total_bytes() > MAX_TEXTS_BYTES {
            return Err(ToolsRefusal::whole(ToolsCode::Total));
        }
        if Content::tools(self.clone()).to_json().is_err() {
            return Err(ToolsRefusal::whole(ToolsCode::Size));
        }
        Ok(())
    }

    /// Whether this row only ticks, moves and removes what `old` holds
    /// ("A tick of the agent tools or of an MCP server"): each entry is one
    /// of `old`'s with the same words, or a built-in one's with none of its
    /// own.
    pub(super) fn only_ticks(&self, old: &AgentTools) -> bool {
        self.kinds()
            .into_iter()
            .zip(old.kinds())
            .all(|((_, entries), (_, held))| {
                entries.iter().all(|entry| {
                    let original = built_in(&entry.id).is_some() && entry.text.is_none();
                    original
                        || held.iter().any(|h| {
                            h.id == entry.id
                                && h.name == entry.name
                                && h.command == entry.command
                                && h.text == entry.text
                        })
                })
            })
    }

    pub(super) fn read(tools: &Json, rules: &Json) -> CredResult<AgentTools> {
        let (Json::Array(tools), Json::Array(rules)) = (tools, rules) else {
            return Err(Refusal::malformed(
                "the agent tools' tools and rules are arrays",
            ));
        };
        count_ok(EntryKind::Tool, tools.len())?;
        count_ok(EntryKind::Rule, rules.len())?;
        let entries = |list: &[Json]| list.iter().map(read_entry).collect::<CredResult<_>>();
        Ok(AgentTools::new(entries(tools)?, entries(rules)?)?)
    }

    pub(super) fn write(&self, out: &mut dyn Sink) {
        for (kind, entries) in self.kinds() {
            out.raw(match kind {
                EntryKind::Tool => "\"tools\":[",
                EntryKind::Rule => ",\"rules\":[",
            });
            for (i, entry) in entries.iter().enumerate() {
                if i > 0 {
                    out.raw(",");
                }
                out.raw("{\"id\":");
                out.string(&entry.id);
                for (member, words) in [
                    (",\"name\":", &entry.name),
                    (",\"command\":", &entry.command),
                ] {
                    if let Some(words) = words {
                        out.raw(member);
                        out.string(words);
                    }
                }
                out.raw(match entry.on {
                    true => ",\"on\":true,",
                    false => ",\"on\":false,",
                });
                write_scopes(&entry.scopes, out);
                if let Some(text) = &entry.text {
                    out.raw(",\"text\":");
                    out.string(text);
                }
                out.raw("}");
            }
            out.raw("]");
        }
    }
}

fn count_ok(kind: EntryKind, count: usize) -> Result<(), ToolsRefusal> {
    if count > MAX_KIND_ENTRIES {
        return Err(ToolsRefusal {
            code: ToolsCode::Count,
            kind: Some(kind),
            index: None,
        });
    }
    Ok(())
}

/// One entry by the table's rules.
fn entry_ok(kind: EntryKind, entry: &ToolsEntry) -> Result<(), ToolsCode> {
    if !id_ok(&entry.id) {
        return Err(ToolsCode::Id);
    }
    if entry.id.starts_with(OWN_ID) {
        if kind == EntryKind::Rule && entry.command.is_some() {
            return Err(ToolsCode::Member);
        }
        let name = entry.name.as_deref().and_then(DisplayName::read);
        if name.is_none() {
            return Err(ToolsCode::Name);
        }
        if kind == EntryKind::Tool && !entry.command.as_deref().is_some_and(command_ok) {
            return Err(ToolsCode::Command);
        }
        if entry.text.is_none() {
            return Err(ToolsCode::Text);
        }
    } else {
        if built_in(&entry.id).is_none_or(|b| b.kind != kind) {
            return Err(ToolsCode::UnknownId);
        }
        if entry.name.is_some()
            || entry.command.is_some()
            || (entry.id == MEMORY && entry.text.is_some())
        {
            return Err(ToolsCode::Member);
        }
    }
    if entry
        .text
        .as_deref()
        .is_some_and(|text| !text_ok(text, kind))
    {
        return Err(ToolsCode::Text);
    }
    if !(1..=MAX_ENTRY_SCOPES).contains(&entry.scopes.len()) || !each_once(&entry.scopes) {
        return Err(ToolsCode::Scopes);
    }
    Ok(())
}

fn read_entry(json: &Json) -> CredResult<ToolsEntry> {
    let shape = || {
        Refusal::malformed(
            "an agent tool has id, on, scopes and, where it may, name, command and text",
        )
    };
    let ([id, on, scopes], words) = json
        .members(["id", "on", "scopes"], ["name", "command", "text"])
        .ok_or_else(shape)?;
    let (Some(id), Some(on), Json::Array(scopes)) = (id.as_str(), on.as_bool(), scopes) else {
        return Err(shape());
    };
    let word = |json: Option<&Json>| -> CredResult<Option<String>> {
        json.map(|json| json.as_str().map(str::to_owned).ok_or_else(shape))
            .transpose()
    };
    let [name, command, text] = words;
    Ok(ToolsEntry {
        id: id.to_owned(),
        on,
        name: word(name)?,
        command: word(command)?,
        text: word(text)?,
        scopes: scopes
            .iter()
            .map(read_scope)
            .collect::<Option<_>>()
            .ok_or_else(|| Refusal::malformed("an agent tool's scope isn't a scope"))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str) -> ToolsEntry {
        ToolsEntry {
            id: id.into(),
            on: true,
            scopes: vec![Scope::Global],
            name: None,
            command: None,
            text: None,
        }
    }

    fn own(id: &str, text: &str) -> ToolsEntry {
        ToolsEntry {
            name: Some("GitHub command line".into()),
            command: Some("gh".into()),
            text: Some(text.into()),
            ..entry(id)
        }
    }

    fn own_rule(id: &str, text: &str) -> ToolsEntry {
        ToolsEntry {
            command: None,
            ..own(id, text)
        }
    }

    fn tools(entries: Vec<ToolsEntry>) -> AgentTools {
        AgentTools::new(entries, vec![]).unwrap()
    }

    #[test]
    fn the_built_in_entries_keep_their_own_rules() {
        for b in &BUILT_IN {
            assert!(id_ok(b.id) && !b.id.starts_with(OWN_ID));
            assert!(DisplayName::read(b.name).is_some());
            assert!(b.command.is_none_or(command_ok));
            assert!(b.command.is_none() || b.kind == EntryKind::Tool);
            assert_eq!(b.text.is_none(), b.id == MEMORY);
            assert!(b.text.is_none_or(|text| text_ok(text, b.kind)), "{}", b.id);
        }
        let ids: BTreeSet<&str> = BUILT_IN.iter().map(|b| b.id).collect();
        assert_eq!(ids.len(), BUILT_IN.len());
        // All of them on are far from the limit.
        let all = BUILT_IN.iter().filter(|b| b.kind == EntryKind::Tool);
        let all = tools(all.map(|b| entry(b.id)).collect());
        assert!(all.total_bytes() < 2048);
    }

    #[test]
    fn agents_see_the_rules_then_the_tools() {
        let ids = |row: &AgentTools| -> Vec<String> {
            row.effective().into_iter().map(|e| e.id).collect()
        };
        assert_eq!(
            ids(&AgentTools::empty()),
            ["review", "files", "memory", "dialf", "audictl"]
        );
        // What the row lacks comes before its own, in the built-in order.
        let row = AgentTools::new(
            vec![own("my-gh", "Use gh."), entry("memory")],
            vec![own_rule("my-merges", "One merges."), entry("review")],
        )
        .unwrap();
        assert_eq!(
            ids(&row),
            [
                "my-merges",
                "review",
                "files",
                "dialf",
                "audictl",
                "my-gh",
                "memory"
            ]
        );
        let shown = row.effective();
        assert_eq!(shown[0].name, "GitHub command line");
        assert!(!shown[0].built_in);
        assert_eq!(shown[1].text.as_deref(), BUILT_IN[4].text);
        assert!(shown[1].built_in && !shown[1].text_changed);
        assert_eq!(shown[3].command.as_deref(), Some("dialf"));
        assert!(!shown[3].on);
        assert_eq!(shown[6].text, None);
    }

    #[test]
    fn a_changed_text_is_the_one_shown_and_counted() {
        let original = AgentTools::empty().total_bytes();
        let files = BUILT_IN[0].text.unwrap().len();
        let review = BUILT_IN[4].text.unwrap().len();
        assert_eq!(original, files + review + MEMORY_BYTES);
        let words = "Zeig die Datei auf Wunsch größer.";
        let changed = tools(vec![ToolsEntry {
            text: Some(words.into()),
            ..entry("files")
        }]);
        // The other three built-in tools come before what the row holds.
        let shown = changed.effective().pop().unwrap();
        assert!(shown.text_changed && shown.built_in);
        assert_eq!(
            (shown.id.as_str(), shown.text),
            ("files", Some(words.into()))
        );
        assert_eq!(changed.total_bytes(), original - files + words.len());
        let off = tools(vec![ToolsEntry {
            on: false,
            ..entry("memory")
        }]);
        assert_eq!(off.total_bytes(), original - MEMORY_BYTES);
    }

    #[test]
    fn a_row_over_the_limit_is_read_and_not_saved() {
        // Ten rules of 1,000 bytes are over it; off, they aren't counted.
        let rules = |on: bool, count: usize| {
            let rule = |i| ToolsEntry {
                on,
                ..own_rule(&format!("my-{i}"), &"r".repeat(1000))
            };
            AgentTools::new(vec![], (0..count).map(rule).collect()).unwrap()
        };
        let over = rules(true, 10);
        assert_eq!(
            over.check_to_save(),
            Err(ToolsRefusal::whole(ToolsCode::Total))
        );
        let json = Content::tools(over.clone()).to_json().unwrap();
        assert_eq!(Content::parse(&json).unwrap(), Content::tools(over));
        assert_eq!(rules(false, 10).check_to_save(), Ok(()));
        // Off or not, the row fits a sealed value: 1,000 scalars of 4 bytes.
        let wide = |i| ToolsEntry {
            on: false,
            ..own_rule(&format!("my-{i}"), &"\u{1F600}".repeat(1000))
        };
        let wide = AgentTools::new(vec![], (0..17).map(wide).collect()).unwrap();
        assert_eq!(
            wide.check_to_save(),
            Err(ToolsRefusal::whole(ToolsCode::Size))
        );
    }

    #[test]
    fn a_refusal_names_the_rule_and_the_entry() {
        let bad = |code, kind, index| {
            Err(ToolsRefusal {
                code,
                kind: Some(kind),
                index: Some(index),
            })
        };
        // The tools before the rules, the entries in their order.
        assert_eq!(
            AgentTools::new(
                vec![entry("files"), entry("nope"), entry("")],
                vec![own_rule("my-x", "a\nb")]
            ),
            bad(ToolsCode::UnknownId, EntryKind::Tool, 1)
        );
        assert_eq!(
            AgentTools::new(vec![own("my-x", "a")], vec![own_rule("my-x", "a")]),
            bad(ToolsCode::IdTwice, EntryKind::Rule, 0)
        );
        // No refusal carries a word of the row.
        let refused = AgentTools::new(vec![own("my-x", "a words-of-the-row\u{202e}")], vec![]);
        let refused = refused.unwrap_err();
        assert_eq!(refused.code, ToolsCode::Text);
        let words = format!("{refused:?} {:?}", Refusal::from(refused));
        assert!(!words.contains("words-of-the-row"), "{words}");
    }
}
