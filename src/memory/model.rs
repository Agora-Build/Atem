//! Canonical memory/skill types shared by the store, relay API, and adapters.
use anyhow::{anyhow, Result};
use atem_client::rows::scope::RowScope;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// A row's scope with its id (designs/memory-and-vault-scopes.md), as this
/// host keeps it; on the wire it is a [`RowScope`]. In JSON (queued changes,
/// a skill's marker) it is `scope` and `scope_id`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "scope", content = "scope_id", rename_all = "lowercase")]
pub enum Scope {
    #[default]
    Global,
    /// A host, by its `atem_id`.
    Host(String),
    /// A group, by its id.
    Group(String),
    /// A repo, by its repo key, or by the hash it was pulled under while
    /// this host can't name that ([`Scope::is_unnamed`]).
    Repo(String),
}

impl Scope {
    /// The contract's name of the scope.
    pub fn name(&self) -> &'static str {
        match self {
            Scope::Global => "global",
            Scope::Host(_) => "host",
            Scope::Group(_) => "group",
            Scope::Repo(_) => "repo",
        }
    }

    /// Its id; empty for `global`.
    pub fn id(&self) -> &str {
        match self {
            Scope::Global => "",
            Scope::Host(id) | Scope::Group(id) | Scope::Repo(id) => id,
        }
    }

    /// The scope of [`Scope::name`] and [`Scope::id`].
    pub fn of(name: &str, id: &str) -> Result<Scope> {
        match (name, id) {
            ("global", "") => Ok(Scope::Global),
            ("host", id) if !id.is_empty() => Ok(Scope::Host(id.into())),
            ("group", id) if !id.is_empty() => Ok(Scope::Group(id.into())),
            ("repo", id) if !id.is_empty() => Ok(Scope::Repo(id.into())),
            _ => Err(anyhow!("no scope {name:?} with id {id:?}")),
        }
    }

    /// A repo pulled as a keyed hash this host has no name for yet: its row
    /// is kept and not applied until the name is known (designs/atem-memory.md
    /// "Repos not known here yet"). A repo key never has a hash's shape.
    pub fn is_unnamed(&self) -> bool {
        self.unnamed().is_some()
    }

    /// The hash of a repo this host can't name.
    pub fn unnamed(&self) -> Option<&str> {
        match self {
            Scope::Repo(repo) if atem_client::repo::is_repo_key_hash(repo) => Some(repo),
            _ => None,
        }
    }

    /// The options that name it in a command Atem prints, wherever that is
    /// run (`--scope group` and `--scope repo` name what is there);
    /// `address` gives a group's by its id. None for a group it doesn't
    /// know and for a repo this host can't name.
    pub fn flag(&self, address: impl FnOnce(&str) -> Option<String>) -> Option<String> {
        match self {
            Scope::Global | Scope::Host(_) => Some(format!("--scope {}", self.name())),
            Scope::Group(id) => address(id).map(|address| format!("--group {address}")),
            Scope::Repo(repo) => (!self.is_unnamed()).then(|| format!("--repo {repo}")),
        }
    }

    /// The scope as a row carries it; `hashed` gives a repo key's scope
    /// (its hash needs the account key).
    pub fn row(&self, hashed: impl FnOnce(&str) -> Result<RowScope>) -> Result<RowScope> {
        match self {
            Scope::Repo(repo) if !self.is_unnamed() => hashed(repo),
            Scope::Global => Ok(RowScope::global()),
            Scope::Host(id) => Ok(RowScope::for_host(id)?),
            Scope::Group(id) => Ok(RowScope::for_group(id)?),
            Scope::Repo(hash) => Ok(RowScope::read("repo", "", "", hash)?),
        }
    }
}

impl From<&RowScope> for Scope {
    /// A repo's stays the hash it came as (`EncryptionContext` names it).
    fn from(row: &RowScope) -> Scope {
        match row.scope() {
            "host" => Scope::Host(row.host().into()),
            "group" => Scope::Group(row.group().into()),
            "repo" => Scope::Repo(row.repo().into()),
            _ => Scope::Global,
        }
    }
}

/// One memory: plain, under its [`Scope`], in the store and the queue;
/// sealed, under its [`RowScope`], on the wire ([`WireMemory`]).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Memory<S = Scope> {
    pub id: String,
    #[serde(flatten)]
    pub scope: S,
    pub content: String,
    pub content_hash: String,
    pub confidence: String,
    pub source_agent: String,
    pub source_machine: String,
    pub created_at: i64,
    /// When it was deleted (a deletion also clears the text). `None` = not deleted.
    pub deleted_at: Option<i64>,
    /// When the fact became true. `None` = `created_at`.
    pub valid_at: Option<i64>,
    /// When it stopped being true. `None` = still valid. Final once set.
    pub invalid_at: Option<i64>,
    /// The memory that replaced it, if any.
    pub superseded_by: Option<String>,
    pub seq: i64,
}

/// A memory row as `/api/memory` carries it.
pub type WireMemory = Memory<RowScope>;

impl<S> Memory<S> {
    /// This row with its scope, text and hash replaced (sealed or opened).
    pub fn with<T>(self, scope: T, content: String, content_hash: String) -> Memory<T> {
        Memory {
            id: self.id,
            scope,
            content,
            content_hash,
            confidence: self.confidence,
            source_agent: self.source_agent,
            source_machine: self.source_machine,
            created_at: self.created_at,
            deleted_at: self.deleted_at,
            valid_at: self.valid_at,
            invalid_at: self.invalid_at,
            superseded_by: self.superseded_by,
            seq: self.seq,
        }
    }

    pub fn is_deleted(&self) -> bool {
        self.deleted_at.is_some()
    }

    /// Not deleted and not invalidated: the facts that get injected.
    pub fn is_valid(&self) -> bool {
        self.deleted_at.is_none() && self.invalid_at.is_none()
    }

    /// When the fact became true.
    pub fn valid_from(&self) -> i64 {
        self.valid_at.unwrap_or(self.created_at)
    }
}

/// One skill version. `files` maps a relative path to raw bytes and is
/// serialized as `{path: base64}`: the form the local store and queue keep.
/// On the wire it is a `skill_wire::WireSkill`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Skill {
    #[serde(flatten)]
    pub scope: Scope,
    pub name: String,
    pub version: i64,
    #[serde(with = "b64map")]
    pub files: BTreeMap<String, Vec<u8>>,
    pub content_hash: String,
    pub source_agent: String,
    pub source_machine: String,
    pub created_at: i64,
    pub deleted: bool,
    pub seq: i64,
}

/// A pulled skill version whose files don't open on this Atem (they fail to
/// authenticate, name a key it doesn't hold, or are malformed inside a
/// well-formed row): never applied, installed or injected; held and
/// reported until a later version, a tombstone or a purge of that skill
/// replaces it. It keeps no files and no plain text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldSkill {
    /// As its readable versions are stored.
    pub scope: Scope,
    pub name: String,
    pub version: i64,
    pub seq: i64,
    /// Why it doesn't open (the field error, never content).
    pub reason: String,
}

/// A pulled skill row: opened (or, before it is opened, as fetched), or held.
#[derive(Debug, Clone)]
pub enum PulledSkill {
    Row(Skill),
    Held(HeldSkill),
}

impl PulledSkill {
    pub fn seq(&self) -> i64 {
        match self {
            Self::Row(skill) => skill.seq,
            Self::Held(held) => held.seq,
        }
    }
}

/// Trim, collapse runs of whitespace, lowercase. Used only for hashing.
pub fn normalize_content(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// sha256 (hex) of the normalized content — the dedup key.
pub fn content_hash(s: &str) -> String {
    format!("{:x}", Sha256::digest(normalize_content(s).as_bytes()))
}

/// sha256 (hex) over sorted (path, length, bytes).
pub fn skill_hash(files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut h = Sha256::new();
    for (path, bytes) in files {
        h.update(path.as_bytes());
        h.update([0u8]);
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(bytes);
    }
    format!("{:x}", h.finalize())
}

pub fn new_memory_id() -> String {
    format!("mem_{}", uuid::Uuid::new_v4().simple())
}

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The short id shown in the Codex block: the first 8 characters after `mem_`.
pub fn short_id(id: &str) -> &str {
    let rest = id.strip_prefix("mem_").unwrap_or(id);
    match rest.char_indices().nth(8) {
        Some((i, _)) => &rest[..i],
        None => rest,
    }
}

/// Characters of the id's end shown after the short id in listings.
pub const ID_TAIL_LEN: usize = 4;

/// The id as listings show it: the short id, `…`, and the last
/// `ID_TAIL_LEN` characters (`8245ecf6…e6fe`). Ids too short to abbreviate
/// are shown whole, without `mem_`. Commands that take an id accept this form.
pub fn display_id(id: &str) -> String {
    let rest = id.strip_prefix("mem_").unwrap_or(id);
    let n = rest.chars().count();
    let head = short_id(id);
    if n <= head.chars().count() + ID_TAIL_LEN + 1 {
        return rest.to_string();
    }
    let tail: String = rest.chars().skip(n - ID_TAIL_LEN).collect();
    format!("{}…{}", head, tail)
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The inverse of `days_from_civil`: (year, month, day).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        _ => 28,
    }
}

/// The one date parser for `--valid-at` / `--at`: `YYYY-MM-DD` (midnight
/// UTC) or unix seconds. The result must be after the epoch.
pub fn parse_date(s: &str) -> Result<i64> {
    let t = s.trim();
    let bad = || anyhow!("invalid date {:?}: use YYYY-MM-DD (UTC) or unix seconds", s);
    let digits = |x: &str| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit());
    let secs = if digits(t) {
        t.parse::<i64>().map_err(|_| bad())?
    } else {
        let parts: Vec<&str> = t.split('-').collect();
        if parts.len() != 3 {
            return Err(bad());
        }
        let (y, m, d) = (parts[0], parts[1], parts[2]);
        if y.len() != 4 || m.len() != 2 || d.len() != 2 || !digits(y) || !digits(m) || !digits(d) {
            return Err(bad());
        }
        let (y, m, d): (i64, i64, i64) = (y.parse()?, m.parse()?, d.parse()?);
        if !(1..=12).contains(&m) || d < 1 || d > days_in_month(y, m) {
            return Err(bad());
        }
        days_from_civil(y, m, d) * 86_400
    };
    if secs <= 0 {
        return Err(bad());
    }
    Ok(secs)
}

/// `YYYY-MM-DD` (UTC).
pub fn format_date(secs: i64) -> String {
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    format!("{:04}-{:02}-{:02}", y, m, d)
}

/// `YYYY-MM-DD HH:MM` (UTC).
pub fn format_datetime(secs: i64) -> String {
    let s = secs.rem_euclid(86_400);
    format!("{} {:02}:{:02}", format_date(secs), s / 3600, (s % 3600) / 60)
}

/// How long ago something `secs` seconds old was: `3 min ago`, `1 day ago`.
pub fn ago(secs: i64) -> String {
    match secs {
        ..60 => format!("{} s ago", secs.max(0)),
        60..3600 => format!("{} min ago", secs / 60),
        3600..86_400 => format!("{} h ago", secs / 3600),
        86_400..172_800 => "1 day ago".into(),
        _ => format!("{} days ago", secs / 86_400),
    }
}

/// Sort key: high (0) before medium (1) before anything else (2).
pub fn confidence_rank(c: &str) -> u8 {
    match c {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    }
}

pub fn parse_confidence(s: &str) -> Result<String> {
    let c = s.trim().to_ascii_lowercase();
    match c.as_str() {
        "high" | "medium" | "low" => Ok(c),
        _ => Err(anyhow!("confidence must be high, medium, or low")),
    }
}

/// serde helper: `BTreeMap<String, Vec<u8>>` ⇄ `{path: base64}`.
pub mod b64map {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{de::Error, Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S: Serializer>(m: &BTreeMap<String, Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        let enc: BTreeMap<&String, String> = m.iter().map(|(k, v)| (k, STANDARD.encode(v))).collect();
        enc.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, Vec<u8>>, D::Error> {
        let enc = BTreeMap::<String, String>::deserialize(d)?;
        enc.into_iter()
            .map(|(k, v)| STANDARD.decode(v).map(|b| (k, b)).map_err(D::Error::custom))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_id_is_eight_chars_after_prefix() {
        assert_eq!(short_id("mem_1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d"), "1a2b3c4d");
        assert_eq!(short_id("mem_abc"), "abc");
        assert_eq!(short_id("xyz123456789"), "xyz12345");
    }

    #[test]
    fn display_id_shows_the_short_id_and_the_end() {
        assert_eq!(display_id("mem_8245ecf61c944756afcca86b8c16e6fe"), "8245ecf6…e6fe");
        assert_eq!(display_id("mem_1a2b3c4d5e6f7"), "1a2b3c4d5e6f7");
        assert_eq!(display_id("mem_abc"), "abc");
    }

    #[test]
    fn dates_parse_as_utc_midnight_or_unix_seconds() {
        assert_eq!(parse_date("2026-09-30").unwrap(), 1_790_726_400);
        assert_eq!(parse_date("2024-02-29").unwrap(), 1_709_164_800);
        assert_eq!(parse_date("2000-03-01").unwrap(), 951_868_800);
        assert_eq!(parse_date(" 1790000000 ").unwrap(), 1_790_000_000);
        for bad in ["", "2026-13-01", "2026-02-30", "2025-02-29", "26-09-30", "2026/09/30", "1970-01-01", "0", "-5", "soon"] {
            assert!(parse_date(bad).is_err(), "{bad:?}");
        }
        assert_eq!(format_date(1_790_726_400), "2026-09-30");
        assert_eq!(format_datetime(1_791_036_600), "2026-10-03 14:10");
        for s in ["2026-10-02", "2024-02-29", "2000-03-01", "1999-12-31"] {
            assert_eq!(format_date(parse_date(s).unwrap()), s);
        }
    }

    #[test]
    fn an_age_is_said_in_words() {
        for (secs, words) in [
            (-5, "0 s ago"),
            (59, "59 s ago"),
            (60, "1 min ago"),
            (3599, "59 min ago"),
            (3600, "1 h ago"),
            (86_399, "23 h ago"),
            (86_400, "1 day ago"),
            (172_799, "1 day ago"),
            (172_800, "2 days ago"),
        ] {
            assert_eq!(ago(secs), words);
        }
    }

    #[test]
    fn a_queued_memory_round_trips_with_its_scope() {
        let m = Memory {
            scope: Scope::Repo("github.com/a/b".into()),
            id: "mem_1".into(), content: "x".into(), created_at: 5, deleted_at: Some(9),
            valid_at: Some(3), invalid_at: Some(8), superseded_by: Some("mem_2".into()), seq: 4,
            ..Default::default()
        };
        let v = serde_json::to_value(&m).unwrap();
        assert_eq!((v["deleted_at"].clone(), v["valid_at"].clone(), v["invalid_at"].clone()), (serde_json::json!(9), serde_json::json!(3), serde_json::json!(8)));
        assert_eq!(v["superseded_by"], "mem_2");
        assert_eq!((v["scope"].as_str(), v["scope_id"].as_str()), (Some("repo"), Some("github.com/a/b")));
        assert_eq!(serde_json::from_value::<Memory>(v).unwrap(), m);
    }

    #[test]
    fn a_wire_row_reads_its_four_scope_fields_strictly() {
        let row = |scope: &str, host: &str, group: &str, repo: &str| serde_json::json!({
            "id": "mem_1", "scope": scope, "host": host, "group": group, "repo": repo,
            "content": "e1.x", "content_hash": "h1.x", "confidence": "high", "source_agent": "cli",
            "source_machine": "m", "created_at": 5, "deleted_at": null, "valid_at": null,
            "invalid_at": null, "superseded_by": null, "seq": 2,
        });
        let group = "3f2b1c9e-8a4d-4f6b-9c1e-2d3a4b5c6d7e";
        let hash = format!("h1.0123abcd.{}", "a".repeat(64));
        for (fields, scope) in [
            (("global", "", "", ""), Scope::Global),
            (("host", "atem-1", "", ""), Scope::Host("atem-1".into())),
            (("group", "", group, ""), Scope::Group(group.into())),
            (("repo", "", "", hash.as_str()), Scope::Repo(hash.clone())),
        ] {
            let value = row(fields.0, fields.1, fields.2, fields.3);
            let read: WireMemory = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(Scope::from(&read.scope), scope);
            assert_eq!(serde_json::to_value(&read).unwrap(), value);
            let sent = scope.row(|_| unreachable!("no repo key")).unwrap();
            assert_eq!(sent, read.scope);
        }
        for fields in [("machine", "m", "", ""), ("global", "m", "", ""), ("repo", "", "", "github.com/a/b"), ("host", "", "", "")] {
            assert!(serde_json::from_value::<WireMemory>(row(fields.0, fields.1, fields.2, fields.3)).is_err(), "{fields:?}");
        }
    }

    #[test]
    fn normalize_collapses_whitespace_and_case() {
        assert_eq!(normalize_content("  DialF  uses\n TCP\t8765 "), "dialf uses tcp 8765");
    }

    #[test]
    fn hash_ignores_case_and_spacing() {
        assert_eq!(content_hash("DialF uses TCP 8765"), content_hash("dialf  uses tcp 8765\n"));
        assert_ne!(content_hash("a"), content_hash("b"));
        assert_eq!(content_hash("x").len(), 64);
    }

    #[test]
    fn a_scope_is_its_name_and_id() {
        for scope in [Scope::Global, Scope::Host("h".into()), Scope::Group("p".into()), Scope::Repo("github.com/a/b".into())] {
            assert_eq!(Scope::of(scope.name(), scope.id()).unwrap(), scope);
            assert!(!scope.is_unnamed());
        }
        assert!(Scope::of("global", "x").is_err());
        assert!(Scope::of("host", "").is_err());
        assert!(Scope::of("machine", "m").is_err());
        assert!(Scope::Repo(format!("h1.0123abcd.{}", "a".repeat(64))).is_unnamed());
    }

    /// A printed command names its scope whole: what `--scope group` and
    /// `--scope repo` name depends on where it is run.
    #[test]
    fn a_printed_scope_is_the_same_wherever_it_is_run() {
        let flag = |scope: Scope| scope.flag(|id| (id == "p").then(|| "dialf".to_string()));
        assert_eq!(flag(Scope::Global).as_deref(), Some("--scope global"));
        assert_eq!(flag(Scope::Host("h".into())).as_deref(), Some("--scope host"));
        assert_eq!(flag(Scope::Group("p".into())).as_deref(), Some("--group dialf"));
        assert_eq!(flag(Scope::Repo("github.com/a/b".into())).as_deref(), Some("--repo github.com/a/b"));
        assert_eq!(flag(Scope::Group("gone".into())), None);
        assert_eq!(flag(Scope::Repo(format!("h1.0123abcd.{}", "a".repeat(64)))), None);
    }

    #[test]
    fn memory_id_shape() {
        let id = new_memory_id();
        assert!(id.starts_with("mem_"));
        assert_eq!(id.len(), 36);
        assert_ne!(id, new_memory_id());
    }

    #[test]
    fn skill_hash_depends_on_paths_and_bytes() {
        let mut a = BTreeMap::new();
        a.insert("SKILL.md".to_string(), b"hi".to_vec());
        let mut b = a.clone();
        b.insert("x.sh".to_string(), b"".to_vec());
        let mut c = BTreeMap::new();
        c.insert("SKILL.md".to_string(), b"hj".to_vec());
        assert_ne!(skill_hash(&a), skill_hash(&b));
        assert_ne!(skill_hash(&a), skill_hash(&c));
        assert_eq!(skill_hash(&a), skill_hash(&a.clone()));
    }

    #[test]
    fn skill_files_serialize_as_base64() {
        let mut files = BTreeMap::new();
        files.insert("SKILL.md".to_string(), b"hello".to_vec());
        let s = Skill {
            scope: Scope::Global, name: "demo".into(), version: 1,
            content_hash: skill_hash(&files), files,
            source_agent: "cli".into(), source_machine: "m".into(),
            created_at: 1, deleted: false, seq: 0,
        };
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["files"]["SKILL.md"], "aGVsbG8=");
        assert_eq!(v["scope"], "global");
        let back: Skill = serde_json::from_value(v).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn confidence_parse_and_rank() {
        assert_eq!(parse_confidence("HIGH").unwrap(), "high");
        assert!(parse_confidence("sure").is_err());
        assert!(confidence_rank("high") < confidence_rank("medium"));
        assert!(confidence_rank("medium") < confidence_rank("low"));
    }
}
