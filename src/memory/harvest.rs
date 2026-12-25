//! Harvest Claude Code's own saved memories
//! (~/.claude/projects/<encoded repo path>/memory/*.md) so other agents and
//! machines learn them. atem computes the encoded path; it never decodes.
use anyhow::Result;
use std::path::{Path, PathBuf};
use crate::memory::model::{content_hash, Scope};

#[derive(Debug, Clone, PartialEq)]
pub struct Harvested {
    /// "<atem_id>:<absolute file path>" — stable per file per machine.
    pub origin: String,
    /// Its scope, or why it isn't saved (`NoteScopes`).
    pub scope: Result<Scope, String>,
    pub content: String,
    pub hash: String,
}

/// Claude's directory name for a project: every non-alphanumeric → '-'.
pub fn encode_project_dir(abs: &Path) -> String {
    abs.to_string_lossy()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

pub fn claude_memory_dir(home: &Path, repo_root: &Path) -> PathBuf {
    home.join(".claude").join("projects").join(encode_project_dir(repo_root)).join("memory")
}

/// Every origin harvested from `dir` starts with this (note the trailing '/').
pub fn origin_prefix(atem_id: &str, dir: &Path) -> String {
    format!("{}:{}/", atem_id, dir.display())
}

/// Returns (type, body). The type comes from `type:` at the top level or
/// under `metadata:`.
pub fn parse_memory_file(text: &str) -> Option<(String, String)> {
    let rest = text.strip_prefix("---\n").or_else(|| text.strip_prefix("---\r\n"))?;
    let close = rest.find("\n---")?;
    let front = &rest[..close];
    let body = rest[close + 4..].trim();
    let ty = front
        .lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix("type:"))
        .map(|v| v.trim().trim_matches('"').to_string())?;
    if ty.is_empty() || body.is_empty() {
        return None;
    }
    Some((ty, body.to_string()))
}

/// Why a `project` or `reference` note isn't saved.
const NO_REPO: &str = "Claude's project and reference notes in this folder aren't saved, because it has no Git remote.";

/// The scopes of what Claude saved by itself in a checkout
/// (memory-and-vault-scopes.md "Adding").
#[derive(Debug, Clone)]
pub struct NoteScopes {
    /// Of `project` and `reference` notes: the checkout's repo, if it has a
    /// repo key.
    pub repo: Option<Scope>,
    /// Of `user` and `feedback` notes: the checkout's project, else this
    /// host; or why that can't be told yet.
    pub default: Result<Scope, String>,
}

impl NoteScopes {
    /// A `note_type` note's scope, or why it isn't saved; none for a type
    /// Atem doesn't take in.
    fn of(&self, note_type: &str) -> Option<Result<Scope, String>> {
        match note_type {
            "user" | "feedback" => Some(self.default.clone().map_err(|why| {
                format!("Claude's user and feedback notes are left for a later sync: {why}")
            })),
            "project" | "reference" => Some(self.repo.clone().ok_or_else(|| NO_REPO.into())),
            _ => None,
        }
    }
}

pub fn harvest_dir(dir: &Path, atem_id: &str, scopes: &NoteScopes) -> Result<Vec<Harvested>> {
    let mut out = Vec::new();
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return Ok(out), // no memory dir yet → nothing to harvest
    };
    let mut paths: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for p in paths {
        let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        if !name.ends_with(".md") || name == "MEMORY.md" {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&p) else { continue };
        let Some((ty, body)) = parse_memory_file(&text) else { continue };
        let Some(scope) = scopes.of(&ty) else { continue };
        out.push(Harvested {
            origin: format!("{}:{}", atem_id, p.display()),
            scope,
            hash: content_hash(&body),
            content: body,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_path_like_claude() {
        assert_eq!(
            encode_project_dir(Path::new("/home/u/Dev/Agora.Build/Atem")),
            "-home-u-Dev-Agora-Build-Atem"
        );
    }

    #[test]
    fn parses_metadata_type() {
        let t = "---\nname: x\ndescription: d\nmetadata:\n  type: feedback\n---\n\nDon't auto-commit.\n**Why:** asked\n";
        assert_eq!(
            parse_memory_file(t),
            Some(("feedback".into(), "Don't auto-commit.\n**Why:** asked".into()))
        );
    }

    #[test]
    fn parses_top_level_type() {
        let t = "---\nname: x\ntype: project\n---\nDialF uses TCP 8765\n";
        assert_eq!(parse_memory_file(t).unwrap().0, "project");
    }

    #[test]
    fn rejects_files_without_frontmatter_type_or_body() {
        assert!(parse_memory_file("just text").is_none());
        assert!(parse_memory_file("---\nname: x\n---\nbody").is_none());
        assert!(parse_memory_file("---\ntype: user\n---\n   \n").is_none());
    }

    fn scopes() -> NoteScopes {
        NoteScopes { repo: Some(Scope::Repo("github.com/acme/dialf".into())), default: Ok(Scope::Host("host-1234".into())) }
    }

    #[test]
    fn a_notes_type_gives_its_scope() {
        let scopes = scopes();
        let (repo, default) = (scopes.repo.clone().unwrap(), scopes.default.clone().unwrap());
        for (ty, scope) in [("user", &default), ("feedback", &default), ("project", &repo), ("reference", &repo)] {
            assert_eq!(scopes.of(ty), Some(Ok(scope.clone())), "{ty}");
        }
        assert_eq!(scopes.of("journal"), None);
        // Neither scope is known: each kind of note says why it isn't saved.
        let none = NoteScopes { repo: None, default: Err("the repos aren't read yet".into()) };
        assert_eq!(none.of("reference"), Some(Err(NO_REPO.into())));
        let later = "Claude's user and feedback notes are left for a later sync: the repos aren't read yet";
        assert_eq!(none.of("user"), Some(Err(later.into())));
    }

    #[test]
    fn harvests_dir_skipping_index_and_unknown() {
        let td = tempfile::tempdir().unwrap();
        let d = td.path();
        std::fs::write(d.join("MEMORY.md"), "- [a](a.md)").unwrap();
        std::fs::write(d.join("a.md"), "---\ntype: project\n---\nDialF uses TCP 8765\n").unwrap();
        std::fs::write(d.join("b.md"), "---\ntype: user\n---\nPrefers ripgrep\n").unwrap();
        std::fs::write(d.join("c.md"), "---\ntype: journal\n---\nskip me\n").unwrap();
        std::fs::write(d.join("notes.txt"), "---\ntype: user\n---\nnope\n").unwrap();
        let got = harvest_dir(d, "host-1234", &scopes()).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].scope.as_ref().ok(), scopes().repo.as_ref());
        assert_eq!(got[0].content, "DialF uses TCP 8765");
        assert_eq!(got[0].origin, format!("host-1234:{}", d.join("a.md").display()));
        assert!(got[0].origin.starts_with(&origin_prefix("host-1234", d)));
        assert_eq!(got[1].scope, scopes().default);
    }

    #[test]
    fn missing_dir_harvests_nothing() {
        assert!(harvest_dir(Path::new("/nonexistent/atem-test"), "m", &scopes()).unwrap().is_empty());
    }
}
