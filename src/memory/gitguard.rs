//! Personal memory must never land in a file teammates receive via git.
use anyhow::{anyhow, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use crate::memory::repo::git;
use crate::runtime::workspaces::git::{GitError, MAX_OUTPUT};

/// What Git says of the places in a checkout that Atem writes in. It is
/// asked here, before the store is locked for the writing, and nowhere later.
#[derive(Debug)]
pub struct Checkout {
    pub root: PathBuf,
    /// Those of the files, and those in the folders, that Git tracks.
    tracked: Vec<PathBuf>,
    /// The folders whose tracked files can't be told (there are too many).
    unknown: Vec<PathBuf>,
    /// The files an ignore rule is for: whether it ignores them, or says not
    /// to (`!AGENTS.md`).
    rules: BTreeMap<PathBuf, bool>,
    /// Its local-only exclude file, of all its worktrees.
    exclude: Option<PathBuf>,
}

impl Checkout {
    /// The checkout at `root`, where Atem writes `files` and in `folders`; an
    /// error when Git doesn't answer there.
    pub fn read(root: &Path, files: &[PathBuf], folders: &[PathBuf]) -> Result<Checkout> {
        let ask = |args: &[&str], paths: &[PathBuf]| {
            let paths = paths.iter().filter_map(|path| path.strip_prefix(root).ok()?.to_str());
            let args: Vec<&str> = args.iter().copied().chain(["--"]).chain(paths).collect();
            git(root, &args)
        };
        let listed = |out: String| out.split_terminator('\0').map(|path| root.join(path)).collect::<Vec<_>>();
        let mut tracked = listed(ask(&["ls-files", "-z"], files)?.unwrap_or_default());
        let mut unknown = Vec::new();
        match ask(&["ls-files", "-z"], folders)? {
            Ok(out) if out.len() < MAX_OUTPUT => tracked.extend(listed(out)),
            // No checkout.
            Err(GitError::Failed { .. }) => {}
            _ => unknown = folders.to_vec(),
        }
        // Of each path a rule is for: `<the rule's file>:<line>:<pattern>`, a
        // tab and the path.
        let rules = ask(&["check-ignore", "-v"], files)?.unwrap_or_default();
        let rules = rules.lines().filter_map(|line| {
            let (rule, path) = line.rsplit_once('\t')?;
            let pattern = rule.split(':').skip_while(|part| part.parse::<u32>().is_err()).nth(1)?;
            Some((root.join(path), !pattern.starts_with('!')))
        });
        let exclude = git(root, &["rev-parse", "--git-path", "info/exclude"])?;
        Ok(Checkout {
            root: root.to_path_buf(),
            tracked,
            unknown,
            rules: rules.collect(),
            exclude: exclude.ok().map(|path| root.join(path.trim_end_matches('\n'))),
        })
    }

    /// Whether Git tracks `path`, or something in it; also when that isn't
    /// known (the safe side).
    pub fn tracks(&self, path: &Path) -> bool {
        self.tracked.iter().any(|tracked| tracked.starts_with(path)) || self.unknown.iter().any(|folder| path.starts_with(folder))
    }

    /// Whether what Atem writes in the untracked `file` stays out of a
    /// commit: Git ignores it, or will once Atem made it (`made`), which it
    /// excludes first ([`Checkout::exclude`]).
    pub fn keeps_out(&self, file: &Path, made: bool) -> bool {
        self.rules.get(file).copied().unwrap_or(made)
    }

    /// Adds `path` to the checkout's local-only exclude file. Never touches a
    /// committed .gitignore.
    pub fn exclude(&self, path: &Path) -> Result<()> {
        let rel = path.strip_prefix(&self.root)
            .map_err(|_| anyhow!("{} is outside {}", path.display(), self.root.display()))?;
        let exclude = self.exclude.as_ref().ok_or_else(|| anyhow!("{} has no info/exclude", self.root.display()))?;
        let line = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
        let existing = std::fs::read_to_string(exclude).unwrap_or_default();
        if existing.lines().any(|l| l.trim() == line) {
            return Ok(());
        }
        if let Some(dir) = exclude.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut body = existing;
        if !body.is_empty() && !body.ends_with('\n') {
            body.push('\n');
        }
        body.push_str(&line);
        body.push('\n');
        std::fs::write(exclude, body)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn run_git(dir: &Path, args: &[&str]) {
        assert!(Command::new("git").arg("-C").arg(dir).args(args).output().unwrap().status.success());
    }

    fn repo() -> (tempfile::TempDir, PathBuf) {
        let td = tempfile::tempdir().unwrap();
        run_git(td.path(), &["init", "-q"]);
        let root = td.path().canonicalize().unwrap();
        (td, root)
    }

    fn read(root: &Path) -> Checkout {
        let files = ["CLAUDE.md", "CLAUDE.local.md", "AGENTS.md"].map(|name| root.join(name));
        Checkout::read(root, &files, &[root.join(".claude/skills")]).unwrap()
    }

    #[test]
    fn tracked_vs_untracked() {
        let (_td, root) = repo();
        std::fs::create_dir_all(root.join(".claude/skills/team")).unwrap();
        for file in ["CLAUDE.md", "CLAUDE.local.md", ".claude/skills/team/SKILL.md"] {
            std::fs::write(root.join(file), "x").unwrap();
        }
        run_git(&root, &["add", "CLAUDE.md", ".claude"]);
        let checkout = read(&root);
        for (path, tracks) in [
            ("CLAUDE.md", true),
            ("CLAUDE.local.md", false),
            ("AGENTS.md", false),
            (".claude/skills/team", true),
            (".claude/skills/tea", false),
        ] {
            assert_eq!(checkout.tracks(&root.join(path)), tracks, "{path}");
        }
    }

    /// With more tracked files in a folder than Git's answer holds, each
    /// place in it counts as tracked.
    #[test]
    fn a_folder_with_too_many_tracked_files_counts_as_tracked() {
        let (_td, root) = repo();
        let team = root.join(".claude/skills").join("t".repeat(200));
        std::fs::create_dir_all(&team).unwrap();
        for n in 0..=MAX_OUTPUT / 200 {
            std::fs::write(team.join(n.to_string()), "").unwrap();
        }
        run_git(&root, &["add", "."]);
        let checkout = read(&root);
        assert!(checkout.tracks(&root.join(".claude/skills/mine")) && !checkout.tracks(&root.join("AGENTS.md")));
    }

    #[test]
    fn exclude_is_local_and_idempotent() {
        let (_td, root) = repo();
        let p = root.join("CLAUDE.local.md");
        for made in [true, false] {
            let checkout = read(&root);
            // Ignored once it is in the file.
            assert_eq!(checkout.keeps_out(&p, false), !made);
            assert!(checkout.keeps_out(&p, true));
            checkout.exclude(&p).unwrap();
        }
        let ex = std::fs::read_to_string(root.join(".git/info/exclude")).unwrap();
        assert_eq!(ex.lines().filter(|l| *l == "/CLAUDE.local.md").count(), 1);
        assert!(!root.join(".gitignore").exists());
    }

    /// A rule of the repo's that says not to ignore a file stands above the
    /// local-only ones.
    #[test]
    fn a_file_the_repo_wants_is_never_kept_out() {
        let (_td, root) = repo();
        std::fs::write(root.join(".gitignore"), "*.md\n!AGENTS.md\n").unwrap();
        let checkout = read(&root);
        assert!(!checkout.keeps_out(&root.join("AGENTS.md"), true));
        assert!(checkout.keeps_out(&root.join("CLAUDE.local.md"), false));
    }
}
