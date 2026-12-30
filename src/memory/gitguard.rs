//! Personal memory must never land in a file teammates receive via git.
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use crate::memory::repo::git;
use crate::runtime::workspaces::git::{GitError, MAX_OUTPUT};

/// A place in a checkout where Atem has something, or is about to.
#[derive(Debug)]
pub struct Place {
    /// A file, or a skill's folder.
    pub path: PathBuf,
    /// The files Atem has there.
    pub files: Vec<PathBuf>,
    /// Nobody else's work is in it: Atem excludes it from commits.
    pub own: bool,
}

/// What a commit of everything would do with a [`Place`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
    /// It is behind a symbolic link: what is there is of another place.
    Linked,
    /// Git tracks it, or something in it; also when that isn't known.
    Tracked,
    /// It stays out: Git ignores every file of it.
    Ignored,
    /// It goes in.
    Committed,
    /// Git wasn't asked.
    Unasked,
}

/// What Git says of the places in a checkout that Atem writes in. It is
/// asked here, before the store is locked for the writing, and nowhere later.
#[derive(Debug)]
pub struct Checkout {
    pub root: PathBuf,
    places: BTreeMap<PathBuf, At>,
}

impl Checkout {
    /// The checkout at `root` with these `places`, of which it excludes
    /// Atem's own first; an error when Git doesn't answer there, or its
    /// exclude file can't be read or written.
    pub fn read(root: &Path, places: Vec<Place>) -> Result<Checkout> {
        let (linked, asked): (Vec<_>, Vec<_>) = places.into_iter().partition(|place| linked(root, &place.path));
        let mut places: BTreeMap<_, _> = linked.into_iter().map(|place| (place.path, At::Linked)).collect();
        if !asked.is_empty() {
            let tracked = tracked(root, &asked)?;
            let (tracked, asked): (Vec<_>, Vec<_>) = asked.into_iter().partition(|place| tracked.contains(&place.path));
            exclude(root, asked.iter().filter(|place| place.own).map(|place| place.path.as_path()))?;
            places.extend(tracked.into_iter().map(|place| (place.path, At::Tracked)));
            for place in asked {
                let at = if ignored(root, &place.files)? { At::Ignored } else { At::Committed };
                places.insert(place.path, at);
            }
        }
        Ok(Checkout { root: root.to_path_buf(), places })
    }

    pub fn at(&self, path: &Path) -> At {
        self.places.get(path).copied().unwrap_or(At::Unasked)
    }
}

/// Whether `path`, or a folder between it and `root`, is a symbolic link.
fn linked(root: &Path, path: &Path) -> bool {
    path.ancestors().take_while(|at| *at != root).any(Path::is_symlink)
}

/// `path` in the checkout at `root`, as Git takes it.
fn within<'a>(root: &Path, path: &'a Path) -> &'a str {
    path.strip_prefix(root).ok().and_then(Path::to_str).unwrap_or_default()
}

/// Those of `places` that Git tracks, or something in them.
fn tracked(root: &Path, places: &[Place]) -> Result<Vec<PathBuf>> {
    let places = places.iter().map(|place| &place.path);
    let mut ask = vec!["ls-files", "-z", "--"];
    ask.extend(places.clone().map(|path| within(root, path)));
    let files: Vec<PathBuf> = match git(root, &ask)? {
        Ok(out) if out.len() < MAX_OUTPUT => out.split_terminator('\0').map(|file| root.join(file)).collect(),
        // No checkout.
        Err(GitError::Failed { .. }) => Vec::new(),
        // It can't be told: the safe side.
        _ => return Ok(places.cloned().collect()),
    };
    Ok(places.filter(|path| files.iter().any(|file| file.starts_with(path))).cloned().collect())
}

/// Whether Git ignores each of `files`. A folder's rule doesn't say it: a
/// repo may ignore everything but some names (`*`, `!*/`, `!*.md`).
fn ignored(root: &Path, files: &[PathBuf]) -> Result<bool> {
    for files in files.chunks(100) {
        let mut ask = vec!["check-ignore", "-v", "--"];
        ask.extend(files.iter().map(|file| within(root, file)));
        // A line for each file a rule is for: `<the rule's file>:<line>:
        // <pattern>`, a tab and the file. The pattern may say not to ignore.
        let out = git(root, &ask)?.unwrap_or_default();
        let ignored = out.lines().filter(|line| {
            let rule = line.rsplit_once('\t').map_or("", |(rule, _)| rule);
            let pattern = rule.split(':').skip_while(|part| part.parse::<u32>().is_err()).nth(1);
            pattern.is_some_and(|pattern| !pattern.starts_with('!'))
        });
        if ignored.count() < files.len() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Adds those of `paths` that aren't in it yet to the checkout's local-only
/// exclude file, after what is there. Never touches a committed .gitignore.
fn exclude<'a>(root: &Path, paths: impl Iterator<Item = &'a Path>) -> Result<()> {
    let mut paths = paths.peekable();
    if paths.peek().is_none() {
        return Ok(());
    }
    // No checkout: Git ignores nothing there either.
    let Ok(file) = git(root, &["rev-parse", "--git-path", "info/exclude"])? else { return Ok(()) };
    let file = root.join(file.trim_end_matches('\n'));
    let there = match std::fs::read(&file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        there => there.with_context(|| format!("{} can't be read", file.display()))?,
    };
    let mut more = String::new();
    for path in paths {
        let line = format!("/{}", within(root, path));
        if !there.split(|byte| *byte == b'\n').any(|there| there.trim_ascii() == line.as_bytes()) {
            more.push_str(&line);
            more.push('\n');
        }
    }
    if more.is_empty() {
        return Ok(());
    }
    if there.last().is_some_and(|byte| *byte != b'\n') {
        more.insert(0, '\n');
    }
    let append = || {
        std::fs::create_dir_all(file.parent().unwrap_or(root))?;
        std::fs::OpenOptions::new().append(true).create(true).open(&file)?.write_all(more.as_bytes())
    };
    append().with_context(|| format!("{} can't be written", file.display()))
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

    fn own(root: &Path, path: &str) -> Place {
        let path = root.join(path);
        Place { files: vec![path.clone()], path, own: true }
    }

    #[test]
    fn a_place_is_tracked_with_any_file_in_it() {
        let (_td, root) = repo();
        std::fs::create_dir_all(root.join(".claude/skills/team")).unwrap();
        for file in ["CLAUDE.md", ".claude/skills/team/SKILL.md"] {
            std::fs::write(root.join(file), "x").unwrap();
        }
        run_git(&root, &["add", "."]);
        let places = ["CLAUDE.md", "AGENTS.md", ".claude/skills/team", ".claude/skills/tea"];
        let read = Checkout::read(&root, places.iter().map(|path| own(&root, path)).collect()).unwrap();
        let at = places.map(|path| read.at(&root.join(path)));
        assert_eq!(at, [At::Tracked, At::Ignored, At::Tracked, At::Ignored]);
        let exclude = std::fs::read_to_string(root.join(".git/info/exclude")).unwrap();
        assert!(!exclude.contains("CLAUDE.md") && !exclude.contains("team"), "{exclude}");
        assert_eq!(read.at(&root.join("other")), At::Unasked);
    }

    /// With more tracked files there than Git's answer holds, each place
    /// counts as tracked.
    #[test]
    fn places_with_too_many_tracked_files_count_as_tracked() {
        let (_td, root) = repo();
        let team = "t".repeat(200);
        std::fs::create_dir(root.join(&team)).unwrap();
        for n in 0..=MAX_OUTPUT / 200 {
            std::fs::write(root.join(&team).join(n.to_string()), "").unwrap();
        }
        run_git(&root, &["add", "."]);
        let read = Checkout::read(&root, vec![own(&root, &team), own(&root, "AGENTS.md")]).unwrap();
        assert_eq!(read.at(&root.join("AGENTS.md")), At::Tracked);
    }

    /// Its lines are added after what the user has there, whatever that is;
    /// where it can't be read or written it stays, and nothing is said.
    #[test]
    fn the_exclude_file_only_gains_lines() {
        let (_td, root) = repo();
        let file = root.join(".git/info/exclude");
        let read = || Checkout::read(&root, vec![own(&root, "AGENTS.md")]);
        let theirs = b"# caf\xe9\n*.log";
        std::fs::write(&file, theirs).unwrap();
        for _ in 0..2 {
            assert_eq!(read().unwrap().at(&root.join("AGENTS.md")), At::Ignored);
        }
        assert_eq!(std::fs::read(&file).unwrap(), [&theirs[..], b"\n/AGENTS.md\n"].concat());
        assert!(!root.join(".gitignore").exists());

        std::fs::remove_file(&file).unwrap();
        read().unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"/AGENTS.md\n");

        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        let why = read().unwrap_err().to_string();
        assert_eq!(why, format!("{} can't be read", file.display()));
    }
}
