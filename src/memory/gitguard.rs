//! Personal memory must never land in a file teammates receive via git.
use anyhow::{anyhow, bail, Context, Result};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use crate::memory::block::one_line;
use crate::memory::repo::git;
use crate::runtime::workspaces::git::GitError;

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
    /// It is behind a symbolic link or in a repo of its own: what is there is
    /// of another place.
    Elsewhere,
    /// Git tracks it, or something in it.
    Tracked,
    /// It stays out: Git ignores every file of it.
    Ignored,
    /// It stays out by the line Atem added.
    Hidden,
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
    /// Atem's folder in the checkout's Git folder, where no commit looks: what
    /// goes into the checkout is made here, and moved. None in a folder that
    /// is no checkout any more.
    pub aside: Option<PathBuf>,
    places: BTreeMap<PathBuf, At>,
}

impl Checkout {
    /// The checkout at `root` with these `places`, of which it excludes
    /// Atem's own first; an error when Git doesn't answer there or can't tell,
    /// or its exclude file can't be read or written.
    pub fn read(root: &Path, places: Vec<Place>) -> Result<Checkout> {
        let (elsewhere, asked): (Vec<_>, Vec<_>) = places.into_iter().partition(|place| elsewhere(root, &place.path));
        let mut at: BTreeMap<_, _> = elsewhere.into_iter().map(|place| (place.path, At::Elsewhere)).collect();
        if !has_git(root) {
            // No checkout any more: nothing keeps them out of another one.
            at.extend(asked.into_iter().map(|place| (place.path, At::Committed)));
            return Ok(Checkout { root: root.to_path_buf(), aside: None, places: at });
        }
        let paths = ask(root, &["rev-parse", "--git-path", "info/exclude", "--git-path", "atem"])?;
        let [exclude_file, aside] = paths.lines().collect::<Vec<_>>()[..] else {
            bail!("Git's folder has a line break in its name, in {}", root.display());
        };
        let (exclude_file, aside) = (root.join(exclude_file), root.join(aside));
        if !asked.is_empty() {
            let tracked = tracked(root, &asked)?;
            let (tracked, asked): (Vec<_>, Vec<_>) = asked.into_iter().partition(|place| tracked.contains(&place.path));
            at.extend(tracked.into_iter().map(|place| (place.path, At::Tracked)));
            exclude(root, &exclude_file, asked.iter().filter(|place| place.own).map(|place| place.path.as_path()))?;
            let rules = ignored(root, &asked)?;
            at.extend(asked.into_iter().map(|place| {
                let atems = (exclude_file.clone(), line(root, &place.path));
                let rules: Option<Vec<_>> = place.files.iter().map(|file| rules.get(file)).collect();
                let at = match rules {
                    None => At::Committed,
                    Some(rules) if rules.contains(&&atems) => At::Hidden,
                    Some(_) => At::Ignored,
                };
                (place.path, at)
            }));
        }
        Ok(Checkout { root: root.to_path_buf(), aside: Some(aside), places: at })
    }

    pub fn at(&self, path: &Path) -> At {
        self.places.get(path).copied().unwrap_or(At::Unasked)
    }

    /// Where a copy is of what is just written straight into `path`, on
    /// another disk than the Git folder.
    pub fn copy(&self, path: &Path) -> Option<PathBuf> {
        Some(self.aside.as_ref()?.join(COPIES).join(within(&self.root, path)))
    }

    /// Writes `text` straight into the file at `path`, which holds nothing
    /// but Atem's.
    pub fn write_in_place(&self, path: &Path, text: &str) -> std::io::Result<()> {
        let copy = self.copy(path).ok_or(std::io::ErrorKind::CrossesDevices)?;
        std::fs::create_dir_all(copy.parent().unwrap_or(&copy))?;
        for at in [&copy, path] {
            let mut file = std::fs::File::create(at)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
        }
        std::fs::remove_file(copy)
    }

    /// Removes what a write that was stopped left, here and in the Git folder.
    /// Only while no other process writes here.
    pub fn clear(&self) {
        if let Some(aside) = &self.aside {
            undo(&self.root, &aside.join(COPIES), &self.root);
            let _ = std::fs::remove_dir_all(aside);
        }
    }
}

/// The folder with each [`Checkout::copy`].
const COPIES: &str = "in-place";

/// Removes what is at `path` of its `copy`: each file that is the copy's or
/// the beginning of it, so nobody else wrote in it, and each folder that is
/// empty then.
fn undo(root: &Path, copy: &Path, path: &Path) {
    if let Ok(files) = std::fs::read_dir(copy) {
        for file in files.flatten() {
            undo(root, &file.path(), &path.join(file.file_name()));
        }
        let _ = std::fs::remove_dir(path);
    } else if let (Ok(copy), Ok(there)) = (std::fs::read(copy), std::fs::read(path))
        && copy.starts_with(&there) && !elsewhere(root, path) {
        let _ = std::fs::remove_file(path);
    }
}

fn has_git(folder: &Path) -> bool {
    folder.join(".git").symlink_metadata().is_ok()
}

/// Whether `path`, or a folder between it and `root`, is a symbolic link or
/// has a Git folder of its own.
fn elsewhere(root: &Path, path: &Path) -> bool {
    path.ancestors().take_while(|at| *at != root).any(|at| at.is_symlink() || has_git(at))
}

/// `path` in the checkout at `root`, as Git takes it.
fn within<'a>(root: &Path, path: &'a Path) -> &'a str {
    path.strip_prefix(root).ok().and_then(Path::to_str).unwrap_or_default()
}

/// The line that excludes `path`.
fn line(root: &Path, path: &Path) -> String {
    format!("/{}", within(root, path))
}

/// Git's answer in the checkout at `root`; an error when it can't tell.
fn told(root: &Path, answer: Result<String, GitError>) -> Result<String> {
    answer.map_err(|why| anyhow!("Git can't tell in {}: {}", root.display(), one_line(&why.to_string())))
}

fn ask(root: &Path, args: &[&str]) -> Result<String> {
    told(root, git(root, args, b"")?)
}

/// Those of `places` that Git tracks, or something in them.
fn tracked(root: &Path, places: &[Place]) -> Result<Vec<PathBuf>> {
    let places = places.iter().map(|place| &place.path);
    let mut args = vec!["ls-files", "-z", "--"];
    args.extend(places.clone().map(|path| within(root, path)));
    let files = ask(root, &args)?;
    let files: Vec<PathBuf> = files.split_terminator('\0').map(|file| root.join(file)).collect();
    Ok(places.filter(|path| files.iter().any(|file| file.starts_with(path))).cloned().collect())
}

/// The files of `places` that Git ignores, each with the file and the pattern
/// of the rule that says so. A folder's rule doesn't say it: a repo may ignore
/// everything but some names (`*`, `!*/`, `!*.md`).
fn ignored(root: &Path, places: &[Place]) -> Result<BTreeMap<PathBuf, (PathBuf, String)>> {
    let files = places.iter().flat_map(|place| &place.files);
    let input: String = files.map(|file| format!("{}\0", within(root, file))).collect();
    let answer = match git(root, &["check-ignore", "-v", "-z", "--stdin"], input.as_bytes())? {
        // None of them.
        Err(GitError::Failed { code: Some(1), .. }) => String::new(),
        answer => told(root, answer)?,
    };
    // For each file a rule is for: the rule's file, line and pattern, and the
    // file. The pattern may say not to ignore.
    let fields: Vec<&str> = answer.split('\0').collect();
    let rules = fields.chunks_exact(4).filter(|rule| !rule[2].starts_with('!'));
    Ok(rules.map(|rule| (root.join(rule[3]), (root.join(rule[0]), rule[2].to_owned()))).collect())
}

/// Adds those of `paths` that aren't in it yet to `file`, the checkout's
/// local-only exclude file, after what is there. Never touches a committed
/// .gitignore.
fn exclude<'a>(root: &Path, file: &Path, paths: impl Iterator<Item = &'a Path>) -> Result<()> {
    let mut paths = paths.peekable();
    if paths.peek().is_none() {
        return Ok(());
    }
    let there = match std::fs::read(file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        there => there.with_context(|| format!("{} can't be read", file.display()))?,
    };
    let mut more = String::new();
    for path in paths {
        let line = line(root, path);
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
        std::fs::OpenOptions::new().append(true).create(true).open(file)?.write_all(more.as_bytes())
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
        assert_eq!(at, [At::Tracked, At::Hidden, At::Tracked, At::Hidden]);
        let exclude = std::fs::read_to_string(root.join(".git/info/exclude")).unwrap();
        assert!(!exclude.contains("CLAUDE.md") && !exclude.contains("team"), "{exclude}");
        assert_eq!(read.at(&root.join("other")), At::Unasked);
    }

    /// Git's answer for all of a checkout's files is read whole.
    #[test]
    fn thousands_of_files_are_one_question() {
        let (_td, root) = repo();
        let skill = root.join(".claude/skills/pager");
        let files = (0..5000).map(|n| skill.join(format!("notes/{n}.md"))).collect();
        let read = Checkout::read(&root, vec![own(&root, "AGENTS.md"), Place { path: skill.clone(), files, own: true }]).unwrap();
        assert_eq!([read.at(&root.join("AGENTS.md")), read.at(&skill)], [At::Hidden; 2]);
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
            assert_eq!(read().unwrap().at(&root.join("AGENTS.md")), At::Hidden);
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
