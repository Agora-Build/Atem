//! Skill directories on disk. atem marks every directory it writes with
//! `.atem-skill` and never overwrites a directory it didn't create or one
//! that was edited locally (drift).
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use crate::memory::model::{skill_hash, Scope, Skill};

pub const MARKER_FILE: &str = ".atem-skill";
pub const MAX_SKILL_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkillMarker {
    pub name: String,
    pub version: i64,
    /// skill_hash of the files atem last wrote (or accepted) here.
    pub hash: String,
    /// The scope of the skill this dir holds.
    #[serde(flatten)]
    pub scope: Scope,
    /// The user made this dir, and `atem skill add` took it in: it stays when
    /// this host may not hold the skill any more. Not one Atem wrote since.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_hand: bool,
}

impl SkillMarker {
    /// The marker of `skill` as Atem writes it.
    pub fn of(skill: &Skill) -> SkillMarker {
        SkillMarker {
            name: skill.name.clone(),
            version: skill.version,
            hash: skill_hash(&skill.files),
            scope: skill.scope.clone(),
            by_hand: false,
        }
    }

    /// Whether the dir holds this version of `skill`, in a checkout or not.
    pub fn holds(&self, skill: &Skill) -> bool {
        let as_is = |skill| *self == SkillMarker { by_hand: self.by_hand, ..SkillMarker::of(skill) };
        as_is(skill) || as_is(&in_checkout(skill))
    }
}

/// `skill` as a checkout gets it: without any `.gitignore`, which could let a
/// commit take the skill in.
pub fn in_checkout(skill: &Skill) -> Skill {
    let mut skill = skill.clone();
    skill.files.retain(|file, _| !file.rsplit('/').next().is_some_and(|name| name.eq_ignore_ascii_case(".gitignore")));
    skill
}

#[derive(Debug, PartialEq)]
pub enum DirState {
    Missing,
    Unmanaged,
    Managed(SkillMarker),
}

/// All files under `dir` (excluding the marker and .git), keyed by
/// '/'-separated relative path. Rejects symlinks and anything over 1 MB.
pub fn read_all(dir: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    let mut total = 0usize;
    collect(dir, dir, &mut files, &mut total)?;
    Ok(files)
}

/// `read_all`, plus the requirement that SKILL.md sits at the top level.
pub fn read_skill_dir(dir: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let files = read_all(dir)?;
    if !files.contains_key("SKILL.md") {
        return Err(anyhow!("{} has no SKILL.md at its top level", dir.display()));
    }
    Ok(files)
}

fn collect(root: &Path, dir: &Path, files: &mut BTreeMap<String, Vec<u8>>, total: &mut usize) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name().to_string_lossy().to_string();
        if name == MARKER_FILE || name == ".git" {
            continue;
        }
        let path = e.path();
        let ft = e.file_type()?;
        if ft.is_symlink() {
            return Err(anyhow!("{} is a symlink; skills must contain regular files only", path.display()));
        }
        if ft.is_dir() {
            collect(root, &path, files, total)?;
            continue;
        }
        let bytes = std::fs::read(&path)?;
        *total += bytes.len();
        if *total > MAX_SKILL_BYTES {
            return Err(anyhow!("skill is larger than 1 MB"));
        }
        let rel = path.strip_prefix(root)?.to_string_lossy().replace('\\', "/");
        files.insert(rel, bytes);
    }
    Ok(())
}

pub fn dir_state(dir: &Path) -> DirState {
    if !dir.exists() {
        return DirState::Missing;
    }
    match std::fs::read_to_string(dir.join(MARKER_FILE))
        .ok()
        .and_then(|t| serde_json::from_str::<SkillMarker>(&t).ok())
    {
        Some(m) => DirState::Managed(m),
        None => DirState::Unmanaged,
    }
}

/// True if the files on disk no longer match what atem last wrote.
pub fn is_drifted(dir: &Path, marker: &SkillMarker) -> bool {
    match read_all(dir) {
        Ok(files) => skill_hash(&files) != marker.hash,
        Err(_) => true,
    }
}

/// Takes in `dir`, which holds the files of `skill`: an edit the user made
/// where Atem wrote the skill, or a dir of the user's own.
pub fn adopt(dir: &Path, skill: &Skill) -> Result<()> {
    let by_hand = match dir_state(dir) {
        DirState::Managed(marker) => marker.by_hand,
        _ => true,
    };
    write_marker(dir, &SkillMarker { by_hand, ..SkillMarker::of(skill) })
}

/// Removes the skill Atem wrote in `dir`: moved into `aside` (none: beside
/// `dir`) first, so half of it is never left in its place. A repo somebody
/// made there stays.
pub fn remove_skill_dir(dir: &Path, aside: Option<&Path>) -> Result<()> {
    if !dir.join(".git").exists() {
        let old = move_aside(dir, aside).unwrap_or_else(|_| dir.to_path_buf());
        return Ok(std::fs::remove_dir_all(old)?);
    }
    for file in read_all(dir)?.keys().map(String::as_str).chain([MARKER_FILE]) {
        std::fs::remove_file(dir.join(file))?;
    }
    Ok(())
}

/// Moves `dir`, if it is there, into `aside` (none: beside it), in place of
/// one left there.
fn move_aside(dir: &Path, aside: Option<&Path>) -> Result<PathBuf> {
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        return Err(anyhow!("invalid directory path"));
    };
    let aside = aside.unwrap_or(parent);
    let old = aside.join(format!(".{}.atem-old", name.to_string_lossy()));
    std::fs::create_dir_all(aside)?;
    if old.exists() {
        std::fs::remove_dir_all(&old)?;
    }
    if dir.exists() {
        std::fs::rename(dir, &old)?;
    }
    Ok(old)
}

fn write_marker(dir: &Path, marker: &SkillMarker) -> Result<()> {
    std::fs::write(dir.join(MARKER_FILE), serde_json::to_string_pretty(marker)?)?;
    Ok(())
}

fn safe_rel(rel: &str) -> bool {
    !rel.is_empty() && !rel.starts_with('/') && !rel.contains('\\')
        && rel.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != ".." && seg != ".git" && seg != MARKER_FILE)
}

/// Replace `dir` with the skill's files and a fresh marker. Callers must have
/// checked `dir_state` first (Missing, or Managed and not drifted).
/// Writes atomically: files go into a temp dir in `aside` (none: beside
/// `dir`), then swapped via rename-aside.
pub fn write_skill_dir(dir: &Path, skill: &Skill, aside: Option<&Path>) -> Result<()> {
    if let Some(bad) = skill.files.keys().find(|k| !safe_rel(k)) {
        return Err(anyhow!("unsafe path in skill: {}", bad));
    }

    // Enforce size cap before touching disk
    let total_bytes: usize = skill.files.values().map(|b| b.len()).sum();
    if total_bytes > MAX_SKILL_BYTES {
        return Err(anyhow!("skill is larger than 1 MB"));
    }

    // Get the directory name for the temp directory
    let dir_name = dir.file_name().ok_or_else(|| anyhow!("invalid directory path"))?;
    let parent = dir.parent().ok_or_else(|| anyhow!("cannot get parent directory"))?;
    let aside = aside.unwrap_or(parent);
    let tmp = aside.join(format!(".{}.atem-tmp", dir_name.to_string_lossy()));

    // Clean up any leftover temp directory
    if tmp.exists() {
        std::fs::remove_dir_all(&tmp)?;
    }

    // Helper closure to write files into the temp directory
    let write_to_tmp = || -> Result<()> {
        std::fs::create_dir_all(&tmp)?;
        for (rel, bytes) in &skill.files {
            let p = tmp.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&p, bytes)?;
            if bytes.starts_with(b"#!") {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755))?;
            }
        }
        write_marker(&tmp, &SkillMarker::of(skill))?;
        Ok(())
    };

    // Execute the write, with cleanup on error
    if let Err(e) = write_to_tmp() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }

    // Rename-aside swap: atomically move target to old, then temp to target
    let do_swap = || -> Result<()> {
        std::fs::create_dir_all(parent)?;
        let old = move_aside(dir, Some(aside))?;
        let moved = std::fs::rename(&tmp, dir);
        // Best effort: clean up, or restore
        let _ = if moved.is_ok() { std::fs::remove_dir_all(&old) } else { std::fs::rename(&old, dir) };
        Ok(moved?)
    };

    // Execute swap with cleanup on error
    if let Err(e) = do_swap() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(dir: &Path, files: &[(&str, &str)]) {
        for (p, c) in files {
            let path = dir.join(p);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, c).unwrap();
        }
    }

    fn skill_from(files: BTreeMap<String, Vec<u8>>, version: i64) -> Skill {
        Skill {
            scope: Scope::Global, name: "demo".into(), version,
            content_hash: skill_hash(&files), files,
            source_agent: "cli".into(), source_machine: "m".into(),
            created_at: 1, deleted: false, seq: 0,
        }
    }

    #[test]
    fn reads_skill_with_nested_files() {
        let td = tempfile::tempdir().unwrap();
        mk(td.path(), &[("SKILL.md", "# s"), ("scripts/run.sh", "#!/bin/sh\necho hi\n")]);
        let f = read_skill_dir(td.path()).unwrap();
        assert_eq!(f.keys().cloned().collect::<Vec<_>>(), vec!["SKILL.md", "scripts/run.sh"]);
    }

    #[test]
    fn requires_skill_md() {
        let td = tempfile::tempdir().unwrap();
        mk(td.path(), &[("README.md", "x")]);
        assert!(read_skill_dir(td.path()).is_err());
    }

    #[test]
    fn enforces_size_cap() {
        let td = tempfile::tempdir().unwrap();
        let big = "x".repeat(MAX_SKILL_BYTES);
        mk(td.path(), &[("SKILL.md", "# s"), ("big.txt", &big)]);
        assert!(read_skill_dir(td.path()).is_err());
    }

    #[test]
    fn rejects_symlinks() {
        let td = tempfile::tempdir().unwrap();
        mk(td.path(), &[("SKILL.md", "# s")]);
        std::os::unix::fs::symlink("/etc/hostname", td.path().join("link")).unwrap();
        assert!(read_skill_dir(td.path()).is_err());
    }

    #[test]
    fn write_then_state_is_managed_and_clean() {
        let src = tempfile::tempdir().unwrap();
        mk(src.path(), &[("SKILL.md", "# s"), ("scripts/run.sh", "#!/bin/sh\necho hi\n")]);
        let skill = skill_from(read_skill_dir(src.path()).unwrap(), 2);
        let out = tempfile::tempdir().unwrap();
        let dir = out.path().join("demo");
        assert_eq!(dir_state(&dir), DirState::Missing);
        write_skill_dir(&dir, &skill, None).unwrap();
        match dir_state(&dir) {
            DirState::Managed(m) => {
                assert_eq!(m.version, 2);
                assert!(!is_drifted(&dir, &m));
            }
            other => panic!("unexpected {:?}", other),
        }
    }

    /// A removal that ends midway leaves nothing in the skill's place.
    #[test]
    fn a_removal_never_leaves_half_a_skill() {
        use std::os::unix::fs::PermissionsExt;
        let files = [("SKILL.md", "# s"), ("locked/a.txt", "a")].map(|(name, text)| (name.to_string(), text.into()));
        let skill = skill_from(files.into(), 1);
        let out = tempfile::tempdir().unwrap();
        let (dir, aside) = (out.path().join("skills/demo"), out.path().join("aside"));
        for (aside, old) in [(Some(&*aside), aside.join(".demo.atem-old")), (None, out.path().join("skills/.demo.atem-old"))] {
            let lock = |dir: &Path, mode| {
                std::fs::set_permissions(dir.join("locked"), std::fs::Permissions::from_mode(mode)).unwrap()
            };
            write_skill_dir(&dir, &skill, aside).unwrap();
            lock(&dir, 0o500);
            assert!(remove_skill_dir(&dir, aside).is_err());
            assert!(!dir.exists() && old.exists());
            lock(&old, 0o700);
            write_skill_dir(&dir, &skill, aside).unwrap();
            assert!(!old.exists());
            remove_skill_dir(&dir, aside).unwrap();
            assert!(!dir.exists() && !old.exists());
        }
    }

    #[test]
    fn shebang_files_are_executable() {
        use std::os::unix::fs::PermissionsExt;
        let mut files = BTreeMap::new();
        files.insert("SKILL.md".to_string(), b"# s".to_vec());
        files.insert("run.sh".to_string(), b"#!/bin/sh\n".to_vec());
        let out = tempfile::tempdir().unwrap();
        let dir = out.path().join("demo");
        write_skill_dir(&dir, &skill_from(files, 1), None).unwrap();
        let mode = std::fs::metadata(dir.join("run.sh")).unwrap().permissions().mode();
        assert_eq!(mode & 0o111, 0o111);
    }

    #[test]
    fn local_edit_is_drift() {
        let mut files = BTreeMap::new();
        files.insert("SKILL.md".to_string(), b"# s".to_vec());
        let out = tempfile::tempdir().unwrap();
        let dir = out.path().join("demo");
        write_skill_dir(&dir, &skill_from(files, 1), None).unwrap();
        std::fs::write(dir.join("SKILL.md"), "edited").unwrap();
        let DirState::Managed(m) = dir_state(&dir) else { panic!("not managed") };
        assert!(is_drifted(&dir, &m));
    }

    #[test]
    fn write_marker_accepts_a_local_edit() {
        let mut files = BTreeMap::new();
        files.insert("SKILL.md".to_string(), b"# s".to_vec());
        let out = tempfile::tempdir().unwrap();
        let dir = out.path().join("demo");
        write_skill_dir(&dir, &skill_from(files, 1), None).unwrap();
        std::fs::write(dir.join("SKILL.md"), "edited").unwrap();
        let now = read_skill_dir(&dir).unwrap();
        write_marker(&dir, &SkillMarker { name: "demo".into(), version: 2, hash: skill_hash(&now), scope: Scope::Global, by_hand: false }).unwrap();
        let DirState::Managed(m) = dir_state(&dir) else { panic!("not managed") };
        assert!(!is_drifted(&dir, &m));
    }

    #[test]
    fn the_marker_records_the_skill() {
        let mut files = BTreeMap::new();
        files.insert("SKILL.md".to_string(), b"# s".to_vec());
        let mut skill = skill_from(files, 1);
        skill.scope = Scope::Repo("github.com/acme/dialf".into());
        let out = tempfile::tempdir().unwrap();
        let dir = out.path().join("demo-repo");
        write_skill_dir(&dir, &skill, None).unwrap();
        assert_eq!(dir_state(&dir), DirState::Managed(SkillMarker::of(&skill)));
        let text = std::fs::read_to_string(dir.join(MARKER_FILE)).unwrap();
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!((&json["scope"], &json["scope_id"], &json["name"]), (&"repo".into(), &"github.com/acme/dialf".into(), &"demo".into()));
    }

    #[test]
    fn unmanaged_dir_detected() {
        let td = tempfile::tempdir().unwrap();
        mk(td.path(), &[("SKILL.md", "# mine")]);
        assert_eq!(dir_state(td.path()), DirState::Unmanaged);
    }

    #[test]
    fn refuses_unsafe_paths() {
        for bad in ["../evil", "/abs", "a//b", "a/../b", ".git/config", "sub/.git/hooks/pre-commit", ".atem-skill", "x/.atem-skill"] {
            let mut files = BTreeMap::new();
            files.insert("SKILL.md".to_string(), b"# s".to_vec());
            files.insert(bad.to_string(), b"x".to_vec());
            let out = tempfile::tempdir().unwrap();
            assert!(write_skill_dir(&out.path().join("demo"), &skill_from(files, 1), None).is_err(), "{}", bad);
        }
    }

    #[test]
    fn write_refuses_oversized_skill() {
        let out = tempfile::tempdir().unwrap();
        let dir = out.path().join("demo");
        let mut files = BTreeMap::new();
        files.insert("SKILL.md".to_string(), b"# s".to_vec());
        let big = vec![0u8; MAX_SKILL_BYTES + 1];
        files.insert("big.bin".to_string(), big);

        let result = write_skill_dir(&dir, &skill_from(files, 1), None);
        assert!(result.is_err());
        assert!(!dir.exists());
    }

    #[test]
    fn failed_write_leaves_target_untouched() {
        let out = tempfile::tempdir().unwrap();
        let dir = out.path().join("demo");

        // Write v1: valid skill
        let mut files_v1 = BTreeMap::new();
        files_v1.insert("SKILL.md".to_string(), b"# s".to_vec());
        write_skill_dir(&dir, &skill_from(files_v1, 1), None).unwrap();

        // Attempt v2 with conflicting structure
        let mut files_v2 = BTreeMap::new();
        files_v2.insert("SKILL.md".to_string(), b"# s".to_vec());
        files_v2.insert("a".to_string(), b"file".to_vec());
        files_v2.insert("a/b".to_string(), b"x".to_vec()); // This will fail: "a" is a file, not a dir

        let result = write_skill_dir(&dir, &skill_from(files_v2, 2), None);
        assert!(result.is_err());

        // Check that the target is still v1 and not drifted
        let DirState::Managed(m) = dir_state(&dir) else { panic!("not managed") };
        assert_eq!(m.version, 1);
        assert!(!is_drifted(&dir, &m));

        // Check that temp dir doesn't exist
        let tmp_name = ".demo.atem-tmp";
        let tmp = out.path().join(tmp_name);
        assert!(!tmp.exists());
    }

    #[test]
    fn successful_rewrite_leaves_no_temp_or_old_dirs() {
        let out = tempfile::tempdir().unwrap();
        let dir = out.path().join("demo");

        // Write v1
        let mut files_v1 = BTreeMap::new();
        files_v1.insert("SKILL.md".to_string(), b"# s".to_vec());
        write_skill_dir(&dir, &skill_from(files_v1, 1), None).unwrap();

        // Write v2 successfully
        let mut files_v2 = BTreeMap::new();
        files_v2.insert("SKILL.md".to_string(), b"# s modified".to_vec());
        write_skill_dir(&dir, &skill_from(files_v2, 2), None).unwrap();

        // Check state
        let DirState::Managed(m) = dir_state(&dir) else { panic!("not managed") };
        assert_eq!(m.version, 2);
        assert!(!is_drifted(&dir, &m));

        // Check no temp or old dirs exist
        let tmp_name = ".demo.atem-tmp";
        let old_name = ".demo.atem-old";
        let tmp = out.path().join(tmp_name);
        let old = out.path().join(old_name);
        assert!(!tmp.exists(), "temp dir should not exist");
        assert!(!old.exists(), "old dir should not exist");
    }
}
